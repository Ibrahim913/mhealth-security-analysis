"""Download AndroZoo's compressed metadata list using resumable HTTP ranges."""

from __future__ import annotations

import concurrent.futures
import gzip
import hashlib
import json
import os
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


URL = "https://androzoo.uni.lu/static/lists/latest.csv.gz"
CHUNK_SIZE = 64 * 1024 * 1024
WORKERS = 8
RETRIES = 6


def fetch_chunk(
    index: int,
    start: int,
    end: int,
    etag: str,
    parts_dir: Path,
) -> tuple[int, int]:
    chunk_path = parts_dir / f"chunk-{index:04d}.part"
    expected_size = end - start + 1
    if chunk_path.exists() and chunk_path.stat().st_size == expected_size:
        return index, expected_size

    temp_path = chunk_path.with_suffix(".tmp")
    for attempt in range(RETRIES):
        try:
            request = Request(
                URL,
                headers={
                    "Accept-Encoding": "identity",
                    "If-Range": etag,
                    "Range": f"bytes={start}-{end}",
                },
            )
            with urlopen(request, timeout=180) as response:
                if response.status != 206:
                    raise ValueError(
                        f"Expected 206 for range {start}-{end}; "
                        f"received {response.status}"
                    )

                content_range = response.headers.get("Content-Range", "")
                expected_range = f"bytes {start}-{end}/"
                if not content_range.startswith(expected_range):
                    raise ValueError(
                        f"Unexpected Content-Range for chunk {index}: "
                        f"{content_range!r}"
                    )

                with temp_path.open("wb") as handle:
                    while True:
                        block = response.read(1024 * 1024)
                        if block:
                            handle.write(block)
                        else:
                            break

            if temp_path.stat().st_size != expected_size:
                raise ValueError(f"Incomplete metadata chunk {index}")
            os.replace(temp_path, chunk_path)
            return index, expected_size
        except (HTTPError, URLError, OSError, ValueError):
            temp_path.unlink(missing_ok=True)
            if attempt + 1 == RETRIES:
                raise
            time.sleep(min(2**attempt, 30))

    raise RuntimeError(f"Unable to download metadata chunk {index}")


def verify_gzip(path: Path) -> int:
    decompressed_bytes = 0
    with gzip.open(path, "rb") as handle:
        for block in iter(lambda: handle.read(8 * 1024 * 1024), b""):
            decompressed_bytes += len(block)
    if decompressed_bytes == 0:
        raise ValueError("Metadata gzip decompressed to zero bytes")
    return decompressed_bytes


def main() -> None:
    output_dir = Path(__file__).parent / "data" / "androzoo"
    output_dir.mkdir(parents=True, exist_ok=True)
    final_path = output_dir / "latest.csv.gz"
    temp_path = output_dir / "latest.csv.gz.assembling"

    request = Request(URL, method="HEAD", headers={"Accept-Encoding": "identity"})
    with urlopen(request, timeout=30) as response:
        total_size = int(response.headers["Content-Length"])
        etag = response.headers["ETag"]

        identity = hashlib.sha256(etag.encode("utf-8")).hexdigest()[:16]
        parts_dir = output_dir / f"latest.csv.gz.parts-{identity}"
        parts_dir.mkdir(exist_ok=True)
        state_path = parts_dir / "state.json"
        state_path.write_text(
            json.dumps({"etag": etag, "total_size": total_size}, indent=2),
            encoding="utf-8",
        )

        ranges = []
        for index, start in enumerate(range(0, total_size, CHUNK_SIZE)):
            end = min(start + CHUNK_SIZE - 1, total_size - 1)
            ranges.append((index, start, end))

        completed = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
            futures = [
                pool.submit(
                    fetch_chunk, index, start, end, etag, parts_dir
                )
                for index, start, end in ranges
            ]
            for future in concurrent.futures.as_completed(futures):
                _, size = future.result()
                completed += size
                print(
                    f"Metadata chunks complete: {completed:,}/{total_size:,} bytes "
                    f"({completed / total_size:.1%})",
                    flush=True,
                )

    with temp_path.open("wb") as output:
        for index, _, _ in ranges:
            chunk_path = parts_dir / f"chunk-{index:04d}.part"
            with chunk_path.open("rb") as chunk:
                for block in iter(lambda: chunk.read(8 * 1024 * 1024), b""):
                    output.write(block)

    if temp_path.stat().st_size != total_size:
        raise ValueError("Assembled metadata size does not match server size")

    decompressed_bytes = verify_gzip(temp_path)
    os.replace(temp_path, final_path)
    for chunk_path in parts_dir.glob("chunk-*.part"):
        chunk_path.unlink()
    (parts_dir / "state.json").unlink(missing_ok=True)
    parts_dir.rmdir()
    print(
        f"Verified metadata: {total_size:,} compressed bytes, "
        f"{decompressed_bytes:,} decompressed bytes at {final_path}",
        flush=True,
    )


if __name__ == "__main__":
    main()
