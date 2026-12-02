"""Resumable AndroZoo downloader with SHA-256 verification and deduplication."""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import os
import shutil
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from threading import Lock
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


API_URL = "https://androzoo.uni.lu/api/download"
SUCCESS_LIMIT = 500_000


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest().upper()


def existing_apks(output_dir: Path, zip_paths: list[Path]) -> set[str]:
    hashes: set[str] = set()

    for path in output_dir.glob("*.apk"):
        hashes.add(sha256_file(path))

    for archive in zip_paths:
        with zipfile.ZipFile(archive) as handle:
            for member in handle.infolist():
                if not member.filename.lower().endswith(".apk"):
                    continue
                with handle.open(member) as source:
                    digest = hashlib.sha256()
                    for block in iter(lambda: source.read(1024 * 1024), b""):
                        digest.update(block)
                    hashes.add(digest.hexdigest().upper())

    return hashes


def merge_existing_archives(output_dir: Path, zip_paths: list[Path]) -> int:
    merged = 0
    for archive in zip_paths:
        with zipfile.ZipFile(archive) as handle:
            for member in handle.infolist():
                if not member.filename.lower().endswith(".apk"):
                    continue
                with handle.open(member) as source:
                    digest = hashlib.sha256()
                    temp_path = output_dir / f".merge-{member.CRC:08X}.part"
                    for block in iter(lambda: source.read(1024 * 1024), b""):
                        digest.update(block)

                sha256 = digest.hexdigest().upper()
                final_path = output_dir / f"{sha256}.apk"
                if final_path.exists():
                    continue
                with handle.open(member) as source, temp_path.open("wb") as target:
                    shutil.copyfileobj(source, target, 1024 * 1024)
                os.replace(temp_path, final_path)
                merged += 1
    return merged


def load_progress(progress_path: Path) -> dict:
    if progress_path.exists():
        return json.loads(progress_path.read_text(encoding="utf-8"))
    return {
        "successful_downloads": 773,
        "attempted": 0,
        "failures": 0,
        "last_sha256": None,
    }


def save_progress(progress_path: Path, progress: dict) -> None:
    progress_path.write_text(
        json.dumps(progress, indent=2, sort_keys=True),
        encoding="utf-8",
    )


def download_one(
    api_key: str,
    sha256: str,
    expected_size: int,
    output_dir: Path,
) -> tuple[str, str, str | None]:
    final_path = output_dir / f"{sha256}.apk"
    if final_path.exists():
        actual = sha256_file(final_path)
        if actual == sha256:
            return sha256, "existing", None
        final_path.unlink()

    temp_path = final_path.with_suffix(".apk.part")
    query = urlencode({"apikey": api_key, "sha256": sha256})
    request = Request(f"{API_URL}?{query}")
    for attempt in range(5):
        try:
            with urlopen(request, timeout=300) as response:
                with temp_path.open("wb") as handle:
                    while True:
                        block = response.read(1024 * 1024)
                        if block:
                            handle.write(block)
                        else:
                            break

            actual = sha256_file(temp_path)
            if actual != sha256:
                temp_path.unlink(missing_ok=True)
                raise ValueError("SHA-256 mismatch")
            if expected_size and temp_path.stat().st_size != expected_size:
                temp_path.unlink(missing_ok=True)
                raise ValueError("APK size mismatch")

            os.replace(temp_path, final_path)
            return sha256, "downloaded", None
        except HTTPError as exc:
            if exc.code == 404:
                return sha256, "not_available", None
            temp_path.unlink(missing_ok=True)
            if attempt == 4:
                return sha256, "failed", str(exc)
        except (URLError, OSError, ValueError) as exc:
            temp_path.unlink(missing_ok=True)
            if attempt == 4:
                return sha256, "failed", str(exc)

    return sha256, "failed", "unexpected retry exhaustion"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--workers", type=int, default=10)
    parser.add_argument("--limit", type=int, default=SUCCESS_LIMIT)
    parser.add_argument("--reserve-gb", type=int, default=20)
    parser.add_argument("--max-folder-gb", type=float, default=20.0)
    args = parser.parse_args()

    api_key = os.environ.get("ANDROZOO_API_KEY")
    if not api_key:
        raise SystemExit("ANDROZOO_API_KEY is not set")
    if args.workers > 20:
        raise SystemExit("AndroZoo recommends at most 20 concurrent downloads")
    if args.max_folder_gb <= 0:
        raise SystemExit("--max-folder-gb must be greater than zero")

    args.output.mkdir(parents=True, exist_ok=True)
    progress_path = args.output / "_download_progress.json"
    progress = load_progress(progress_path)
    root = args.output.parent
    zip_paths = sorted(root.glob("Healthcare_APKs-*.zip"))

    merged = merge_existing_archives(args.output, zip_paths)
    if merged:
        print(f"Merged existing archive APKs: {merged}")

    existing = existing_apks(args.output, zip_paths)
    print(f"Existing unique APK hashes: {len(existing)}", flush=True)

    if progress["successful_downloads"] >= args.limit:
        print("500,000-download key budget already reached.")
        return

    remaining = args.limit - progress["successful_downloads"]
    print(f"Remaining key budget: {remaining}", flush=True)

    free_bytes = shutil.disk_usage(args.output).free
    available_disk_bytes = max(0, free_bytes - args.reserve_gb * 1024**3)
    apk_bytes = sum(path.stat().st_size for path in args.output.glob("*.apk"))
    partial_bytes = sum(path.stat().st_size for path in args.output.glob("*.apk.part"))
    folder_budget_bytes = max(
        0,
        int(args.max_folder_gb * 1_000_000_000) - apk_bytes - partial_bytes,
    )
    target_bytes = min(available_disk_bytes, folder_budget_bytes)
    queue_target_bytes = int(target_bytes * 0.9)
    candidates: list[tuple[str, int]] = []
    estimated_bytes = 0
    scanned_rows = 0
    with gzip.open(args.metadata, "rt", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if "sha256" not in (reader.fieldnames or []):
            raise SystemExit("Metadata CSV is missing the sha256 column")
        for row in reader:
            scanned_rows += 1
            if scanned_rows % 1_000_000 == 0:
                print(
                    f"Scanned {scanned_rows:,} metadata rows; "
                    f"queued {len(candidates):,} APKs",
                    flush=True,
                )
            sha256 = (row.get("sha256") or "").upper()
            if not sha256 or sha256 in existing:
                continue
            try:
                expected_size = int(row.get("apk_size") or 0)
            except ValueError:
                expected_size = 0
            if expected_size <= 0 or estimated_bytes + expected_size > target_bytes:
                continue
            candidates.append((sha256, expected_size))
            estimated_bytes += expected_size
            if (
                len(candidates) >= remaining
                or estimated_bytes >= queue_target_bytes
            ):
                break

    print(
        f"Candidates queued: {len(candidates)}; estimated storage: "
        f"{estimated_bytes / 1_000_000_000:.2f} GB; queue target: "
        f"{queue_target_bytes / 1_000_000_000:.2f} GB; folder cap remaining: "
        f"{folder_budget_bytes / 1_000_000_000:.2f} GB; disk available after "
        f"reserve: {available_disk_bytes / 1_000_000_000:.2f} GB; "
        f"metadata rows scanned: "
        f"{scanned_rows:,}",
        flush=True,
    )
    lock = Lock()

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        for offset in range(0, len(candidates), args.workers * 4):
            batch = candidates[offset : offset + args.workers * 4]
            futures = {
                executor.submit(
                    download_one, api_key, sha256, size, args.output
                ): sha256
                for sha256, size in batch
            }

            for future in as_completed(futures):
                sha256 = futures[future]
                _, status, error = future.result()

                with lock:
                    progress["attempted"] += 1
                    progress["last_sha256"] = sha256
                    if status == "downloaded":
                        progress["successful_downloads"] += 1
                    if status == "failed":
                        progress["failures"] += 1
                    save_progress(progress_path, progress)

                if status == "downloaded":
                    print(
                        f"Downloaded {sha256}; successful downloads "
                        f"{progress['successful_downloads']}/{args.limit}",
                        flush=True,
                    )
                elif status == "not_available":
                    print(f"Not available {sha256}", flush=True)
                elif status == "failed":
                    print(f"Failed {sha256}: {error}", flush=True)


if __name__ == "__main__":
    main()
