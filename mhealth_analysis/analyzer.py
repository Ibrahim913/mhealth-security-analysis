"""Manifest-focused static analysis for Android health applications."""

import csv
import hashlib
import json
import logging
import os
import struct
import tempfile
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from androguard.core.apk import APK

logger = logging.getLogger(__name__)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TYPES = ("activity", "activity-alias", "service", "receiver", "provider")
DEFAULT_MAX_APK_SIZE = 512 * 1024 * 1024

SENSITIVE_PERMISSIONS = {
    "location": {
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
    },
    "camera": {"android.permission.CAMERA"},
    "microphone": {"android.permission.RECORD_AUDIO"},
    "contacts": {
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.GET_ACCOUNTS",
    },
    "calendar": {
        "android.permission.READ_CALENDAR",
        "android.permission.WRITE_CALENDAR",
    },
    "health_and_sensors": {
        "android.permission.BODY_SENSORS",
        "android.permission.BODY_SENSORS_BACKGROUND",
        "android.permission.ACTIVITY_RECOGNITION",
        "android.permission.health.READ_HEALTH_DATA_IN_BACKGROUND",
    },
    "calls_and_messages": {
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_PHONE_NUMBERS",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS",
    },
    "media_and_files": {
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
        "android.permission.ACCESS_MEDIA_LOCATION",
    },
}

CSV_FIELDS = (
    "archive",
    "member",
    "apk_sha256",
    "package_name",
    "version_name",
    "version_code",
    "min_sdk",
    "target_sdk",
    "requested_permissions",
    "sensitive_permissions",
    "component_counts",
    "component_review",
    "manifest_settings",
    "review_flags",
    "analysis_error",
)

ANALYSIS_LIMITATIONS = [
    "A declared permission indicates capability requested by the app, not proof "
    "that the app accessed or transmitted the associated data.",
    "Manifest findings do not establish a vulnerability, HIPAA applicability, "
    "or legal/regulatory compliance.",
    "This pass does not analyze DEX data flows, runtime behavior, network traffic, "
    "third-party SDK behavior, or privacy-policy text.",
    "APKs are parsed as data only; the apps are never installed or executed.",
]


def _android_attribute(element: Any, name: str) -> Optional[str]:
    return element.attrib.get(ANDROID_NS + name)


def _parse_android_bool(value: Optional[str]) -> Optional[bool]:
    if value is None:
        return None
    normalized = value.strip().lower()
    if normalized in ("true", "1"):
        return True
    if normalized in ("false", "0"):
        return False
    return None


def _sensitive_permissions(permissions: Iterable[str]) -> Dict[str, List[str]]:
    permission_set = set(permissions)
    findings = {
        category: sorted(permission_set.intersection(names))
        for category, names in SENSITIVE_PERMISSIONS.items()
    }
    if any(permission.startswith("android.permission.health.") for permission in permission_set):
        findings["health_and_sensors"] = sorted(
            set(findings["health_and_sensors"])
            | {
                permission
                for permission in permission_set
                if permission.startswith("android.permission.health.")
            }
        )
    return {category: names for category, names in findings.items() if names}


def _component_review(application: Any, target_sdk: Optional[int]) -> Tuple[Dict[str, int], List[Dict[str, Any]]]:
    counts = {component_type: 0 for component_type in COMPONENT_TYPES}
    review: List[Dict[str, Any]] = []
    app_permission = _android_attribute(application, "permission")

    for component in application:
        component_type = component.tag
        if component_type not in counts:
            continue
        counts[component_type] += 1

        name = _android_attribute(component, "name") or "<unnamed>"
        exported_raw = _android_attribute(component, "exported")
        exported = _parse_android_bool(exported_raw)
        permission = _android_attribute(component, "permission") or app_permission
        has_intent_filter = any(child.tag == "intent-filter" for child in component)
        issues: List[str] = []

        if exported_raw is not None:
            effective_exported = exported
            exported_source = "manifest"
            if exported is None:
                issues.append("invalid_exported_attribute")
        elif component_type == "provider":
            effective_exported = target_sdk <= 16 if target_sdk is not None else None
            exported_source = "platform_default"
            if target_sdk is None:
                issues.append("target_sdk_needed_to_resolve_provider_export_default")
        elif has_intent_filter and target_sdk is not None and target_sdk >= 31:
            effective_exported = None
            exported_source = "missing_required_attribute"
            issues.append("exported_attribute_missing_for_target_31_or_newer")
        elif has_intent_filter and target_sdk is None:
            effective_exported = None
            exported_source = "target_sdk_dependent_default"
            issues.append("target_sdk_needed_to_resolve_export_default")
        else:
            effective_exported = has_intent_filter
            exported_source = "platform_default"

        if effective_exported is True and not permission:
            issues.append("exported_without_declared_permission")

        if issues:
            review.append(
                {
                    "type": component_type,
                    "name": name,
                    "exported": effective_exported,
                    "exported_source": exported_source,
                    "permission": permission,
                    "issues": issues,
                }
            )

    return counts, review


def _analyze_manifest(
    apk_path: str,
    archive_name: str,
    member_name: str,
    apk_sha256: str,
) -> Dict[str, Any]:
    apk = APK(apk_path)
    manifest = apk.get_android_manifest_xml()
    if manifest is None or manifest.tag != "manifest":
        raise ValueError("APK has no parseable Android manifest")

    package_name = manifest.attrib.get("package")
    if not package_name:
        raise ValueError("Android manifest has no package name")

    sdk = manifest.find("uses-sdk")
    min_sdk = _android_attribute(sdk, "minSdkVersion") if sdk is not None else None
    target_sdk = _android_attribute(sdk, "targetSdkVersion") if sdk is not None else None
    try:
        target_sdk_number = int(target_sdk) if target_sdk is not None else None
    except ValueError:
        target_sdk_number = None

    permissions = sorted(
        {
            value
            for element in manifest
            if element.tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m")
            for value in [_android_attribute(element, "name")]
            if value
        }
    )
    sensitive_permissions = _sensitive_permissions(permissions)
    application = manifest.find("application")
    if application is None:
        raise ValueError("Android manifest has no application element")

    component_counts, component_review = _component_review(application, target_sdk_number)
    allow_backup_raw = _android_attribute(application, "allowBackup")
    allow_backup = _parse_android_bool(allow_backup_raw)
    if allow_backup is None and allow_backup_raw is None:
        allow_backup = True
    debuggable_raw = _android_attribute(application, "debuggable")
    debuggable = _parse_android_bool(debuggable_raw)
    cleartext_raw = _android_attribute(application, "usesCleartextTraffic")
    cleartext = _parse_android_bool(cleartext_raw)
    if cleartext is None and cleartext_raw is None:
        cleartext = target_sdk_number is not None and target_sdk_number <= 27
    network_security_config = _android_attribute(application, "networkSecurityConfig")

    flags: List[str] = []
    if sensitive_permissions:
        flags.append("potentially_sensitive_permission_declared")
    if component_review:
        flags.append("component_access_needs_review")
    if allow_backup is True:
        flags.append("backup_allowed")
    if debuggable is True:
        flags.append("debuggable_build_enabled")
    if network_security_config:
        flags.append("network_security_config_needs_review")
    elif cleartext is True:
        flags.append("cleartext_traffic_allowed_by_manifest_or_platform_default")

    return {
        "archive": archive_name,
        "member": member_name,
        "apk_sha256": apk_sha256,
        "package_name": package_name,
        "version_name": apk.get_androidversion_name(),
        "version_code": apk.get_androidversion_code(),
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "requested_permissions": permissions,
        "sensitive_permissions": sensitive_permissions,
        "component_counts": component_counts,
        "component_review": component_review,
        "manifest_settings": {
            "allow_backup": allow_backup,
            "allow_backup_source": "manifest" if allow_backup_raw is not None else "platform_default",
            "debuggable": debuggable,
            "debuggable_source": "manifest" if debuggable_raw is not None else "platform_default",
            "uses_cleartext_traffic": cleartext,
            "uses_cleartext_traffic_source": (
                "manifest"
                if cleartext_raw is not None
                else "target_sdk_default"
                if target_sdk_number is not None
                else "unknown"
            ),
            "network_security_config": network_security_config,
        },
        "review_flags": flags,
        "analysis_error": None,
    }


def _analyze_member(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    archive_name: str,
    max_apk_size: int,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, str]]]:
    if info.file_size > max_apk_size:
        return None, {
            "archive": archive_name,
            "member": info.filename,
            "reason": "APK exceeds configured uncompressed-size limit",
        }

    digest = hashlib.sha256()
    temporary_path: Optional[str] = None
    try:
        descriptor, temporary_path = tempfile.mkstemp(suffix=".apk")
        os.close(descriptor)
        copied = 0
        with archive.open(info, "r") as source, open(temporary_path, "wb") as target:
            while True:
                block = source.read(1024 * 1024)
                if not block:
                    break
                copied += len(block)
                if copied > max_apk_size:
                    raise ValueError("APK exceeded configured size limit while streaming")
                digest.update(block)
                target.write(block)
        if copied != info.file_size:
            raise ValueError(
                f"Archive size mismatch: expected {info.file_size} bytes, read {copied}"
            )
        return (
            _analyze_manifest(temporary_path, archive_name, info.filename, digest.hexdigest()),
            None,
        )
    except (
        OSError,
        EOFError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        struct.error,
        zlib.error,
        zipfile.BadZipFile,
    ) as exc:
        logger.warning("Could not analyze %s in %s: %s", info.filename, archive_name, exc)
        return {
            "archive": archive_name,
            "member": info.filename,
            "apk_sha256": digest.hexdigest() or None,
            "package_name": None,
            "version_name": None,
            "version_code": None,
            "min_sdk": None,
            "target_sdk": None,
            "requested_permissions": [],
            "sensitive_permissions": {},
            "component_counts": {},
            "component_review": [],
            "manifest_settings": {},
            "review_flags": [],
            "analysis_error": f"{type(exc).__name__}: {exc}",
        }, None
    finally:
        if temporary_path and os.path.exists(temporary_path):
            os.remove(temporary_path)


def analyze_archives(
    archive_paths: Iterable[Path],
    max_apk_size: int = DEFAULT_MAX_APK_SIZE,
) -> Dict[str, Any]:
    """Analyze APK manifests inside ZIP archives without extracting the corpus."""
    if max_apk_size <= 0:
        raise ValueError("max_apk_size must be greater than zero")

    apps: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []
    archive_summaries: List[Dict[str, Any]] = []

    for archive_path in archive_paths:
        path = Path(archive_path)
        archive_name = path.name
        with zipfile.ZipFile(path, "r") as archive:
            apk_members = [
                info for info in archive.infolist()
                if not info.is_dir() and info.filename.lower().endswith(".apk")
            ]
            archive_summaries.append(
                {"archive": archive_name, "apk_entries": len(apk_members)}
            )
            for info in apk_members:
                result, skipped_entry = _analyze_member(
                    archive, info, archive_name, max_apk_size
                )
                if result is not None:
                    apps.append(result)
                if skipped_entry is not None:
                    skipped.append(skipped_entry)

    failures = sum(app["analysis_error"] is not None for app in apps)
    package_names = {app["package_name"] for app in apps if app["package_name"]}
    return {
        "schema_version": "1.0",
        "analysis": "android_manifest_static_review",
        "archives": archive_summaries,
        "summary": {
            "apk_entries": sum(item["apk_entries"] for item in archive_summaries),
            "analyzed": len(apps) - failures,
            "failed": failures,
            "skipped": len(skipped),
            "unique_package_names": len(package_names),
        },
        "limitations": ANALYSIS_LIMITATIONS,
        "apps": apps,
        "skipped_entries": skipped,
    }


def _csv_row(app: Dict[str, Any]) -> Dict[str, Any]:
    row: Dict[str, Any] = {}
    for field in CSV_FIELDS:
        value = app.get(field)
        row[field] = (
            json.dumps(value, ensure_ascii=False, sort_keys=True)
            if isinstance(value, (dict, list))
            else value
        )
    return row


def write_reports(report: Dict[str, Any], json_path: Path, csv_path: Path) -> None:
    """Write JSON and CSV reports, replacing each output only after it is complete."""
    json_path = Path(json_path)
    csv_path = Path(csv_path)
    if json_path.resolve() == csv_path.resolve():
        raise ValueError("JSON and CSV reports must use different output paths")
    for output_path in (json_path, csv_path):
        output_path.parent.mkdir(parents=True, exist_ok=True)

    json_temp = None
    csv_temp = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", newline="", dir=str(json_path.parent), delete=False
        ) as json_file:
            json_temp = json_file.name
            json.dump(report, json_file, indent=2, ensure_ascii=False)
            json_file.write("\n")
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", newline="", dir=str(csv_path.parent), delete=False
        ) as csv_file:
            csv_temp = csv_file.name
            writer = csv.DictWriter(csv_file, fieldnames=CSV_FIELDS)
            writer.writeheader()
            writer.writerows(_csv_row(app) for app in report["apps"])
        os.replace(json_temp, json_path)
        json_temp = None
        os.replace(csv_temp, csv_path)
        csv_temp = None
    finally:
        for temporary_path in (json_temp, csv_temp):
            if temporary_path and os.path.exists(temporary_path):
                os.remove(temporary_path)
