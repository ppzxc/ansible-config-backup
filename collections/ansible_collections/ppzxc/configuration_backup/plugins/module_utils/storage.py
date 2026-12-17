"""Backup object key layout and time helpers (pure Python, standard library only).

Object layout in the backup bucket:
    FortiGate: <device>/<YYYYMMDD>/<device>_<member>_<YYYYMMDDTHHMMSS>.conf
    Cisco:     <cisco_prefix>/<device>/<YYYYMMDD>/<device>_<YYYYMMDDTHHMMSS>.txt

The date folder comes from the timestamp in the object name. Selection of the previous backup
and retention both use that timestamp, never the S3 LastModified value.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta

DEVICE_RE = re.compile(r"^[A-Za-z0-9-]+$")
PREFIX_RE = re.compile(r"^[A-Za-z0-9._/-]*$")
TS_FORMAT = "%Y%m%dT%H%M%S"
TS_RE = r"\d{8}T\d{6}"
FORTIGATE_NAME_RE = re.compile(rf"^(?P<device>[A-Za-z0-9-]+)_(?P<member>[A-Za-z0-9-]+)_(?P<ts>{TS_RE})\.conf$")
CISCO_NAME_RE = re.compile(rf"^(?P<device>[A-Za-z0-9-]+)_(?P<ts>{TS_RE})\.txt$")


class StorageError(ValueError):
    """Invalid device, member, timestamp or object prefix."""


def normalize_member(raw: object) -> str:
    """Sanitize FortiGate responding member to [A-Za-z0-9-] and trim hyphens."""
    value = re.sub(r"[^A-Za-z0-9-]", "-", str(raw or "")).strip("-")
    if not value:
        raise StorageError("member name is empty after normalization")
    return value


def validate_device(device: object) -> str:
    value = str(device or "")
    if not DEVICE_RE.match(value):
        raise StorageError("device must contain only letters, digits and hyphens")
    return value


def normalize_prefix(prefix: object) -> str:
    value = str(prefix or "").strip().strip("/")
    if value and (not PREFIX_RE.match(value) or ".." in value.split("/")):
        raise StorageError("object prefix contains unsupported characters")
    return f"{value}/" if value else ""


def parse_timestamp(timestamp: object) -> datetime:
    value = str(timestamp or "")
    if not re.fullmatch(TS_RE, value):
        raise StorageError("timestamp must be YYYYMMDDTHHMMSS")
    try:
        return datetime.strptime(value, TS_FORMAT)
    except ValueError as exc:
        raise StorageError("timestamp is not a real date/time") from exc


def format_timestamp(value: datetime) -> str:
    return value.strftime(TS_FORMAT)


def date_folder(timestamp: object) -> str:
    parse_timestamp(timestamp)
    return str(timestamp)[:8]


def fortigate_filename(device: object, member: object, timestamp: object) -> str:
    return f"{validate_device(device)}_{normalize_member(member)}_{_checked_ts(timestamp)}.conf"


def cisco_filename(device: object, timestamp: object) -> str:
    return f"{validate_device(device)}_{_checked_ts(timestamp)}.txt"


def fortigate_object_key(device: object, member: object, timestamp: object) -> str:
    dev = validate_device(device)
    return f"{dev}/{date_folder(timestamp)}/{fortigate_filename(dev, member, timestamp)}"


def cisco_object_key(device: object, timestamp: object, prefix: object = "cisco/") -> str:
    dev = validate_device(device)
    return f"{normalize_prefix(prefix)}{dev}/{date_folder(timestamp)}/{cisco_filename(dev, timestamp)}"


def _checked_ts(timestamp: object) -> str:
    parse_timestamp(timestamp)
    return str(timestamp)


def parse_object_basename(name: object) -> dict[str, str]:
    """Return device/member/timestamp for a FortiGate or Cisco backup object basename."""
    base = str(name or "").rsplit("/", 1)[-1]
    m = FORTIGATE_NAME_RE.match(base)
    if m:
        return {**m.groupdict(), "kind": "fortigate"}
    m = CISCO_NAME_RE.match(base)
    if m:
        return {**m.groupdict(), "member": "", "kind": "cisco"}
    raise StorageError("not a backup object name")


def object_timestamp(key: object) -> str:
    return parse_object_basename(key)["ts"]


def device_keys(keys: list[str], device: str, kind: str = "fortigate", prefix: str = "") -> list[str]:
    """Filter object keys belonging to one device, sorted by the timestamp in the basename."""
    want_prefix = normalize_prefix(prefix)
    base_prefix = f"{want_prefix}{device}/"
    out: list[str] = []
    for key in keys:
        if not key.startswith(base_prefix):
            continue
        try:
            parsed = parse_object_basename(key)
        except StorageError:
            continue
        if parsed["kind"] == kind and parsed["device"] == device:
            out.append(key)
    return sorted(out, key=object_timestamp)


def previous_key(keys: list[str], current: object, *, device: str, kind: str = "fortigate") -> str:
    """Immediately preceding key for the same device; member may differ."""
    try:
        current_ts = parse_object_basename(current)["ts"]
    except StorageError:
        return ""
    best_ts, best_key = None, ""
    for key in device_keys(keys, device, kind):
        ts = object_timestamp(key)
        if ts < current_ts and (best_ts is None or ts > best_ts):
            best_ts, best_key = ts, key
    return best_key


def expired_keys(
    keys: list[str],
    *,
    current_timestamp: object,
    retention_days: int,
    device: str,
    kind: str = "fortigate",
    prefix: str = "",
) -> list[str]:
    """Keys for the same device whose basename timestamp is older than the retention window."""
    if int(retention_days) <= 0:
        raise StorageError("retention_days must be positive")
    now = parse_timestamp(current_timestamp)
    cutoff = now - timedelta(days=int(retention_days))
    expired: list[str] = []
    for key in device_keys(keys, device, kind, prefix):
        if parse_timestamp(object_timestamp(key)) < cutoff:
            expired.append(key)
    return expired
