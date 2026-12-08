"""Cryptographic integrity & strictly read-only SQLite primitives (ISO/IEC 27037)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
from pathlib import Path
from typing import Optional
from urllib.parse import quote


def compute_file_hashes(path: Path) -> tuple[str, str, int]:
    """Compute (sha256_hex, md5_hex, size_bytes) streaming in 64 KB chunks."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            sha256.update(chunk)
            md5.update(chunk)
            total += len(chunk)
    return sha256.hexdigest(), md5.hexdigest(), total


def compute_sha256_hex(path: Path) -> str:
    sha256 = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            sha256.update(chunk)
    return sha256.hexdigest()


def compute_file_sha256_base64(path: Path, max_bytes: int = 10 * 1024 * 1024) -> Optional[str]:
    """Compute Base64-encoded SHA-256 matching WhatsApp message_media.file_hash."""
    try:
        size = path.stat().st_size
    except OSError:
        return None
    if size <= 0 or size > max_bytes:
        return None
    sha256 = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            sha256.update(chunk)
    return base64.b64encode(sha256.digest()).decode("ascii")


def base64_sha256_to_hex(b64_str: str) -> str:
    """Decode a Base64-encoded 32-byte SHA-256 digest to 64-char lowercase hex (empty if invalid)."""
    cleaned = (b64_str or "").strip()
    if not cleaned:
        return ""
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception:  # noqa: BLE001
        return ""
    if len(raw) != 32:
        return ""
    return raw.hex()


def compute_message_sha256_hex(
    *,
    chat_key: str,
    row_id: int,
    key_id: str,
    from_me: bool,
    timestamp_utc: str,
    raw_message_type: int,
    sender_jid: str = "",
    sender_lid: str = "",
    raw_text: str = "",
    raw_caption: str = "",
    media_path: str = "",
    media_sha256_db_b64: str = "",
    quoted_key_id: str = "",
) -> str:
    """Compute canonical, reproducible SHA-256 hex digest over immutable raw SQLite message fields (v1)."""
    payload = {
        "v": 1,
        "chatKey": chat_key or "",
        "rowId": int(row_id),
        "keyId": key_id or "",
        "fromMe": bool(from_me),
        "timestampUtc": timestamp_utc or "",
        "rawMessageType": int(raw_message_type),
        "senderJid": sender_jid or "",
        "senderLid": sender_lid or "",
        "rawText": raw_text or "",
        "rawCaption": raw_caption or "",
        "mediaPath": media_path or "",
        "mediaSha256DbBase64": media_sha256_db_b64 or "",
        "quotedKeyId": quoted_key_id or "",
    }
    canonical_bytes = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def compute_conversation_sha256_hex(message_hashes: list[str]) -> str:
    """Compute chronological chain SHA-256 hex digest over ordered message hashes."""
    if not message_hashes:
        return hashlib.sha256(b"").hexdigest()
    return hashlib.sha256("\n".join(message_hashes).encode("ascii")).hexdigest()


def derive_crypt15_key(root_key: bytes) -> bytes:
    """Derive 32-byte AES-256 key using RFC 5869 HKDF-SHA256 with info='backup encryption'."""
    if len(root_key) != 32:
        raise ValueError("Root key must be exactly 32 bytes")
    salt = bytes(32)
    prk = hmac.new(salt, root_key, hashlib.sha256).digest()
    okm = hmac.new(prk, b"backup encryption\x01", hashlib.sha256).digest()
    return okm


def open_sqlite_readonly(path: Path) -> sqlite3.Connection:
    """Open SQLite strictly read-only & immutable (never writes -wal/-shm to evidence dir)."""
    resolved = path.resolve()
    posix = resolved.as_posix()
    # On Windows, Path.as_posix() returns "C:/..."; SQLite URI requires "file:/C:/..."
    if not posix.startswith("/"):
        posix = "/" + posix
    uri = f"file:{quote(posix, safe='/:')}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    return conn
