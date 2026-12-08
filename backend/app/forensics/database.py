"""Read-only dual-schema WhatsApp SQLite forensic engine (Legacy & Modern 2023-2026+)."""

from __future__ import annotations

import base64
import hashlib
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import quote

from .integrity import (
    base64_sha256_to_hex,
    compute_file_hashes,
    compute_file_sha256_base64,
    compute_message_sha256_hex,
    open_sqlite_readonly,
)
from .media_resolver import (
    build_avatar_index,
    build_media_file_index,
    extract_avatar_initials,
    get_avatar_color_hex,
    lookup_avatar_in_index,
    resolve_external_media_path,
)

MASKED_BULLET = "\u2219"  # U+2219 used in masked lid_display_name placeholders


def _ms_to_utc_iso(ts_ms: int) -> str:
    if not ts_ms or ts_ms <= 0:
        return ""
    sec = ts_ms / 1000.0 if ts_ms > 10_000_000_000 else float(ts_ms)
    dt = datetime.fromtimestamp(sec, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _ms_to_local_str(ts_ms: int) -> str:
    if not ts_ms or ts_ms <= 0:
        return ""
    sec = ts_ms / 1000.0 if ts_ms > 10_000_000_000 else float(ts_ms)
    dt = datetime.fromtimestamp(sec).astimezone()
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _format_phone_fallback(jid: str) -> str:
    suffix = "@s.whatsapp.net"
    if not jid.endswith(suffix):
        return jid
    digits = jid[: -len(suffix)]
    if len(digits) < 8 or not digits.isdigit():
        return jid
    if digits.startswith("55") and len(digits) in (12, 13):
        ddd = digits[2:4]
        local = digits[4:]
        return f"+55 {ddd} {local[:-4]}-{local[-4:]}"
    return f"+{digits}"


def _extract_vcard_fn(vcard: str) -> str:
    for line in vcard.splitlines():
        line = line.strip("\r")
        if line.startswith("FN:") or line.startswith("FN;"):
            idx = line.find(":")
            if idx != -1 and idx + 1 < len(line):
                return line[idx + 1 :].strip()
    return ""


def _extract_vcard_waid(vcard: str) -> str:
    m = re.search(r"waid=(\d{8,})", vcard, re.IGNORECASE)
    return m.group(1) if m else ""


def _summarize_vcard(vcard: str) -> str:
    fn = _extract_vcard_fn(vcard)
    tel = ""
    for line in vcard.splitlines():
        if "TEL" in line.upper() and ":" in line:
            tel = line.split(":", 1)[1].strip()
            break
    if fn and tel:
        return f"{fn} ({tel})"
    return fn or tel or "[Contato vCard]"


def _map_modern_type(raw_type: int, mime_type: str, file_path: str) -> str:
    mapping = {
        0: "text",
        1: "image",
        23: "image",
        42: "image",
        57: "image",
        2: "audio",
        82: "audio",
        3: "video",
        28: "video",
        43: "video",
        62: "video",
        81: "video",
        4: "contact",
        14: "contact",
        5: "location",
        7: "system",
        36: "system",
        8: "call",
        90: "call",
        9: "file",
        26: "file",
        13: "video",
        15: "revoked",
        64: "revoked",
        16: "location",
        20: "sticker",
        66: "poll",
    }
    if raw_type in mapping:
        return mapping[raw_type]
    mt = (mime_type or "").lower()
    if mt.startswith("image/"):
        return "image"
    if mt.startswith("audio/"):
        return "audio"
    if mt.startswith("video/"):
        return "video"
    if file_path or mt:
        return "file"
    return "text"


def _map_legacy_type(media_wa_type: int, mime_type: str, is_link: bool) -> str:
    mapping = {
        0: "link" if is_link else "text",
        1: "image",
        2: "audio",
        3: "video",
        4: "contact",
        5: "location",
        7: "system",
        8: "call",
        9: "file",
        13: "video",
        15: "revoked",
        16: "location",
        20: "sticker",
        66: "poll",
    }
    if media_wa_type in mapping:
        return mapping[media_wa_type]
    mt = (mime_type or "").lower()
    if mt.startswith("image/"):
        return "image"
    if mt.startswith("audio/"):
        return "audio"
    if mt.startswith("video/"):
        return "video"
    return "text"


class ForensicWhatsAppSession:
    """In-memory read-only forensic case session (zero writes to evidence)."""

    def __init__(
        self,
        db_path: Path,
        wa_db_path: Optional[Path] = None,
        media_root_path: Optional[Path] = None,
        progress_cb: Optional[Callable[[int, str, str], None]] = None,
    ) -> None:
        def report(pct: int, stage: str, detail: str = "") -> None:
            if progress_cb is not None:
                try:
                    progress_cb(pct, stage, detail)
                except Exception:  # noqa: BLE001
                    pass

        self._db_lock = threading.RLock()
        self.db_path = db_path.resolve()
        self.media_root_path = media_root_path.resolve() if media_root_path else None
        self.wa_db_path: Optional[Path] = None

        report(10, "Integridade criptografica", f"Calculando SHA-256 / MD5 de {self.db_path.name}...")
        self.sha256, self.md5, self.file_size = compute_file_hashes(self.db_path)

        report(30, "Conexao somente-leitura", "Abrindo SQLite com mode=ro&immutable=1 + query_only=ON...")
        self.conn = open_sqlite_readonly(self.db_path)

        self._tables: set[str] = set()
        self._columns_cache: dict[str, set[str]] = {}
        self._load_schema_metadata()

        self.modern_schema = self._detect_modern_schema()
        self.owner_push_name = ""
        self.schema_version = ""
        self._load_props()

        # Strictly session-scoped RAM contact store (zero cross-case leakage)
        self.contacts: dict[str, str] = {}
        self.contact_sources: dict[str, str] = {}
        self.wa_sha256 = ""
        self.wa_md5 = ""
        self.wa_size = 0

        report(48, "Resolucao de contatos", "Lendo wa.db, lid_display_name e vCards em RAM...")
        self._load_contacts_db(wa_db_path)
        if self.modern_schema:
            self._harvest_names_from_msgstore()

        report(65, "Indexacao forense", "Indexando avatares, midias e recibos de leitura em RAM...")
        self._avatar_index: dict[str, Path] = build_avatar_index(self.db_path, self.media_root_path)
        self._media_file_index: dict[str, tuple[Path, int]] = build_media_file_index(
            self.db_path, self.media_root_path
        )
        self._media_hash_cache: dict[str, str] = {}
        self._receipt_users: dict[int, tuple[int, int]] = {}
        if self.modern_schema:
            self._preload_all_receipt_users()

        report(82, "Carregando conversas", "Unificando JIDs (@lid / @s.whatsapp.net) e contagens...")
        self.chats: list[dict[str, Any]] = []
        self.chats_by_key: dict[str, dict[str, Any]] = {}
        self._chat_row_ids_by_key: dict[str, list[int]] = {}
        self._chat_sha256_cache: dict[str, str] = {}
        self._load_chats()
        report(100, "Caso pronto", f"{len(self.chats)} conversas carregadas em modo somente-leitura.")

    def close(self) -> None:
        with self._db_lock:
            try:
                self.conn.close()
            except Exception:  # noqa: BLE001
                pass

    def _preload_all_receipt_users(self) -> None:
        if not self.has_table("receipt_user"):
            return
        try:
            rows = self.conn.execute(
                "SELECT message_row_id, MAX(COALESCE(read_timestamp, 0)), MAX(COALESCE(played_timestamp, 0)) "
                "FROM receipt_user GROUP BY message_row_id"
            ).fetchall()
            self._receipt_users = {int(r[0]): (int(r[1] or 0), int(r[2] or 0)) for r in rows}
        except sqlite3.Error:
            self._receipt_users = {}

    def _load_schema_metadata(self) -> None:
        rows = self.conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')").fetchall()
        self._tables = {str(r[0]) for r in rows}

    def has_table(self, name: str) -> bool:
        return name in self._tables

    def has_column(self, table: str, column: str) -> bool:
        if table not in self._tables:
            return False
        if table not in self._columns_cache:
            rows = self.conn.execute(f"PRAGMA table_info('{table}')").fetchall()
            self._columns_cache[table] = {str(r[1]) for r in rows}
        return column in self._columns_cache[table]

    def _detect_modern_schema(self) -> bool:
        has_legacy = (
            self.has_table("messages")
            and self.has_table("message_thumbnails")
            and self.has_table("messages_quotes")
            and self.has_table("messages_links")
            and self.has_column("messages", "quoted_row_id")
            and self.has_column("messages", "media_caption")
        )
        if has_legacy:
            return False
        if self.has_table("message") and self.has_table("chat") and self.has_table("jid"):
            return True
        raise ValueError("Banco SQLite nao reconhecido como msgstore.db do WhatsApp (legado ou moderno).")

    def _load_props(self) -> None:
        if not self.has_table("props"):
            return
        rows = self.conn.execute(
            "SELECT key, value FROM props WHERE key IN ("
            "'user_push_name', "
            "'db-maint/msgstore.db/RECREATE_INVALID_TABLES/last-clean-version', "
            "'db-maint/msgstore.db/CREATE_INDEXES_DEFAULT/last-clean-version')"
        ).fetchall()
        for r in rows:
            k = str(r[0] or "")
            v = str(r[1] or "")
            if k == "user_push_name":
                self.owner_push_name = v
            elif v and (not self.schema_version or k.endswith("RECREATE_INVALID_TABLES/last-clean-version")):
                self.schema_version = v

    def _store_contact(self, jid: str, name: str, source: str, overwrite: bool = False) -> None:
        if not jid or not name:
            return
        if overwrite or jid not in self.contacts:
            self.contacts[jid] = name
            self.contact_sources[jid] = source

    def _load_contacts_db(self, explicit_wa_db: Optional[Path]) -> None:
        candidate = explicit_wa_db
        if candidate is None:
            for name in ("wa.db", "wa.db.crypt15.db"):
                sibling = self.db_path.parent / name
                if sibling.is_file():
                    candidate = sibling
                    break
        if candidate is None or not candidate.is_file():
            return

        self.wa_db_path = candidate.resolve()
        self.wa_sha256, self.wa_md5, self.wa_size = compute_file_hashes(self.wa_db_path)

        wa_conn: Optional[sqlite3.Connection] = None
        try:
            wa_conn = open_sqlite_readonly(self.wa_db_path)
            tables = {
                str(r[0]) for r in wa_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "wa_contacts" in tables:
                rows = wa_conn.execute(
                    "SELECT jid, COALESCE(NULLIF(display_name, ''), NULLIF(wa_name, ''), "
                    "NULLIF(given_name, ''), NULLIF(sort_name, ''), '') FROM wa_contacts"
                ).fetchall()
                for r in rows:
                    self._store_contact(str(r[0] or ""), str(r[1] or ""), "wa.db (wa_contacts)", overwrite=True)
            if "wa_vnames" in tables:
                rows = wa_conn.execute(
                    "SELECT jid, verified_name FROM wa_vnames WHERE verified_name IS NOT NULL AND verified_name != ''"
                ).fetchall()
                for r in rows:
                    self._store_contact(str(r[0] or ""), str(r[1] or ""), "wa.db (wa_vnames)", overwrite=True)
        except Exception:  # noqa: BLE001
            pass
        finally:
            if wa_conn is not None:
                wa_conn.close()

    def _harvest_names_from_msgstore(self) -> None:
        if self.has_table("lid_display_name") and self.has_table("jid"):
            has_jm = self.has_table("jid_map")
            q = (
                "SELECT j_lid.raw_string, j_pn.raw_string, ldn.display_name, ldn.username "
                "FROM lid_display_name ldn "
                "JOIN jid j_lid ON ldn.lid_row_id = j_lid._id "
                "LEFT JOIN jid_map jm ON jm.lid_row_id = ldn.lid_row_id "
                "LEFT JOIN jid j_pn ON jm.jid_row_id = j_pn._id "
                "WHERE (ldn.display_name IS NOT NULL AND ldn.display_name != '') "
                "OR (ldn.username IS NOT NULL AND ldn.username != '')"
                if has_jm
                else "SELECT j_lid.raw_string, '', ldn.display_name, ldn.username "
                "FROM lid_display_name ldn "
                "JOIN jid j_lid ON ldn.lid_row_id = j_lid._id "
                "WHERE (ldn.display_name IS NOT NULL AND ldn.display_name != '') "
                "OR (ldn.username IS NOT NULL AND ldn.username != '')"
            )
            for r in self.conn.execute(q).fetchall():
                lid_jid = str(r[0] or "")
                pn_jid = str(r[1] or "")
                dn = str(r[2] or "")
                un = str(r[3] or "")
                best = dn if (dn and MASKED_BULLET not in dn) else un
                if best:
                    self._store_contact(pn_jid, best, "msgstore.db (lid_display_name)")
                    self._store_contact(lid_jid, best, "msgstore.db (lid_display_name)")

        if self.has_table("message_vcard") and self.has_table("message_vcard_jid") and self.has_table("jid"):
            q = (
                "SELECT j.raw_string, mv.vcard "
                "FROM message_vcard_jid mvj "
                "JOIN message_vcard mv ON mvj.vcard_row_id = mv._id "
                "JOIN jid j ON mvj.vcard_jid_row_id = j._id "
                "WHERE mv.vcard IS NOT NULL AND mv.vcard != ''"
            )
            for r in self.conn.execute(q).fetchall():
                fn = _extract_vcard_fn(str(r[1] or ""))
                if fn:
                    self._store_contact(str(r[0] or ""), fn, "msgstore.db (message_vcard)")

        if self.has_table("message_vcard"):
            for r in self.conn.execute(
                "SELECT vcard FROM message_vcard WHERE vcard IS NOT NULL AND vcard != ''"
            ).fetchall():
                vc = str(r[0] or "")
                fn = _extract_vcard_fn(vc)
                waid = _extract_vcard_waid(vc)
                if fn and waid:
                    self._store_contact(f"{waid}@s.whatsapp.net", fn, "msgstore.db (message_vcard)")

    def _build_chat_entry(
        self,
        key: str,
        subject: str,
        last_ts: int,
        sent_cnt: int,
        recv_cnt: int,
        media_cnt: int = 0,
        media_alert_cnt: int = 0,
        chat_row_ids: Optional[list[int]] = None,
    ) -> dict[str, Any]:
        if key in self.contacts:
            display_name = self.contacts[key]
            name_source = self.contact_sources.get(key, "Registro de contatos (sessao)")
        elif subject:
            display_name = subject
            name_source = "msgstore.db (chat.subject)"
        else:
            display_name = _format_phone_fallback(key)
            name_source = (
                "Formatado visualmente do JID (sem nome na extracao)"
                if display_name != key
                else "JID bruto"
            )

        avatar_path = lookup_avatar_in_index(self._avatar_index, key)
        if avatar_path is not None:
            avatar_source = f"Foto em disco ({avatar_path.name})"
            avatar_url: Optional[str] = f"/api/avatar?jid={quote(key, safe='')}"
        else:
            avatar_source = "Iniciais geradas deterministicamente (foto de perfil ausente na extracao)"
            avatar_url = None

        return {
            "key": key,
            "chatRowIds": list(chat_row_ids or []),
            "contactName": display_name,
            "subject": subject,
            "lastMessageTimestampUtc": _ms_to_utc_iso(last_ts),
            "messagesSent": int(sent_cnt or 0),
            "messagesReceived": int(recv_cnt or 0),
            "mediaCount": int(media_cnt or 0),
            "mediaAlertCount": int(media_alert_cnt or 0),
            "avatarColorHex": get_avatar_color_hex(key),
            "avatarInitials": extract_avatar_initials(display_name, key),
            "avatarUrl": avatar_url,
            "displayNameSource": name_source,
            "avatarSource": avatar_source,
            "messages": [],
        }

    def _lookup_media_index(self, rel_path: str) -> Optional[tuple[Path, int]]:
        rel_key = rel_path.replace("\\", "/").lower()
        resolved = self._media_file_index.get(rel_key)
        if resolved is None and rel_key.startswith("media/"):
            resolved = self._media_file_index.get(rel_key[6:])
        return resolved

    def _load_chats(self) -> None:
        if self.modern_schema:
            missing_by_chat_row_id: dict[int, int] = {}
            if self.has_table("message_media"):
                try:
                    for mr in self.conn.execute(
                        "SELECT m.chat_row_id, mm.file_path "
                        "FROM message_media mm "
                        "JOIN message m ON mm.message_row_id = m._id "
                        "WHERE mm.file_path IS NOT NULL AND mm.file_path != ''"
                    ).fetchall():
                        cid = int(mr[0] or 0)
                        rel = str(mr[1] or "")
                        if not cid or not rel or rel.startswith("/"):
                            continue
                        if self._lookup_media_index(rel) is None:
                            missing_by_chat_row_id[cid] = missing_by_chat_row_id.get(cid, 0) + 1
                except sqlite3.Error:
                    missing_by_chat_row_id = {}

            media_types_sql = "(1, 2, 3, 9, 13, 20, 23, 26, 28, 42, 43, 57, 62, 81, 82)"
            has_jm = self.has_table("jid_map")
            if has_jm:
                q = (
                    "SELECT COALESCE(j_pn.raw_string, j.raw_string) AS resolved_jid, "
                    "MAX(COALESCE(c.subject, '')) AS subject, "
                    "MAX(COALESCE(ms.last_ts, c.sort_timestamp, 0)) AS last_msg_ts, "
                    "SUM(COALESCE(ms.sent_cnt, 0)) AS sent_cnt, "
                    "SUM(COALESCE(ms.recv_cnt, 0)) AS recv_cnt, "
                    "GROUP_CONCAT(c._id, ',') AS chat_ids, "
                    "SUM(COALESCE(ms.media_cnt, 0)) AS media_cnt "
                    "FROM chat c "
                    "JOIN jid j ON c.jid_row_id = j._id "
                    "LEFT JOIN jid_map jm ON jm.lid_row_id = c.jid_row_id "
                    "LEFT JOIN jid j_pn ON jm.jid_row_id = j_pn._id "
                    "LEFT JOIN ( "
                    "  SELECT chat_row_id, MAX(timestamp) AS last_ts, "
                    "         SUM(CASE WHEN from_me = 1 THEN 1 ELSE 0 END) AS sent_cnt, "
                    "         SUM(CASE WHEN from_me = 0 THEN 1 ELSE 0 END) AS recv_cnt, "
                    f"         SUM(CASE WHEN message_type IN {media_types_sql} THEN 1 ELSE 0 END) AS media_cnt, "
                    "         SUM(CASE WHEN message_type != 7 THEN 1 ELSE 0 END) AS non_sys_cnt "
                    "  FROM message GROUP BY chat_row_id "
                    ") ms ON ms.chat_row_id = c._id "
                    "WHERE (c.hidden = 0 OR COALESCE(ms.non_sys_cnt, 0) > 0) "
                    "AND j.raw_string IS NOT NULL AND j.raw_string != '' "
                    "GROUP BY resolved_jid ORDER BY last_msg_ts DESC"
                )
            else:
                q = (
                    "SELECT j.raw_string AS resolved_jid, "
                    "MAX(COALESCE(c.subject, '')) AS subject, "
                    "MAX(COALESCE(ms.last_ts, c.sort_timestamp, 0)) AS last_msg_ts, "
                    "SUM(COALESCE(ms.sent_cnt, 0)) AS sent_cnt, "
                    "SUM(COALESCE(ms.recv_cnt, 0)) AS recv_cnt, "
                    "GROUP_CONCAT(c._id, ',') AS chat_ids, "
                    "SUM(COALESCE(ms.media_cnt, 0)) AS media_cnt "
                    "FROM chat c "
                    "JOIN jid j ON c.jid_row_id = j._id "
                    "LEFT JOIN ( "
                    "  SELECT chat_row_id, MAX(timestamp) AS last_ts, "
                    "         SUM(CASE WHEN from_me = 1 THEN 1 ELSE 0 END) AS sent_cnt, "
                    "         SUM(CASE WHEN from_me = 0 THEN 1 ELSE 0 END) AS recv_cnt, "
                    f"         SUM(CASE WHEN message_type IN {media_types_sql} THEN 1 ELSE 0 END) AS media_cnt, "
                    "         SUM(CASE WHEN message_type != 7 THEN 1 ELSE 0 END) AS non_sys_cnt "
                    "  FROM message GROUP BY chat_row_id "
                    ") ms ON ms.chat_row_id = c._id "
                    "WHERE (c.hidden = 0 OR COALESCE(ms.non_sys_cnt, 0) > 0) "
                    "AND j.raw_string IS NOT NULL AND j.raw_string != '' "
                    "GROUP BY resolved_jid ORDER BY last_msg_ts DESC"
                )
            for r in self.conn.execute(q).fetchall():
                key = str(r[0])
                raw_ids = str(r[5] or "")
                chat_ids = [int(x) for x in raw_ids.split(",") if x.isdigit()]
                alert_cnt = sum(missing_by_chat_row_id.get(cid, 0) for cid in chat_ids)
                entry = self._build_chat_entry(
                    key,
                    str(r[1] or ""),
                    int(r[2] or 0),
                    int(r[3] or 0),
                    int(r[4] or 0),
                    media_cnt=int(r[6] or 0),
                    media_alert_cnt=alert_cnt,
                    chat_row_ids=chat_ids,
                )
                self._chat_row_ids_by_key[key] = chat_ids
                self.chats.append(entry)
                self.chats_by_key[entry["key"]] = entry
        else:
            q = (
                "SELECT cv.raw_string_jid, COALESCE(cv.subject, ''), "
                "COALESCE(MAX(m.timestamp), 0), "
                "SUM(CASE WHEN m.key_from_me = 1 THEN 1 ELSE 0 END), "
                "SUM(CASE WHEN m.key_from_me = 0 THEN 1 ELSE 0 END), "
                "SUM(CASE WHEN m.media_wa_type IN (1, 2, 3, 9, 13, 20) THEN 1 ELSE 0 END) "
                "FROM chat_view cv "
                "LEFT OUTER JOIN messages m ON m.key_remote_jid = cv.raw_string_jid "
                "WHERE cv.hidden = 0 "
                "GROUP BY cv.raw_string_jid, cv.subject "
                "ORDER BY MAX(m.timestamp) DESC"
            )
            for r in self.conn.execute(q).fetchall():
                entry = self._build_chat_entry(
                    str(r[0]),
                    str(r[1] or ""),
                    int(r[2] or 0),
                    int(r[3] or 0),
                    int(r[4] or 0),
                    media_cnt=int(r[5] or 0),
                    media_alert_cnt=0,
                    chat_row_ids=[],
                )
                self.chats.append(entry)
                self.chats_by_key[entry["key"]] = entry

    def get_database_metadata(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "md5": self.md5,
            "fileSizeBytes": self.file_size,
            "ownerPushName": self.owner_push_name or "Perito Forense",
            "schemaVersion": self.schema_version,
            "modernSchema": self.modern_schema,
            "filename": self.db_path.name,
            "accessMode": "SQLITE_OPEN_READONLY + immutable=1 + PRAGMA query_only=ON",
            "mediaRootPath": str(self.media_root_path) if self.media_root_path else "",
            "mediaFilesIndexed": len(self._media_file_index),
            "waDbFilename": self.wa_db_path.name if self.wa_db_path else "",
            "avatarFilesIndexed": len(self._avatar_index),
        }

    def resolve_avatar_path(self, jid_key: str) -> Optional[Path]:
        return lookup_avatar_in_index(self._avatar_index, jid_key)

    def get_chat_messages(
        self,
        chat_key: str,
        limit: int = 500,
        offset: int = 0,
        verify_media_hash: bool = False,
        latest: bool = False,
        around_row_id: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        with self._db_lock:
            if self.modern_schema:
                return self._get_chat_messages_modern(
                    chat_key,
                    limit=limit,
                    offset=offset,
                    verify_media_hash=verify_media_hash,
                    latest=latest,
                    around_row_id=around_row_id,
                )
            return self._get_chat_messages_legacy(
                chat_key, limit=limit, offset=offset, around_row_id=around_row_id
            )

    def verify_media_file(self, rel_path: str, expected_hash_b64: str) -> dict[str, Any]:
        """Verify a single media file's SHA-256 on disk (cached in RAM for instant repeat checks)."""
        expected_hex = base64_sha256_to_hex(expected_hash_b64)
        resolved = resolve_external_media_path(self.db_path, rel_path, self.media_root_path)
        if resolved is None:
            return {
                "diskMediaStatus": "AUSENTE EM DISCO",
                "resolvedDiskPath": "",
                "actualSha256Base64": "",
                "actualSha256Hex": "",
                "expectedSha256Hex": expected_hex,
            }
        disk_file, disk_size = resolved
        cache_key = str(disk_file)
        actual_b64 = self._media_hash_cache.get(cache_key)
        if actual_b64 is None:
            actual_b64 = compute_file_sha256_base64(disk_file, max_bytes=250 * 1024 * 1024)
            if actual_b64 is not None:
                self._media_hash_cache[cache_key] = actual_b64
        if expected_hash_b64 and actual_b64 is not None:
            status = "SHA-256 OK" if actual_b64 == expected_hash_b64 else "HASH DIVERGENTE"
        else:
            status = "PRESENTE"
        return {
            "diskMediaStatus": status,
            "resolvedDiskPath": cache_key,
            "diskSizeBytes": disk_size,
            "actualSha256Base64": actual_b64 or "",
            "actualSha256Hex": base64_sha256_to_hex(actual_b64 or ""),
            "expectedSha256Hex": expected_hex,
        }

    def get_disk_file_sha256_hex(
        self, resolved_disk_path: str, max_bytes: int = 500 * 1024 * 1024
    ) -> str:
        """Compute or return cached lowercase SHA-256 hex digest for a resolved disk media file."""
        if not resolved_disk_path:
            return ""
        cached_b64 = self._media_hash_cache.get(resolved_disk_path)
        if cached_b64 is None:
            disk_path = Path(resolved_disk_path)
            if not disk_path.is_file():
                return ""
            cached_b64 = compute_file_sha256_base64(disk_path, max_bytes=max_bytes)
            if cached_b64 is not None:
                self._media_hash_cache[resolved_disk_path] = cached_b64
        return base64_sha256_to_hex(cached_b64 or "")

    def filter_case_transcription_records(
        self, records: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Return only cached AI transcription records whose SHA-256 belongs to this case."""
        if not records:
            return []

        by_sha: dict[str, dict[str, Any]] = {}
        relpath_hints: set[str] = set()
        for rec in records:
            sha = str(rec.get("audioSha256Hex") or "").strip().lower()
            if len(sha) == 64:
                by_sha[sha] = rec
            rel = str(rec.get("audioFilename") or "").replace("\\", "/").lower()
            if rel:
                relpath_hints.add(rel)

        if not by_sha:
            return []

        matched_shas: set[str] = set()

        if self.modern_schema and self.has_table("message_media"):
            has_fp = self.has_column("message_media", "file_path")
            has_fh = self.has_column("message_media", "file_hash")
            if has_fp or has_fh:
                fp_col = "file_path" if has_fp else "''"
                fh_col = "file_hash" if has_fh else "''"
                where_parts: list[str] = []
                if has_fp:
                    where_parts.append("(file_path IS NOT NULL AND file_path != '')")
                if has_fh:
                    where_parts.append("(file_hash IS NOT NULL AND file_hash != '')")
                sql = f"SELECT DISTINCT {fp_col}, {fh_col} FROM message_media WHERE {' OR '.join(where_parts)}"
                with self._db_lock:
                    rows = self.conn.execute(sql).fetchall()

                for raw_fp, raw_fh in rows:
                    fp = str(raw_fp or "")
                    fh = str(raw_fh or "")
                    db_hex = base64_sha256_to_hex(fh)
                    fp_norm = fp.replace("\\", "/").lower()
                    if not (db_hex in by_sha or fp_norm in relpath_hints):
                        continue

                    if fp and not fp.startswith("/"):
                        resolved = resolve_external_media_path(
                            self.db_path, fp, self.media_root_path
                        )
                        if resolved is not None:
                            disk_hex = self.get_disk_file_sha256_hex(str(resolved[0]))
                            if disk_hex and disk_hex in by_sha:
                                matched_shas.add(disk_hex)
                            # Never trust db_hex if the actual file on disk has a different SHA-256
                            continue

                    if db_hex and db_hex in by_sha:
                        matched_shas.add(db_hex)

        elif (
            not self.modern_schema
            and self.has_table("messages")
            and self.has_column("messages", "media_hash")
        ):
            with self._db_lock:
                rows = self.conn.execute(
                    "SELECT DISTINCT media_hash FROM messages WHERE media_hash IS NOT NULL AND media_hash != ''"
                ).fetchall()
            for (raw_fh,) in rows:
                db_hex = base64_sha256_to_hex(str(raw_fh or ""))
                if db_hex and db_hex in by_sha:
                    matched_shas.add(db_hex)

        return [
            rec
            for rec in records
            if str(rec.get("audioSha256Hex") or "").strip().lower() in matched_shas
        ]

    def _batch_load_polls_and_reactions(
        self, row_ids: list[int]
    ) -> tuple[dict[int, str], dict[int, list[str]]]:
        polls: dict[int, str] = {}
        reactions: dict[int, list[str]] = {}
        if not row_ids:
            return polls, reactions

        has_poll = self.has_table("message_poll_option")
        has_react = self.has_table("message_add_on") and self.has_table("message_add_on_reaction")

        # Chunk IN clauses safely below SQLite's 999 parameter limit
        for i in range(0, len(row_ids), 500):
            chunk = row_ids[i : i + 500]
            placeholders = ",".join("?" for _ in chunk)
            if has_poll:
                try:
                    for r in self.conn.execute(
                        f"SELECT message_row_id, GROUP_CONCAT(option_name || ' (' || vote_total || ')', '\n') "
                        f"FROM message_poll_option WHERE message_row_id IN ({placeholders}) "
                        "GROUP BY message_row_id",
                        tuple(chunk),
                    ).fetchall():
                        polls[int(r[0])] = str(r[1] or "")
                except sqlite3.Error:
                    pass
            if has_react:
                try:
                    for r in self.conn.execute(
                        f"SELECT ma.parent_message_row_id, mar.reaction "
                        f"FROM message_add_on ma "
                        f"JOIN message_add_on_reaction mar ON ma._id = mar.message_add_on_row_id "
                        f"WHERE ma.parent_message_row_id IN ({placeholders}) "
                        "AND mar.reaction IS NOT NULL AND mar.reaction != ''",
                        tuple(chunk),
                    ).fetchall():
                        reactions.setdefault(int(r[0]), []).append(str(r[1]))
                except sqlite3.Error:
                    pass
        return polls, reactions

    def _get_chat_messages_modern(
        self,
        chat_key: str,
        limit: int,
        offset: int,
        verify_media_hash: bool = False,
        latest: bool = False,
        around_row_id: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        chat_ids = self._chat_row_ids_by_key.get(chat_key)
        if not chat_ids:
            return []

        has_jm = self.has_table("jid_map")
        has_media = self.has_table("message_media")
        has_thumb = self.has_table("message_thumbnail")
        has_hash_thumb = self.has_table("media_hash_thumbnail")
        has_loc = self.has_table("message_location")
        has_text = self.has_table("message_text")
        has_quoted = self.has_table("message_quoted")
        has_vcard = self.has_table("message_vcard")
        has_call = self.has_table("message_call_log") and self.has_table("call_log")
        has_fwd = self.has_table("message_forwarded")
        has_edit = self.has_table("message_edit_info")
        has_rev = self.has_table("message_revoked")
        has_eph = self.has_table("message_ephemeral")
        has_vo = self.has_table("message_view_once_media")

        has_trans = has_media and self.has_column("message_media", "raw_transcription_text")
        has_fhash = has_media and self.has_column("message_media", "file_hash")
        has_ehash = has_media and self.has_column("message_media", "enc_file_hash")

        cols = [
            "m._id",
            "COALESCE(m.key_id, '')",
            "COALESCE(m.from_me, 0)",
            "COALESCE(m.status, 0)",
            "COALESCE(m.text_data, '')",
            "COALESCE(m.timestamp, 0)",
            "COALESCE(m.received_timestamp, 0)",
            "COALESCE(m.receipt_server_timestamp, 0)",
            "COALESCE(m.message_type, 0)",
            "COALESCE(m.sort_id, 0)",
            "COALESCE(m.starred, 0)",
            "COALESCE(m.broadcast, 0)",
            "COALESCE(js_pn.raw_string, js.raw_string, '')" if has_jm else "COALESCE(js.raw_string, '')",
            "COALESCE(js.raw_string, '')",
            "COALESCE(mm.mime_type, '')" if has_media else "''",
            "COALESCE(mm.file_size, 0)" if has_media else "0",
            "COALESCE(mm.media_name, '')" if has_media else "''",
            "COALESCE(mm.media_caption, '')" if has_media else "''",
            "COALESCE(mm.media_duration, 0)" if has_media else "0",
            "COALESCE(mm.file_path, '')" if has_media else "''",
            "COALESCE(mm.raw_transcription_text, '')" if has_trans else "''",
            "COALESCE(mm.file_hash, '')" if has_fhash else "''",
            "COALESCE(mm.enc_file_hash, '')" if has_ehash else "''",
            "COALESCE(mt.thumbnail, mht.thumbnail)"
            if (has_thumb and has_hash_thumb and has_media)
            else ("mt.thumbnail" if has_thumb else "NULL"),
            "COALESCE(mloc.latitude, 0.0)" if has_loc else "0.0",
            "COALESCE(mloc.longitude, 0.0)" if has_loc else "0.0",
            "COALESCE(mloc.place_name, '')" if has_loc else "''",
            "COALESCE(mtxt.url, '')" if has_text else "''",
            "COALESCE(mq.key_id, '')" if has_quoted else "''",
            "COALESCE(mq.text_data, '')" if has_quoted else "''",
            "COALESCE(mv.vcard, '')" if has_vcard else "''",
            "COALESCE(cl.video_call, 0)" if has_call else "0",
            "COALESCE(cl.duration, 0)" if has_call else "0",
            "COALESCE(mf.forward_score, 0)" if has_fwd else "0",
            "COALESCE(mei.edited_timestamp, 0)" if has_edit else "0",
            "COALESCE(mei.original_key_id, '')" if has_edit else "''",
            "COALESCE(mrev.revoke_timestamp, 0)" if has_rev else "0",
            "COALESCE(mrev.revoked_key_id, '')" if has_rev else "''",
            "COALESCE(meph.duration, 0)" if has_eph else "0",
            "COALESCE(mvom.state, -1)" if has_vo else "-1",
        ]

        joins = [
            "FROM message m",
            "LEFT JOIN jid js ON m.sender_jid_row_id = js._id",
        ]
        if has_jm:
            joins.append("LEFT JOIN jid_map jms ON jms.lid_row_id = m.sender_jid_row_id")
            joins.append("LEFT JOIN jid js_pn ON jms.jid_row_id = js_pn._id")
        if has_media:
            joins.append("LEFT JOIN message_media mm ON m._id = mm.message_row_id")
        if has_thumb:
            joins.append("LEFT JOIN message_thumbnail mt ON m._id = mt.message_row_id")
        if has_hash_thumb and has_media:
            joins.append("LEFT JOIN media_hash_thumbnail mht ON mm.file_hash = mht.media_hash")
        if has_loc:
            joins.append("LEFT JOIN message_location mloc ON m._id = mloc.message_row_id")
        if has_text:
            joins.append("LEFT JOIN message_text mtxt ON m._id = mtxt.message_row_id")
        if has_quoted:
            joins.append("LEFT JOIN message_quoted mq ON m._id = mq.message_row_id")
        if has_vcard:
            joins.append("LEFT JOIN message_vcard mv ON m._id = mv.message_row_id")
        if has_call:
            joins.append("LEFT JOIN message_call_log mcl ON m._id = mcl.message_row_id")
            joins.append("LEFT JOIN call_log cl ON mcl.call_log_row_id = cl._id")
        if has_fwd:
            joins.append("LEFT JOIN message_forwarded mf ON m._id = mf.message_row_id")
        if has_edit:
            joins.append("LEFT JOIN message_edit_info mei ON m._id = mei.message_row_id")
        if has_rev:
            joins.append("LEFT JOIN message_revoked mrev ON m._id = mrev.message_row_id")
        if has_eph:
            joins.append("LEFT JOIN message_ephemeral meph ON m._id = meph.message_row_id")
        if has_vo:
            joins.append("LEFT JOIN message_view_once_media mvom ON m._id = mvom.message_row_id")

        placeholders = ",".join("?" for _ in chat_ids)
        base_select = f"SELECT {', '.join(cols)} {' '.join(joins)} WHERE m.chat_row_id IN ({placeholders}) "
        if around_row_id is not None:
            half = max(1, limit // 2)
            before_sql = f"{base_select} AND m._id <= ? ORDER BY m.timestamp DESC, m._id DESC LIMIT ?"
            before_rows = self.conn.execute(before_sql, (*chat_ids, around_row_id, half)).fetchall()
            before_rows.reverse()
            rem = max(0, limit - len(before_rows))
            after_rows: list[Any] = []
            if rem > 0:
                after_sql = f"{base_select} AND m._id > ? ORDER BY m.timestamp ASC, m._id ASC LIMIT ?"
                after_rows = self.conn.execute(after_sql, (*chat_ids, around_row_id, rem)).fetchall()
            rows = [*before_rows, *after_rows]
        else:
            order_dir = "DESC" if latest else "ASC"
            sql = f"{base_select} ORDER BY m.timestamp {order_dir}, m._id {order_dir} LIMIT ? OFFSET ?"
            rows = self.conn.execute(sql, (*chat_ids, limit, offset)).fetchall()
            if latest:
                rows.reverse()

        row_ids = [int(r[0]) for r in rows]
        polls_map, reactions_map = self._batch_load_polls_and_reactions(row_ids)

        messages: list[dict[str, Any]] = []
        for r in rows:
            row_id = int(r[0])
            raw_key_id = str(r[1] or "")
            key_id = raw_key_id or f"ROW_{row_id}"
            from_me = bool(r[2])
            status = int(r[3] or 0)
            raw_text = str(r[4] or "")
            text_data = raw_text
            ts_ms = int(r[5] or 0)
            recv_ts = int(r[6] or 0)
            srv_ts = int(r[7] or 0)
            raw_type = int(r[8] or 0)
            sort_id = int(r[9] or 0)
            starred = bool(r[10])
            broadcast = bool(r[11])
            remote_res = str(r[12] or "")
            raw_sender = str(r[13] or "")
            sender_lid = raw_sender if raw_sender.endswith("@lid") else ""
            mime_type = str(r[14] or "")
            media_size = int(r[15] or 0)
            media_name = str(r[16] or "")
            raw_caption = str(r[17] or "")
            media_caption = raw_caption
            media_duration = int(r[18] or 0)
            file_path = str(r[19] or "")
            transcription = str(r[20] or "")
            file_hash = str(r[21] or "")
            enc_hash = str(r[22] or "")
            thumb_blob = r[23]
            lat = float(r[24] or 0.0)
            lon = float(r[25] or 0.0)
            place_name = str(r[26] or "")
            link_url = str(r[27] or "")
            quoted_key = str(r[28] or "")
            quoted_text = str(r[29] or "")
            vcard = str(r[30] or "")
            call_video = bool(r[31])
            call_dur = int(r[32] or 0)
            poll_text = polls_map.get(row_id, "")
            reactions = reactions_map.get(row_id, [])
            forward_score = int(r[33] or 0)
            edited_ts = int(r[34] or 0)
            original_key_id = str(r[35] or "")
            revoke_ts = int(r[36] or 0)
            revoked_key_id = str(r[37] or "")
            ephemeral_dur = int(r[38] or 0)
            view_once = int(r[39] if r[39] is not None else -1)

            ts_utc = _ms_to_utc_iso(ts_ms)
            message_sha256 = compute_message_sha256_hex(
                chat_key=chat_key,
                row_id=row_id,
                key_id=raw_key_id,
                from_me=from_me,
                timestamp_utc=ts_utc,
                raw_message_type=raw_type,
                sender_jid=remote_res,
                sender_lid=sender_lid,
                raw_text=raw_text,
                raw_caption=raw_caption,
                media_path=file_path,
                media_sha256_db_b64=file_hash,
                quoted_key_id=quoted_key,
            )

            kind = _map_modern_type(raw_type, mime_type, file_path)
            if kind in ("image", "video", "file", "audio", "sticker") and text_data:
                if not media_caption:
                    media_caption = text_data
                text_data = ""

            if kind == "contact" and vcard:
                text_data = _summarize_vcard(vcard)
            elif kind == "call":
                label = "Chamada de video" if call_video else "Chamada de voz"
                text_data = f"{label} ({call_dur}s)" if call_dur > 0 else label
            elif kind == "poll" and poll_text:
                text_data = f"{text_data}\n{poll_text}".strip()
            elif kind == "revoked" and not text_data:
                text_data = "[ Mensagem apagada ]"

            read_ts, played_ts = self._receipt_users.get(row_id, (0, 0))

            disk_status = ""
            resolved_disk_path = ""
            file_uri = ""
            disk_b64 = ""
            disk_hex = ""
            db_hex = base64_sha256_to_hex(file_hash)
            if file_path and not file_path.startswith("/"):
                resolved = resolve_external_media_path(self.db_path, file_path, self.media_root_path)
                if resolved is not None:
                    disk_file, disk_size = resolved
                    resolved_disk_path = str(disk_file)
                    file_uri = f"/api/media?path={quote(file_path, safe='')}"
                    cached_b64 = self._media_hash_cache.get(resolved_disk_path)
                    inline_limit = 50 * 1024 * 1024 if verify_media_hash else 2 * 1024 * 1024
                    if cached_b64 is None and disk_size <= inline_limit:
                        cached_b64 = compute_file_sha256_base64(disk_file, max_bytes=inline_limit)
                        if cached_b64 is not None:
                            self._media_hash_cache[resolved_disk_path] = cached_b64
                    if cached_b64 is not None:
                        disk_b64 = cached_b64
                        disk_hex = base64_sha256_to_hex(cached_b64)
                    if file_hash:
                        if cached_b64 is not None:
                            disk_status = "SHA-256 OK" if cached_b64 == file_hash else "HASH DIVERGENTE"
                        else:
                            disk_status = "PRESENTE"
                    else:
                        disk_status = "PRESENTE"
                else:
                    disk_status = "AUSENTE EM DISCO"

            thumb_b64 = ""
            if isinstance(thumb_blob, (bytes, bytearray)) and len(thumb_blob) > 0:
                thumb_b64 = base64.b64encode(bytes(thumb_blob)).decode("ascii")

            location_str = ""
            if kind == "location" and (lat != 0.0 or lon != 0.0):
                location_str = f"{lat:.6f}, {lon:.6f}" + (f" ({place_name})" if place_name else "")

            msg_obj: dict[str, Any] = {
                "id": key_id,
                "timestamp": ts_utc,
                "fromMe": from_me,
                "type": "link" if (kind == "text" and link_url) else kind,
                "text": text_data or (f"[Respondendo a: {quoted_text}]" if quoted_text and not media_caption else ""),
                "caption": media_caption or None,
                "link": link_url or None,
                "name": media_name or None,
                "filename": file_path or None,
                "image": thumb_b64 or None,
                "duration": media_duration or None,
                "location": location_str or None,
                "remoteResource": remote_res or None,
                "remoteResourceDisplayName": self.contacts.get(remote_res) if remote_res else None,
                "quotedMessageId": quoted_key or None,
                "reactions": reactions,
                "forensicMetadata": {
                    "rowId": row_id,
                    "sortId": sort_id,
                    "rawMessageType": raw_type,
                    "status": status,
                    "starred": starred,
                    "broadcast": broadcast,
                    "forwardScore": forward_score,
                    "messageSha256Hex": message_sha256,
                    "messageHashAlgorithm": "SHA-256(canonical-utf8-json-v1)",
                    "receivedTimestampUtc": _ms_to_utc_iso(recv_ts) or None,
                    "receiptServerTimestampUtc": _ms_to_utc_iso(srv_ts) or None,
                    "readTimestampUtc": _ms_to_utc_iso(read_ts) or None,
                    "playedTimestampUtc": _ms_to_utc_iso(played_ts) or None,
                    "editedTimestampUtc": _ms_to_utc_iso(edited_ts) or None,
                    "revokeTimestampUtc": _ms_to_utc_iso(revoke_ts) or None,
                    "ephemeralDuration": ephemeral_dur or None,
                    "viewOnceState": view_once if view_once >= 0 else None,
                    "senderLid": sender_lid or None,
                    "mimeType": mime_type or None,
                    "mediaSize": media_size or None,
                    "mediaFileHashSha256Base64": file_hash or None,
                    "mediaFileHashSha256Hex": db_hex or None,
                    "mediaDiskSha256Base64": disk_b64 or None,
                    "mediaDiskSha256Hex": disk_hex or None,
                    "mediaEncHashBase64": enc_hash or None,
                    "diskMediaStatus": disk_status or None,
                    "resolvedDiskPath": resolved_disk_path or None,
                    "fileUri": file_uri or None,
                    "transcription": transcription or None,
                    "originalKeyId": original_key_id or None,
                    "revokedKeyId": revoked_key_id or None,
                    "timestampLocal": _ms_to_local_str(ts_ms),
                },
            }
            messages.append(msg_obj)

        return messages

    def compute_fast_report_stats(
        self,
        full_media_hash: bool = False,
        max_anomalies: int = 500,
    ) -> tuple[dict[str, int], list[dict[str, Any]]]:
        """Single-pass SQL aggregation for ISO Chain-of-Custody reports (< 1.5s on 165k+ msgs)."""
        stats = {
            "totalChats": len(self.chats),
            "totalMessages": 0,
            "totalSent": 0,
            "totalReceived": 0,
            "totalForwarded": 0,
            "totalEdited": 0,
            "totalRevoked": 0,
            "totalEphemeral": 0,
            "totalViewOnce": 0,
            "totalWithSenderLid": 0,
            "mediaSha256Ok": 0,
            "mediaHashDivergent": 0,
            "mediaPresentNoHash": 0,
            "mediaMissingOnDisk": 0,
        }
        anomalies: list[dict[str, Any]] = []

        with self._db_lock:
            if self.modern_schema:
                r = self.conn.execute(
                    "SELECT COUNT(*), "
                    "SUM(CASE WHEN from_me = 1 THEN 1 ELSE 0 END), "
                    "SUM(CASE WHEN from_me = 0 THEN 1 ELSE 0 END), "
                    "SUM(CASE WHEN message_type IN (15, 64) THEN 1 ELSE 0 END) "
                    "FROM message"
                ).fetchone()
                if r:
                    stats["totalMessages"] = int(r[0] or 0)
                    stats["totalSent"] = int(r[1] or 0)
                    stats["totalReceived"] = int(r[2] or 0)
                    stats["totalRevoked"] = int(r[3] or 0)

                def _count_sql(sql_str: str) -> int:
                    try:
                        row = self.conn.execute(sql_str).fetchone()
                        return int(row[0] or 0) if row else 0
                    except sqlite3.Error:
                        return 0

                if self.has_table("message_forwarded"):
                    stats["totalForwarded"] = _count_sql(
                        "SELECT COUNT(*) FROM message_forwarded WHERE COALESCE(forward_score, 0) > 0"
                    )
                if self.has_table("message_edit_info"):
                    stats["totalEdited"] = _count_sql(
                        "SELECT COUNT(*) FROM message_edit_info WHERE COALESCE(edited_timestamp, 0) > 0"
                    )
                if self.has_table("message_revoked"):
                    rev_tbl = _count_sql("SELECT COUNT(*) FROM message_revoked")
                    stats["totalRevoked"] = max(stats["totalRevoked"], rev_tbl)
                if self.has_table("message_ephemeral"):
                    stats["totalEphemeral"] = _count_sql(
                        "SELECT COUNT(*) FROM message_ephemeral WHERE COALESCE(duration, 0) > 0"
                    )
                if self.has_table("message_view_once_media"):
                    stats["totalViewOnce"] = _count_sql("SELECT COUNT(*) FROM message_view_once_media")
                if self.has_table("jid"):
                    stats["totalWithSenderLid"] = _count_sql(
                        "SELECT COUNT(*) FROM message m JOIN jid j ON m.sender_jid_row_id = j._id "
                        "WHERE j.raw_string LIKE '%@lid'"
                    )

                if self.has_table("message_media"):
                    has_jm = self.has_table("jid_map")
                    has_fhash = self.has_column("message_media", "file_hash")
                    jid_expr = "COALESCE(j_pn.raw_string, j.raw_string)" if has_jm else "j.raw_string"
                    jm_join = (
                        "LEFT JOIN jid_map jm ON jm.lid_row_id = c.jid_row_id "
                        "LEFT JOIN jid j_pn ON jm.jid_row_id = j_pn._id "
                        if has_jm
                        else ""
                    )
                    q = (
                        f"SELECT m._id, COALESCE(m.key_id, ''), COALESCE(m.timestamp, 0), {jid_expr}, "
                        f"COALESCE(mm.file_path, ''), {'COALESCE(mm.file_hash, \'\')' if has_fhash else '\'\''} "
                        "FROM message_media mm "
                        "JOIN message m ON mm.message_row_id = m._id "
                        "JOIN chat c ON m.chat_row_id = c._id "
                        "JOIN jid j ON c.jid_row_id = j._id "
                        f"{jm_join}"
                        "WHERE mm.file_path IS NOT NULL AND mm.file_path != ''"
                    )
                    media_rows = self.conn.execute(q).fetchall()
                    media_index = self._media_file_index
                    should_hash_disk = full_media_hash or len(media_rows) <= 50
                    max_hash_bytes = 50 * 1024 * 1024 if full_media_hash else 10 * 1024 * 1024
                    for mr in media_rows:
                        rel = str(mr[4] or "")
                        if not rel or rel.startswith("/"):
                            continue
                        fhash = str(mr[5] or "")
                        ckey = str(mr[3] or "")
                        chat_info = self.chats_by_key.get(ckey)
                        cname = chat_info["contactName"] if chat_info else ckey
                        rel_key = rel.replace("\\", "/").lower()
                        resolved = media_index.get(rel_key)
                        if resolved is None and rel_key.startswith("media/"):
                            resolved = media_index.get(rel_key[6:])
                        if resolved is None and not media_index:
                            resolved = resolve_external_media_path(self.db_path, rel, self.media_root_path)
                        if resolved is None:
                            stats["mediaMissingOnDisk"] += 1
                            if len(anomalies) < max_anomalies:
                                anomalies.append(
                                    {
                                        "chatKey": ckey,
                                        "chatName": cname,
                                        "rowId": int(mr[0]),
                                        "keyId": str(mr[1] or ""),
                                        "timestampUtc": _ms_to_utc_iso(int(mr[2] or 0)),
                                        "mediaPath": rel,
                                        "expectedSha256": fhash,
                                        "expectedSha256Hex": base64_sha256_to_hex(fhash),
                                        "actualSha256Hex": "",
                                        "diskStatus": "AUSENTE EM DISCO",
                                    }
                                )
                            continue

                        disk_file, disk_size = resolved
                        cache_key = str(disk_file)
                        if fhash:
                            actual = self._media_hash_cache.get(cache_key)
                            if actual is None and should_hash_disk and disk_size <= max_hash_bytes:
                                actual = compute_file_sha256_base64(disk_file, max_bytes=max_hash_bytes)
                                if actual is not None:
                                    self._media_hash_cache[cache_key] = actual
                            if actual is None:
                                stats["mediaPresentNoHash"] += 1
                            elif actual == fhash:
                                stats["mediaSha256Ok"] += 1
                            else:
                                stats["mediaHashDivergent"] += 1
                                if len(anomalies) < max_anomalies:
                                    anomalies.append(
                                        {
                                            "chatKey": ckey,
                                            "chatName": cname,
                                            "rowId": int(mr[0]),
                                            "keyId": str(mr[1] or ""),
                                            "timestampUtc": _ms_to_utc_iso(int(mr[2] or 0)),
                                            "mediaPath": rel,
                                            "expectedSha256": fhash,
                                            "expectedSha256Hex": base64_sha256_to_hex(fhash),
                                            "actualSha256Hex": base64_sha256_to_hex(actual),
                                            "diskStatus": "HASH DIVERGENTE",
                                        }
                                    )
                        else:
                            stats["mediaPresentNoHash"] += 1
            else:
                r = self.conn.execute(
                    "SELECT COUNT(*), "
                    "SUM(CASE WHEN key_from_me = 1 THEN 1 ELSE 0 END), "
                    "SUM(CASE WHEN key_from_me = 0 THEN 1 ELSE 0 END) "
                    "FROM messages"
                ).fetchone()
                if r:
                    stats["totalMessages"] = int(r[0] or 0)
                    stats["totalSent"] = int(r[1] or 0)
                    stats["totalReceived"] = int(r[2] or 0)

        return stats, anomalies

    def compute_conversation_and_media_digests(
        self,
        full_media_hash: bool = False,
        max_chats: int = 500,
        max_media_entries: int = 500,
    ) -> dict[str, Any]:
        """Compute streaming SHA-256 chain digests per conversation + cryptographic media manifest."""
        chat_hashers: dict[str, Any] = {}
        chat_counts: dict[str, int] = {}
        media_manifest: list[dict[str, Any]] = []
        total_media_records = 0

        with self._db_lock:
            if self.modern_schema:
                has_jm = self.has_table("jid_map")
                has_media = self.has_table("message_media")
                has_quoted = self.has_table("message_quoted")
                has_fhash = has_media and self.has_column("message_media", "file_hash")
                chat_jid_expr = "COALESCE(j_pn.raw_string, j.raw_string)" if has_jm else "j.raw_string"
                sender_jid_expr = (
                    "COALESCE(js_pn.raw_string, js.raw_string, '')"
                    if has_jm
                    else "COALESCE(js.raw_string, '')"
                )

                joins = [
                    "FROM message m",
                    "JOIN chat c ON m.chat_row_id = c._id",
                    "JOIN jid j ON c.jid_row_id = j._id",
                    "LEFT JOIN jid js ON m.sender_jid_row_id = js._id",
                ]
                if has_jm:
                    joins.append("LEFT JOIN jid_map jm ON jm.lid_row_id = c.jid_row_id")
                    joins.append("LEFT JOIN jid j_pn ON jm.jid_row_id = j_pn._id")
                    joins.append("LEFT JOIN jid_map jms ON jms.lid_row_id = m.sender_jid_row_id")
                    joins.append("LEFT JOIN jid js_pn ON jms.jid_row_id = js_pn._id")
                if has_media:
                    joins.append("LEFT JOIN message_media mm ON m._id = mm.message_row_id")
                if has_quoted:
                    joins.append("LEFT JOIN message_quoted mq ON m._id = mq.message_row_id")

                sql = (
                    f"SELECT {chat_jid_expr} AS ckey, m._id, COALESCE(m.key_id, ''), "
                    "COALESCE(m.from_me, 0), COALESCE(m.timestamp, 0), COALESCE(m.message_type, 0), "
                    f"{sender_jid_expr}, COALESCE(js.raw_string, ''), COALESCE(m.text_data, ''), "
                    f"{'COALESCE(mm.media_caption, \'\')' if has_media else '\'\''}, "
                    f"{'COALESCE(mm.file_path, \'\')' if has_media else '\'\''}, "
                    f"{'COALESCE(mm.file_hash, \'\')' if has_fhash else '\'\''}, "
                    f"{'COALESCE(mq.key_id, \'\')' if has_quoted else '\'\''}, "
                    f"{'COALESCE(mm.mime_type, \'\')' if has_media else '\'\''} "
                    f"{' '.join(joins)} "
                    "ORDER BY m.timestamp ASC, m._id ASC"
                )
                cur = self.conn.execute(sql)
                max_disk_bytes = 50 * 1024 * 1024 if full_media_hash else 2 * 1024 * 1024
                for r in cur:
                    ckey = str(r[0] or "")
                    if ckey not in self.chats_by_key:
                        continue
                    row_id = int(r[1])
                    raw_key_id = str(r[2] or "")
                    from_me = bool(r[3])
                    ts_ms = int(r[4] or 0)
                    ts_utc = _ms_to_utc_iso(ts_ms)
                    raw_type = int(r[5] or 0)
                    remote_res = str(r[6] or "")
                    raw_sender = str(r[7] or "")
                    sender_lid = raw_sender if raw_sender.endswith("@lid") else ""
                    raw_text = str(r[8] or "")
                    raw_caption = str(r[9] or "")
                    file_path = str(r[10] or "")
                    file_hash = str(r[11] or "")
                    quoted_key = str(r[12] or "")
                    mime_type = str(r[13] or "")

                    msg_sha = compute_message_sha256_hex(
                        chat_key=ckey,
                        row_id=row_id,
                        key_id=raw_key_id,
                        from_me=from_me,
                        timestamp_utc=ts_utc,
                        raw_message_type=raw_type,
                        sender_jid=remote_res,
                        sender_lid=sender_lid,
                        raw_text=raw_text,
                        raw_caption=raw_caption,
                        media_path=file_path,
                        media_sha256_db_b64=file_hash,
                        quoted_key_id=quoted_key,
                    )
                    h = chat_hashers.get(ckey)
                    if h is None:
                        h = hashlib.sha256()
                        chat_hashers[ckey] = h
                        chat_counts[ckey] = 0
                    else:
                        h.update(b"\n")
                    h.update(msg_sha.encode("ascii"))
                    chat_counts[ckey] += 1

                    if file_path and not file_path.startswith("/"):
                        total_media_records += 1
                        if len(media_manifest) < max_media_entries:
                            resolved = self._lookup_media_index(file_path)
                            if resolved is None and not self._media_file_index:
                                resolved = resolve_external_media_path(
                                    self.db_path, file_path, self.media_root_path
                                )
                            disk_hex = ""
                            disk_status = "AUSENTE EM DISCO"
                            if resolved is not None:
                                disk_file, disk_size = resolved
                                cache_key = str(disk_file)
                                actual_b64 = self._media_hash_cache.get(cache_key)
                                if actual_b64 is None and disk_size <= max_disk_bytes:
                                    actual_b64 = compute_file_sha256_base64(
                                        disk_file, max_bytes=max_disk_bytes
                                    )
                                    if actual_b64 is not None:
                                        self._media_hash_cache[cache_key] = actual_b64
                                if actual_b64 is not None:
                                    disk_hex = base64_sha256_to_hex(actual_b64)
                                if file_hash:
                                    if actual_b64 is not None:
                                        disk_status = (
                                            "SHA-256 OK" if actual_b64 == file_hash else "HASH DIVERGENTE"
                                        )
                                    else:
                                        disk_status = "PRESENTE"
                                else:
                                    disk_status = "PRESENTE"

                            chat_info = self.chats_by_key.get(ckey)
                            media_manifest.append(
                                {
                                    "chatKey": ckey,
                                    "chatName": chat_info["contactName"] if chat_info else ckey,
                                    "rowId": row_id,
                                    "timestampUtc": ts_utc,
                                    "mediaType": _map_modern_type(raw_type, mime_type, file_path),
                                    "mediaPath": file_path,
                                    "sha256DbBase64": file_hash,
                                    "sha256DbHex": base64_sha256_to_hex(file_hash),
                                    "sha256DiskHex": disk_hex,
                                    "diskStatus": disk_status,
                                }
                            )
            else:
                has_hash = self.has_column("messages", "media_hash")
                cur = self.conn.execute(
                    "SELECT m.key_remote_jid, m._id, COALESCE(m.key_id, ''), COALESCE(m.key_from_me, 0), "
                    "COALESCE(m.timestamp, 0), COALESCE(m.media_wa_type, 0), COALESCE(m.remote_resource, ''), "
                    "COALESCE(m.data, ''), COALESCE(m.media_caption, ''), COALESCE(mq.key_id, ''), "
                    f"{'COALESCE(m.media_hash, \'\')' if has_hash else '\'\''} "
                    "FROM messages m "
                    "LEFT JOIN messages_quotes mq ON m.quoted_row_id = mq._id "
                    "ORDER BY m.timestamp ASC, m._id ASC"
                )
                for r in cur:
                    ckey = str(r[0] or "")
                    if ckey not in self.chats_by_key:
                        continue
                    msg_sha = compute_message_sha256_hex(
                        chat_key=ckey,
                        row_id=int(r[1]),
                        key_id=str(r[2] or ""),
                        from_me=bool(r[3]),
                        timestamp_utc=_ms_to_utc_iso(int(r[4] or 0)),
                        raw_message_type=int(r[5] or 0),
                        sender_jid=str(r[6] or ""),
                        sender_lid="",
                        raw_text=str(r[7] or ""),
                        raw_caption=str(r[8] or ""),
                        media_path="",
                        media_sha256_db_b64=str(r[10] or ""),
                        quoted_key_id=str(r[9] or ""),
                    )
                    h = chat_hashers.get(ckey)
                    if h is None:
                        h = hashlib.sha256()
                        chat_hashers[ckey] = h
                        chat_counts[ckey] = 0
                    else:
                        h.update(b"\n")
                    h.update(msg_sha.encode("ascii"))
                    chat_counts[ckey] += 1

        all_digests: list[dict[str, Any]] = []
        for chat in self.chats:
            ckey = chat["key"]
            h = chat_hashers.get(ckey)
            digest_hex = h.hexdigest() if h is not None else hashlib.sha256(b"").hexdigest()
            self._chat_sha256_cache[ckey] = digest_hex
            chat["conversationSha256Hex"] = digest_hex
            all_digests.append(
                {
                    "chatKey": ckey,
                    "chatRowIds": chat.get("chatRowIds") or [],
                    "contactName": chat.get("contactName") or ckey,
                    "messageCount": chat_counts.get(ckey, 0),
                    "conversationSha256Hex": digest_hex,
                }
            )

        global_h = hashlib.sha256()
        for idx, item in enumerate(sorted(all_digests, key=lambda d: d["chatKey"])):
            if idx > 0:
                global_h.update(b"\n")
            global_h.update(f"{item['chatKey']}:{item['conversationSha256Hex']}".encode("utf-8"))

        all_digests.sort(key=lambda d: (-int(d["messageCount"]), str(d["chatKey"])))

        return {
            "globalMessagesSha256Hex": global_h.hexdigest(),
            "totalConversationsHashed": len(all_digests),
            "conversationDigests": all_digests[:max_chats],
            "totalMediaRecords": total_media_records,
            "mediaManifestTruncated": total_media_records > len(media_manifest),
            "mediaManifest": media_manifest,
        }

    def get_chat_conversation_sha256(self, chat_key: str) -> str:
        """Compute (and cache) chronological SHA-256 chain digest for a single conversation."""
        cached = self._chat_sha256_cache.get(chat_key)
        if cached:
            return cached

        h = hashlib.sha256()
        count = 0
        with self._db_lock:
            if self.modern_schema:
                chat_ids = self._chat_row_ids_by_key.get(chat_key) or []
                if chat_ids:
                    has_jm = self.has_table("jid_map")
                    has_media = self.has_table("message_media")
                    has_quoted = self.has_table("message_quoted")
                    has_fhash = has_media and self.has_column("message_media", "file_hash")
                    sender_jid_expr = (
                        "COALESCE(js_pn.raw_string, js.raw_string, '')"
                        if has_jm
                        else "COALESCE(js.raw_string, '')"
                    )
                    joins = [
                        "FROM message m",
                        "LEFT JOIN jid js ON m.sender_jid_row_id = js._id",
                    ]
                    if has_jm:
                        joins.append("LEFT JOIN jid_map jms ON jms.lid_row_id = m.sender_jid_row_id")
                        joins.append("LEFT JOIN jid js_pn ON jms.jid_row_id = js_pn._id")
                    if has_media:
                        joins.append("LEFT JOIN message_media mm ON m._id = mm.message_row_id")
                    if has_quoted:
                        joins.append("LEFT JOIN message_quoted mq ON m._id = mq.message_row_id")
                    placeholders = ",".join("?" for _ in chat_ids)
                    sql = (
                        "SELECT m._id, COALESCE(m.key_id, ''), COALESCE(m.from_me, 0), "
                        f"COALESCE(m.timestamp, 0), COALESCE(m.message_type, 0), {sender_jid_expr}, "
                        "COALESCE(js.raw_string, ''), COALESCE(m.text_data, ''), "
                        f"{'COALESCE(mm.media_caption, \'\')' if has_media else '\'\''}, "
                        f"{'COALESCE(mm.file_path, \'\')' if has_media else '\'\''}, "
                        f"{'COALESCE(mm.file_hash, \'\')' if has_fhash else '\'\''}, "
                        f"{'COALESCE(mq.key_id, \'\')' if has_quoted else '\'\''} "
                        f"{' '.join(joins)} WHERE m.chat_row_id IN ({placeholders}) "
                        "ORDER BY m.timestamp ASC, m._id ASC"
                    )
                    for r in self.conn.execute(sql, tuple(chat_ids)):
                        raw_sender = str(r[6] or "")
                        msg_sha = compute_message_sha256_hex(
                            chat_key=chat_key,
                            row_id=int(r[0]),
                            key_id=str(r[1] or ""),
                            from_me=bool(r[2]),
                            timestamp_utc=_ms_to_utc_iso(int(r[3] or 0)),
                            raw_message_type=int(r[4] or 0),
                            sender_jid=str(r[5] or ""),
                            sender_lid=raw_sender if raw_sender.endswith("@lid") else "",
                            raw_text=str(r[7] or ""),
                            raw_caption=str(r[8] or ""),
                            media_path=str(r[9] or ""),
                            media_sha256_db_b64=str(r[10] or ""),
                            quoted_key_id=str(r[11] or ""),
                        )
                        if count > 0:
                            h.update(b"\n")
                        h.update(msg_sha.encode("ascii"))
                        count += 1
            else:
                has_hash = self.has_column("messages", "media_hash")
                sql = (
                    "SELECT m._id, COALESCE(m.key_id, ''), COALESCE(m.key_from_me, 0), "
                    "COALESCE(m.timestamp, 0), COALESCE(m.media_wa_type, 0), COALESCE(m.remote_resource, ''), "
                    "COALESCE(m.data, ''), COALESCE(m.media_caption, ''), COALESCE(mq.key_id, ''), "
                    f"{'COALESCE(m.media_hash, \'\')' if has_hash else '\'\''} "
                    "FROM messages m "
                    "LEFT JOIN messages_quotes mq ON m.quoted_row_id = mq._id "
                    "WHERE m.key_remote_jid = ? ORDER BY m.timestamp ASC, m._id ASC"
                )
                for r in self.conn.execute(sql, (chat_key,)):
                    msg_sha = compute_message_sha256_hex(
                        chat_key=chat_key,
                        row_id=int(r[0]),
                        key_id=str(r[1] or ""),
                        from_me=bool(r[2]),
                        timestamp_utc=_ms_to_utc_iso(int(r[3] or 0)),
                        raw_message_type=int(r[4] or 0),
                        sender_jid=str(r[5] or ""),
                        sender_lid="",
                        raw_text=str(r[6] or ""),
                        raw_caption=str(r[7] or ""),
                        media_path="",
                        media_sha256_db_b64=str(r[9] or ""),
                        quoted_key_id=str(r[8] or ""),
                    )
                    if count > 0:
                        h.update(b"\n")
                    h.update(msg_sha.encode("ascii"))
                    count += 1

        digest_hex = h.hexdigest()
        self._chat_sha256_cache[chat_key] = digest_hex
        if chat_key in self.chats_by_key:
            self.chats_by_key[chat_key]["conversationSha256Hex"] = digest_hex
        return digest_hex

    def _get_chat_messages_legacy(
        self,
        chat_key: str,
        limit: int,
        offset: int,
        around_row_id: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        has_starred = self.has_column("messages", "starred")
        has_fwd = self.has_column("messages", "forwarded")
        has_read = self.has_column("messages", "read_device_timestamp")
        has_srv = self.has_column("messages", "receipt_server_timestamp")
        has_mhash = self.has_column("messages", "media_hash")
        base_q = (
            "SELECT m._id, COALESCE(m.key_id, ''), COALESCE(m.key_from_me, 0), COALESCE(m.status, 0), "
            "COALESCE(m.data, ''), COALESCE(m.timestamp, 0), COALESCE(m.received_timestamp, 0), "
            f"{'COALESCE(m.receipt_server_timestamp, 0)' if has_srv else '0'}, "
            f"{'COALESCE(m.read_device_timestamp, 0)' if has_read else '0'}, "
            "COALESCE(m.media_wa_type, 0), COALESCE(m.media_mime_type, ''), COALESCE(m.media_size, 0), "
            "COALESCE(m.media_name, ''), COALESCE(m.media_caption, ''), COALESCE(m.media_duration, 0), "
            f"{'COALESCE(m.starred, 0)' if has_starred else '0'}, "
            f"{'COALESCE(m.forwarded, 0)' if has_fwd else '0'}, "
            "COALESCE(mq.key_id, ''), COALESCE(m.remote_resource, ''), "
            f"{'COALESCE(m.media_hash, \'\')' if has_mhash else '\'\''} "
            "FROM messages m "
            "LEFT JOIN messages_quotes mq ON m.quoted_row_id = mq._id "
            "WHERE m.key_remote_jid = ? "
        )
        if around_row_id is not None:
            half = max(1, limit // 2)
            before_rows = self.conn.execute(
                f"{base_q} AND m._id <= ? ORDER BY m.timestamp DESC, m._id DESC LIMIT ?",
                (chat_key, around_row_id, half),
            ).fetchall()
            before_rows.reverse()
            rem = max(0, limit - len(before_rows))
            after_rows: list[Any] = []
            if rem > 0:
                after_rows = self.conn.execute(
                    f"{base_q} AND m._id > ? ORDER BY m.timestamp ASC, m._id ASC LIMIT ?",
                    (chat_key, around_row_id, rem),
                ).fetchall()
            rows = [*before_rows, *after_rows]
        else:
            rows = self.conn.execute(
                f"{base_q} ORDER BY m.timestamp ASC, m._id ASC LIMIT ? OFFSET ?",
                (chat_key, limit, offset),
            ).fetchall()
        messages: list[dict[str, Any]] = []
        for r in rows:
            row_id = int(r[0])
            raw_key_id = str(r[1] or "")
            from_me = bool(r[2])
            ts_ms = int(r[5] or 0)
            ts_utc = _ms_to_utc_iso(ts_ms)
            raw_type = int(r[9] or 0)
            kind = _map_legacy_type(raw_type, str(r[10] or ""), False)
            remote_res = str(r[18] or "")
            raw_text = str(r[4] or "")
            raw_caption = str(r[13] or "")
            quoted_key = str(r[17] or "")
            mhash = str(r[19] or "")
            msg_sha = compute_message_sha256_hex(
                chat_key=chat_key,
                row_id=row_id,
                key_id=raw_key_id,
                from_me=from_me,
                timestamp_utc=ts_utc,
                raw_message_type=raw_type,
                sender_jid=remote_res,
                sender_lid="",
                raw_text=raw_text,
                raw_caption=raw_caption,
                media_path="",
                media_sha256_db_b64=mhash,
                quoted_key_id=quoted_key,
            )
            messages.append(
                {
                    "id": raw_key_id or f"LEG_{row_id}",
                    "timestamp": ts_utc,
                    "fromMe": from_me,
                    "type": kind,
                    "text": raw_text,
                    "caption": raw_caption or None,
                    "name": str(r[12] or "") or None,
                    "duration": int(r[14] or 0) or None,
                    "remoteResource": remote_res or None,
                    "remoteResourceDisplayName": self.contacts.get(remote_res) if remote_res else None,
                    "quotedMessageId": quoted_key or None,
                    "reactions": [],
                    "forensicMetadata": {
                        "rowId": row_id,
                        "sortId": row_id,
                        "rawMessageType": raw_type,
                        "status": int(r[3] or 0),
                        "starred": bool(r[15]),
                        "broadcast": False,
                        "forwardScore": int(r[16] or 0),
                        "messageSha256Hex": msg_sha,
                        "messageHashAlgorithm": "SHA-256(canonical-utf8-json-v1)",
                        "receivedTimestampUtc": _ms_to_utc_iso(int(r[6] or 0)) or None,
                        "receiptServerTimestampUtc": _ms_to_utc_iso(int(r[7] or 0)) or None,
                        "readTimestampUtc": _ms_to_utc_iso(int(r[8] or 0)) or None,
                        "mimeType": str(r[10] or "") or None,
                        "mediaSize": int(r[11] or 0) or None,
                        "mediaFileHashSha256Base64": mhash or None,
                        "mediaFileHashSha256Hex": base64_sha256_to_hex(mhash) or None,
                        "timestampLocal": _ms_to_local_str(ts_ms),
                    },
                }
            )
        return messages

    def search_global(self, query: str, limit: int = 100) -> list[dict[str, Any]]:
        """Full-text forensic search across all chats (text, media_caption, transcription)."""
        q_clean = query.strip()
        if not q_clean:
            return []
        like_pat = f"%{q_clean}%"
        results: list[dict[str, Any]] = []

        if self.modern_schema:
            has_jm = self.has_table("jid_map")
            has_media = self.has_table("message_media")
            has_trans = has_media and self.has_column("message_media", "raw_transcription_text")
            jid_expr = "COALESCE(j_pn.raw_string, j.raw_string)" if has_jm else "j.raw_string"
            joins = [
                "FROM message m",
                "JOIN chat c ON m.chat_row_id = c._id",
                "JOIN jid j ON c.jid_row_id = j._id",
            ]
            if has_jm:
                joins.append("LEFT JOIN jid_map jm ON jm.lid_row_id = c.jid_row_id")
                joins.append("LEFT JOIN jid j_pn ON jm.jid_row_id = j_pn._id")
            if has_media:
                joins.append("LEFT JOIN message_media mm ON m._id = mm.message_row_id")

            conds = ["m.text_data LIKE ?"]
            params: list[Any] = [like_pat]
            if has_media:
                conds.append("mm.media_caption LIKE ?")
                params.append(like_pat)
            if has_trans:
                conds.append("mm.raw_transcription_text LIKE ?")
                params.append(like_pat)
            params.append(limit)

            sql = (
                f"SELECT m._id, COALESCE(m.key_id, ''), {jid_expr}, COALESCE(m.from_me, 0), "
                f"COALESCE(m.timestamp, 0), COALESCE(m.text_data, ''), "
                f"{'COALESCE(mm.media_caption, \'\')' if has_media else '\'\''}, "
                f"{'COALESCE(mm.raw_transcription_text, \'\')' if has_trans else '\'\''} "
                f"{' '.join(joins)} WHERE ({' OR '.join(conds)}) "
                "ORDER BY m.timestamp DESC LIMIT ?"
            )
            for r in self.conn.execute(sql, tuple(params)).fetchall():
                ckey = str(r[2] or "")
                chat_info = self.chats_by_key.get(ckey)
                snippet = str(r[5] or "") or str(r[6] or "") or str(r[7] or "")
                results.append(
                    {
                        "rowId": int(r[0]),
                        "messageId": str(r[1] or ""),
                        "chatKey": ckey,
                        "chatName": chat_info["contactName"] if chat_info else ckey,
                        "fromMe": bool(r[3]),
                        "timestampUtc": _ms_to_utc_iso(int(r[4] or 0)),
                        "snippet": snippet[:220],
                    }
                )
        else:
            sql = (
                "SELECT _id, COALESCE(key_id, ''), key_remote_jid, COALESCE(key_from_me, 0), "
                "COALESCE(timestamp, 0), COALESCE(data, ''), COALESCE(media_caption, '') "
                "FROM messages WHERE data LIKE ? OR media_caption LIKE ? ORDER BY timestamp DESC LIMIT ?"
            )
            for r in self.conn.execute(sql, (like_pat, like_pat, limit)).fetchall():
                ckey = str(r[2] or "")
                chat_info = self.chats_by_key.get(ckey)
                results.append(
                    {
                        "rowId": int(r[0]),
                        "messageId": str(r[1] or ""),
                        "chatKey": ckey,
                        "chatName": chat_info["contactName"] if chat_info else ckey,
                        "fromMe": bool(r[3]),
                        "timestampUtc": _ms_to_utc_iso(int(r[4] or 0)),
                        "snippet": (str(r[5] or "") or str(r[6] or ""))[:220],
                    }
                )
        return results
