#!/usr/bin/env python3
"""
Gerador deterministico de fixtures sinteticos para a suite de testes do WhatsApp Viewer Forensic Edition.
Nao contem dados reais ou pessoais; gera bancos legacy, moderno, wa.db e midias de teste (OK, adulterada e ausente).
"""

import base64
import hashlib
import os
import shutil
import sqlite3
from pathlib import Path


def sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def create_media_files(out_dir: Path) -> tuple[str, str, int, int]:
    media_img_dir = out_dir / "Media" / "WhatsApp Images"
    media_audio_dir = out_dir / "Media" / "WhatsApp Voice Notes" / "202601"
    media_video_dir = out_dir / "Media" / "WhatsApp Video"
    media_profile_dir = out_dir / "Media" / "WhatsApp Profile Photos"
    media_img_dir.mkdir(parents=True, exist_ok=True)
    media_audio_dir.mkdir(parents=True, exist_ok=True)
    media_video_dir.mkdir(parents=True, exist_ok=True)
    media_profile_dir.mkdir(parents=True, exist_ok=True)

    # Synthetic profile avatar photo for contact 5511999990001@s.whatsapp.net
    avatar_bytes = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00SYNTHETIC_AVATAR_JPG\xff\xd9"
    (media_profile_dir / "5511999990001@s.whatsapp.net.jpg").write_bytes(avatar_bytes)

    # Minimal valid-ish JPEG header/payload bytes for synthetic tests
    ok_bytes = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00FORENSIC_OK_IMAGE\xff\xd9"
    ok_path = media_img_dir / "IMG-TEST-OK.jpg"
    ok_path.write_bytes(ok_bytes)

    expected_tampered_original = b"\xff\xd8\xff\xe0ORIG_BEFORE_TAMPER\xff\xd9"
    actual_tampered_disk = b"\xff\xd8\xff\xe0TAMPERED_ON_DISK!!\xff\xd9"
    tampered_path = media_img_dir / "IMG-TEST-TAMPERED.jpg"
    tampered_path.write_bytes(actual_tampered_disk)

    audio_bytes = b"OggS\x00\x02SYNTHETIC_OPUS_AUDIO_FRAME"
    audio_path = media_audio_dir / "PTT-TEST-001.opus"
    audio_path.write_bytes(audio_bytes)

    video_bytes = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isomSYNTHETIC_MP4"
    video_path = media_video_dir / "VID-TEST-001.mp4"
    video_path.write_bytes(video_bytes)

    return sha256_b64(ok_bytes), sha256_b64(expected_tampered_original), len(ok_bytes), len(audio_bytes)


def create_wa_db(out_dir: Path) -> None:
    wa_path = out_dir / "wa.db"
    if wa_path.exists():
        wa_path.unlink()

    conn = sqlite3.connect(wa_path)
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE wa_contacts (
            _id INTEGER PRIMARY KEY AUTOINCREMENT,
            jid TEXT,
            display_name TEXT,
            wa_name TEXT,
            given_name TEXT,
            sort_name TEXT
        );
        CREATE TABLE wa_vnames (
            _id INTEGER PRIMARY KEY AUTOINCREMENT,
            jid TEXT,
            verified_name TEXT
        );
    """)
    cur.execute(
        "INSERT INTO wa_contacts (jid, display_name, wa_name, given_name, sort_name) VALUES (?, ?, ?, ?, ?)",
        ("5511999990001@s.whatsapp.net", "Contato Teste Alfa", "Alfa", "Contato", "Contato Teste Alfa"),
    )
    cur.execute(
        "INSERT INTO wa_contacts (jid, display_name, wa_name, given_name, sort_name) VALUES (?, ?, ?, ?, ?)",
        ("5511888880002@s.whatsapp.net", "", "Empresa Beta", "", "Empresa Beta"),
    )
    cur.execute(
        "INSERT INTO wa_vnames (jid, verified_name) VALUES (?, ?)",
        ("5511888880002@s.whatsapp.net", "Empresa Beta Oficial"),
    )
    conn.commit()
    conn.close()


def create_legacy_db(out_dir: Path) -> None:
    db_path = out_dir / "legacy_msgstore.db"
    if db_path.exists():
        db_path.unlink()

    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE props (_id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE, value TEXT);
        CREATE TABLE chat_view (
            raw_string_jid TEXT,
            subject TEXT,
            created_timestamp INTEGER,
            hidden INTEGER
        );
        CREATE TABLE messages (
            _id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_remote_jid TEXT NOT NULL,
            key_from_me INTEGER,
            key_id TEXT NOT NULL,
            status INTEGER,
            data TEXT,
            timestamp INTEGER,
            media_url TEXT,
            media_mime_type TEXT,
            media_wa_type INTEGER,
            media_size INTEGER,
            media_name TEXT,
            media_caption TEXT,
            media_hash TEXT,
            media_enc_hash TEXT,
            media_duration INTEGER,
            latitude REAL,
            longitude REAL,
            thumb_image BLOB,
            remote_resource TEXT,
            raw_data BLOB,
            received_timestamp INTEGER,
            receipt_server_timestamp INTEGER,
            read_device_timestamp INTEGER,
            played_device_timestamp INTEGER,
            starred INTEGER,
            quoted_row_id INTEGER,
            forwarded INTEGER
        );
        CREATE TABLE message_thumbnails (key_id TEXT, thumbnail BLOB);
        CREATE TABLE messages_quotes (_id INTEGER PRIMARY KEY AUTOINCREMENT, key_id TEXT);
        CREATE TABLE messages_links (_id INTEGER PRIMARY KEY AUTOINCREMENT, message_row_id INTEGER);
    """)

    cur.execute("INSERT INTO props (key, value) VALUES ('user_push_name', 'Perito Legado')")
    cur.execute("INSERT INTO chat_view VALUES ('5511999990001@s.whatsapp.net', '', 1700000000000, 0)")

    cur.execute("""
        INSERT INTO messages (
            key_remote_jid, key_from_me, key_id, status, data, timestamp,
            media_wa_type, received_timestamp, receipt_server_timestamp,
            read_device_timestamp, starred, quoted_row_id, forwarded
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        "5511999990001@s.whatsapp.net", 1, "LEG_KEY_001", 13,
        "Mensagem sintetica em schema legado", 1700000100000,
        0, 1700000100500, 1700000101000, 1700000120000, 1, 0, 2
    ))
    cur.execute("""
        INSERT INTO messages (
            key_remote_jid, key_from_me, key_id, status, data, timestamp,
            media_wa_type, received_timestamp, starred, quoted_row_id, forwarded
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        "5511999990001@s.whatsapp.net", 0, "LEG_KEY_002", 0,
        "Resposta sintetica citada", 1700000200000,
        0, 1700000200200, 0, 1, 0
    ))
    cur.execute("INSERT INTO messages_quotes (_id, key_id) VALUES (1, 'LEG_KEY_001')")
    conn.commit()
    conn.close()


def create_modern_db(out_dir: Path, ok_hash: str, tampered_hash: str, ok_size: int, audio_size: int) -> None:
    db_path = out_dir / "modern_msgstore.db"
    if db_path.exists():
        db_path.unlink()

    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE props (_id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE, value TEXT);
        CREATE TABLE jid (_id INTEGER PRIMARY KEY AUTOINCREMENT, raw_string TEXT);
        CREATE TABLE jid_map (lid_row_id INTEGER, jid_row_id INTEGER);
        CREATE TABLE lid_display_name (lid_row_id INTEGER, display_name TEXT, username TEXT);
        CREATE TABLE chat (
            _id INTEGER PRIMARY KEY AUTOINCREMENT,
            jid_row_id INTEGER,
            hidden INTEGER DEFAULT 0,
            subject TEXT,
            created_timestamp INTEGER,
            sort_timestamp INTEGER
        );
        CREATE TABLE message (
            _id INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_row_id INTEGER,
            from_me INTEGER,
            key_id TEXT,
            sender_jid_row_id INTEGER,
            status INTEGER,
            broadcast INTEGER DEFAULT 0,
            timestamp INTEGER,
            received_timestamp INTEGER,
            receipt_server_timestamp INTEGER DEFAULT 0,
            message_type INTEGER,
            text_data TEXT,
            starred INTEGER DEFAULT 0,
            sort_id INTEGER DEFAULT 0
        );
        CREATE TABLE message_media (
            message_row_id INTEGER PRIMARY KEY,
            message_url TEXT,
            mime_type TEXT,
            file_size INTEGER,
            media_name TEXT,
            media_caption TEXT,
            media_duration INTEGER DEFAULT 0,
            file_path TEXT,
            raw_transcription_text TEXT,
            file_hash TEXT,
            enc_file_hash TEXT
        );
        CREATE TABLE message_thumbnail (message_row_id INTEGER PRIMARY KEY, thumbnail BLOB);
        CREATE TABLE media_hash_thumbnail (media_hash TEXT, thumbnail BLOB);
        CREATE TABLE message_location (message_row_id INTEGER PRIMARY KEY, latitude REAL, longitude REAL, place_name TEXT, place_address TEXT);
        CREATE TABLE message_text (message_row_id INTEGER PRIMARY KEY, url TEXT, page_title TEXT, description TEXT);
        CREATE TABLE message_link (_id INTEGER PRIMARY KEY AUTOINCREMENT, message_row_id INTEGER, link_index INTEGER);
        CREATE TABLE message_quoted (message_row_id INTEGER PRIMARY KEY, key_id TEXT, text_data TEXT);
        CREATE TABLE message_vcard (_id INTEGER PRIMARY KEY AUTOINCREMENT, message_row_id INTEGER, vcard TEXT);
        CREATE TABLE message_vcard_jid (vcard_row_id INTEGER, vcard_jid_row_id INTEGER, message_row_id INTEGER);
        CREATE TABLE message_system (message_row_id INTEGER PRIMARY KEY, action_type INTEGER);
        CREATE TABLE message_call_log (message_row_id INTEGER PRIMARY KEY, call_log_row_id INTEGER);
        CREATE TABLE call_log (_id INTEGER PRIMARY KEY AUTOINCREMENT, video_call INTEGER, duration INTEGER, call_result INTEGER);
        CREATE TABLE message_poll_option (_id INTEGER PRIMARY KEY AUTOINCREMENT, message_row_id INTEGER, option_name TEXT, vote_total INTEGER);
        CREATE TABLE message_add_on (_id INTEGER PRIMARY KEY AUTOINCREMENT, parent_message_row_id INTEGER);
        CREATE TABLE message_add_on_reaction (message_add_on_row_id INTEGER, reaction TEXT);
        CREATE TABLE message_forwarded (message_row_id INTEGER PRIMARY KEY, forward_score INTEGER);
        CREATE TABLE message_edit_info (message_row_id INTEGER PRIMARY KEY, edited_timestamp INTEGER, original_key_id TEXT);
        CREATE TABLE message_revoked (message_row_id INTEGER PRIMARY KEY, revoke_timestamp INTEGER, revoked_key_id TEXT);
        CREATE TABLE message_ephemeral (message_row_id INTEGER PRIMARY KEY, duration INTEGER);
        CREATE TABLE message_view_once_media (message_row_id INTEGER PRIMARY KEY, state INTEGER);
        CREATE TABLE receipt_user (message_row_id INTEGER, read_timestamp INTEGER, played_timestamp INTEGER);
    """)

    cur.execute("INSERT INTO props (key, value) VALUES ('user_push_name', 'Perito Moderno')")
    cur.execute("INSERT INTO props (key, value) VALUES ('db-maint/msgstore.db/RECREATE_INVALID_TABLES/last-clean-version', '264608200')")

    # JIDs: 1 = PN chat, 2 = LID mapped to PN 1, 3 = Second PN chat
    cur.execute("INSERT INTO jid (_id, raw_string) VALUES (1, '5511999990001@s.whatsapp.net')")
    cur.execute("INSERT INTO jid (_id, raw_string) VALUES (2, '998877665544@lid')")
    cur.execute("INSERT INTO jid (_id, raw_string) VALUES (3, '5511888880002@s.whatsapp.net')")

    cur.execute("INSERT INTO jid_map (lid_row_id, jid_row_id) VALUES (2, 1)")
    cur.execute("INSERT INTO lid_display_name (lid_row_id, display_name, username) VALUES (2, 'Contato Teste Alfa', '')")

    # Chats 1 (PN) and 2 (LID) must unify into a single chat via jid_map!
    cur.execute("INSERT INTO chat (_id, jid_row_id, hidden, subject, created_timestamp, sort_timestamp) VALUES (1, 1, 0, '', 1730000000000, 1730000500000)")
    cur.execute("INSERT INTO chat (_id, jid_row_id, hidden, subject, created_timestamp, sort_timestamp) VALUES (2, 2, 0, '', 1730000000000, 1730000600000)")
    cur.execute("INSERT INTO chat (_id, jid_row_id, hidden, subject, created_timestamp, sort_timestamp) VALUES (3, 3, 0, '', 1730000000000, 1730000700000)")

    # Message 101: Sent text, forwarded, edited, read receipt
    cur.execute("""
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, receipt_server_timestamp, message_type, text_data, starred, sort_id)
        VALUES (101, 1, 1, 'MOD_KEY_101', 1, 13, 1730000100000, 1730000100100, 1730000100500, 0, 'Evidencia sintetica 1 & <tag>', 1, 101)
    """)
    cur.execute("INSERT INTO message_forwarded VALUES (101, 3)")
    cur.execute("INSERT INTO message_edit_info VALUES (101, 1730000150000, 'ORIG_KEY_101')")
    cur.execute("INSERT INTO receipt_user VALUES (101, 1730000180000, 0)")

    # Message 102: Received via @lid, image OK in Media/
    cur.execute("""
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, message_type, text_data, sort_id)
        VALUES (102, 2, 0, 'MOD_KEY_102', 2, 0, 1730000200000, 1730000200500, 1, 'Foto integra enviada via LID', 102)
    """)
    cur.execute("""
        INSERT INTO message_media (message_row_id, mime_type, file_size, media_caption, file_path, file_hash, enc_file_hash)
        VALUES (102, 'image/jpeg', ?, '', 'Media/WhatsApp Images/IMG-TEST-OK.jpg', ?, 'ENC_HASH_OK_DUMMY')
    """, (ok_size, ok_hash))
    cur.execute("INSERT INTO message_ephemeral VALUES (102, 604800)")

    # Message 103: Tampered image on disk -> HASH DIVERGENTE
    cur.execute("""
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, message_type, text_data, sort_id)
        VALUES (103, 1, 0, 'MOD_KEY_103', 2, 0, 1730000300000, 1730000300500, 1, 'Foto adulterada no disco', 103)
    """)
    cur.execute("""
        INSERT INTO message_media (message_row_id, mime_type, file_size, file_path, file_hash)
        VALUES (103, 'image/jpeg', ?, 'Media/WhatsApp Images/IMG-TEST-TAMPERED.jpg', ?)
    """, (len(b"\xff\xd8\xff\xe0TAMPERED_ON_DISK!!\xff\xd9"), tampered_hash))

    # Message 104: Missing media on disk -> AUSENTE EM DISCO + audio played receipt + transcription
    audio_file_bytes = (out_dir / "Media" / "WhatsApp Voice Notes" / "202601" / "PTT-TEST-001.opus").read_bytes()
    cur.execute("""
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, message_type, text_data, sort_id)
        VALUES (104, 1, 1, 'MOD_KEY_104', 1, 8, 1730000400000, 1730000400200, 2, '', 104)
    """)
    cur.execute("""
        INSERT INTO message_media (message_row_id, mime_type, file_size, media_duration, file_path, raw_transcription_text, file_hash)
        VALUES (104, 'audio/ogg; codecs=opus', ?, 5, 'Media/WhatsApp Voice Notes/202601/PTT-TEST-001.opus', 'Audio sintetico transcrito', ?)
    """, (audio_size, sha256_b64(audio_file_bytes)))
    cur.execute("INSERT INTO receipt_user VALUES (104, 1730000410000, 1730000420000)")

    # Message 105: Missing file + Revoked metadata
    cur.execute("""
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, message_type, text_data, sort_id)
        VALUES (105, 1, 0, 'MOD_KEY_105', 2, 0, 1730000500000, 1730000500300, 15, '', 105)
    """)
    cur.execute("""
        INSERT INTO message_media (message_row_id, mime_type, file_size, file_path, file_hash)
        VALUES (105, 'image/jpeg', 1234, 'Media/WhatsApp Images/IMG-MISSING.jpg', 'MISSINGHASH==')
    """)
    cur.execute("INSERT INTO message_revoked VALUES (105, 1730000550000, 'REVOKED_KEY_105')")
    cur.execute("INSERT INTO message_view_once_media VALUES (105, 1)")

    # Message 106: Video file present on disk (MP4)
    video_bytes = (out_dir / "Media" / "WhatsApp Video" / "VID-TEST-001.mp4").read_bytes()
    cur.execute("""
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, message_type, text_data, sort_id)
        VALUES (106, 1, 1, 'MOD_KEY_106', 1, 13, 1730000600000, 1730000600100, 3, 'Video demonstrativo', 106)
    """)
    cur.execute("""
        INSERT INTO message_media (message_row_id, mime_type, file_size, media_duration, file_path, file_hash)
        VALUES (106, 'video/mp4', ?, 12, 'Media/WhatsApp Video/VID-TEST-001.mp4', ?)
    """, (len(video_bytes), sha256_b64(video_bytes)))

    # Chat 3 simple message
    cur.execute("""
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, message_type, text_data, sort_id)
        VALUES (201, 3, 0, 'MOD_KEY_201', 3, 0, 1730000700000, 1730000700100, 0, 'Atendimento oficial', 201)
    """)

    conn.commit()
    conn.close()


def main() -> None:
    root = Path(__file__).resolve().parent / "generated"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)

    ok_hash, tampered_hash, ok_size, audio_size = create_media_files(root)
    create_wa_db(root)
    create_legacy_db(root)
    create_modern_db(root, ok_hash, tampered_hash, ok_size, audio_size)
    print(f"Fixtures gerados com sucesso em: {root}")


if __name__ == "__main__":
    main()
