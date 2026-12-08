#!/usr/bin/env python3
"""
Gerador de Caso Demonstrativo 100% Sintetico (Ficticio) — WhatsApp Viewer Forensic Edition.

Cria um caso completo pronto para testes em modo somente-leitura (:ro):
  - msgstore.db (schema moderno com @lid, jid_map, midias OK/adulterada, reacoes e 2 audios)
  - wa.db (agenda sintetica de contatos ficticios)
  - Media/ (imagens JPEG validas, avatar sintetico e arquivos de audio .opus)
  - transcriptions/index.json (cache ASR exemplo indexado pelo SHA-256 exato dos audios gerados)

Uso:
  python examples/generate_demo_case.py --out ./evidence
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import shutil
import sqlite3
from pathlib import Path


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_demo_jpeg(label: str, bg_rgb: tuple[int, int, int]) -> bytes:
    """Create a valid real JPEG image via Pillow when available, or minimal JFIF fallback."""
    try:
        from PIL import Image, ImageDraw  # type: ignore

        img = Image.new("RGB", (480, 320), color=bg_rgb)
        draw = ImageDraw.Draw(img)
        draw.rectangle([20, 20, 460, 300], outline=(255, 255, 255), width=4)
        draw.text((40, 140), label, fill=(255, 255, 255))
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=88)
        return buf.getvalue()
    except Exception:
        return (
            b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
            + label.encode("ascii", errors="ignore")
            + b"\xff\xd9"
        )


def _create_media(out_dir: Path) -> dict[str, object]:
    img_dir = out_dir / "Media" / "WhatsApp Images"
    voice_dir = out_dir / "Media" / "WhatsApp Voice Notes" / "202643"
    profile_dir = out_dir / "Media" / "WhatsApp Profile Photos"
    img_dir.mkdir(parents=True, exist_ok=True)
    voice_dir.mkdir(parents=True, exist_ok=True)
    profile_dir.mkdir(parents=True, exist_ok=True)

    avatar_bytes = _make_demo_jpeg("AVATAR ALFA (DEMO)", (14, 122, 75))
    (profile_dir / "5511999990001@s.whatsapp.net.jpg").write_bytes(avatar_bytes)

    ok_bytes = _make_demo_jpeg("COMPROVANTE SINTETICO SHA-256 OK", (20, 77, 55))
    (img_dir / "IMG-DEMO-OK.jpg").write_bytes(ok_bytes)

    tampered_original = _make_demo_jpeg("IMAGEM ORIGINAL ANTES DA ALTERACAO", (46, 64, 83))
    tampered_disk = _make_demo_jpeg("IMAGEM ADULTERADA EM DISCO (DEMO)", (155, 34, 38))
    (img_dir / "IMG-DEMO-TAMPERED.jpg").write_bytes(tampered_disk)

    audio1_bytes = b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00SYNTHETIC_DEMO_AUDIO_001_REVIEWED"
    audio1_rel = "Media/WhatsApp Voice Notes/202643/PTT-DEMO-20261027-WA0001.opus"
    (out_dir / audio1_rel).write_bytes(audio1_bytes)

    audio2_bytes = b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00SYNTHETIC_DEMO_AUDIO_002_UNREVIEWED"
    audio2_rel = "Media/WhatsApp Voice Notes/202643/PTT-DEMO-20261027-WA0002.opus"
    (out_dir / audio2_rel).write_bytes(audio2_bytes)

    return {
        "ok_bytes": ok_bytes,
        "tampered_original": tampered_original,
        "tampered_disk": tampered_disk,
        "audio1_bytes": audio1_bytes,
        "audio1_rel": audio1_rel,
        "audio2_bytes": audio2_bytes,
        "audio2_rel": audio2_rel,
    }


def _create_wa_db(out_dir: Path) -> None:
    wa_path = out_dir / "wa.db"
    if wa_path.exists():
        wa_path.unlink()

    conn = sqlite3.connect(wa_path)
    cur = conn.cursor()
    cur.executescript(
        """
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
        """
    )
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


def _create_msgstore_db(out_dir: Path, media: dict[str, object]) -> None:
    db_path = out_dir / "msgstore.db"
    if db_path.exists():
        db_path.unlink()

    ok_bytes = bytes(media["ok_bytes"])  # type: ignore[arg-type]
    tampered_original = bytes(media["tampered_original"])  # type: ignore[arg-type]
    tampered_disk = bytes(media["tampered_disk"])  # type: ignore[arg-type]
    audio1_bytes = bytes(media["audio1_bytes"])  # type: ignore[arg-type]
    audio1_rel = str(media["audio1_rel"])
    audio2_bytes = bytes(media["audio2_bytes"])  # type: ignore[arg-type]
    audio2_rel = str(media["audio2_rel"])

    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.executescript(
        """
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
        """
    )

    cur.execute("INSERT INTO props (key, value) VALUES ('user_push_name', 'Perito Digital (Caso Demo)')")
    cur.execute(
        "INSERT INTO props (key, value) VALUES ('db-maint/msgstore.db/RECREATE_INVALID_TABLES/last-clean-version', '264608200')"
    )

    cur.execute("INSERT INTO jid (_id, raw_string) VALUES (1, '5511999990001@s.whatsapp.net')")
    cur.execute("INSERT INTO jid (_id, raw_string) VALUES (2, '998877665544@lid')")
    cur.execute("INSERT INTO jid (_id, raw_string) VALUES (3, '5511888880002@s.whatsapp.net')")
    cur.execute("INSERT INTO jid_map (lid_row_id, jid_row_id) VALUES (2, 1)")
    cur.execute("INSERT INTO lid_display_name (lid_row_id, display_name, username) VALUES (2, 'Contato Teste Alfa', '')")

    cur.execute("INSERT INTO chat (_id, jid_row_id, hidden, subject, created_timestamp, sort_timestamp) VALUES (1, 1, 0, '', 1761573000000, 1761575280000)")
    cur.execute("INSERT INTO chat (_id, jid_row_id, hidden, subject, created_timestamp, sort_timestamp) VALUES (2, 2, 0, '', 1761573000000, 1761575040000)")
    cur.execute("INSERT INTO chat (_id, jid_row_id, hidden, subject, created_timestamp, sort_timestamp) VALUES (3, 3, 0, '', 1761490000000, 1761502200000)")

    # Chat 1/2 (PN + LID unified)
    cur.execute(
        """
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, receipt_server_timestamp, message_type, text_data, starred, sort_id)
        VALUES (101, 1, 1, 'MOD_KEY_101', 1, 13, 1761574200000, 1761574201000, 1761574201000, 0, 'Ola, seguem os registros solicitados para a auditoria tecnica.', 1, 101)
        """
    )
    cur.execute("INSERT INTO message_edit_info VALUES (101, 1761574235000, 'ORIG_MOD_KEY_101')")
    cur.execute("INSERT INTO receipt_user VALUES (101, 1761574272000, 0)")
    cur.execute("INSERT INTO message_add_on (_id, parent_message_row_id) VALUES (1, 101)")
    cur.execute("INSERT INTO message_add_on_reaction (message_add_on_row_id, reaction) VALUES (1, '👍')")

    cur.execute(
        """
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, message_type, text_data, sort_id)
        VALUES (102, 2, 0, 'MOD_KEY_102', 2, 0, 1761574350000, 1761574351000, 1, 'Comprovante recebido via @lid (integridade SHA-256 confirmada)', 102)
        """
    )
    cur.execute(
        """
        INSERT INTO message_media (message_row_id, mime_type, file_size, media_caption, file_path, file_hash, enc_file_hash)
        VALUES (102, 'image/jpeg', ?, 'Comprovante recebido via @lid (integridade SHA-256 confirmada)', 'Media/WhatsApp Images/IMG-DEMO-OK.jpg', ?, 'ENC_DEMO_OK')
        """,
        (len(ok_bytes), _sha256_b64(ok_bytes)),
    )
    cur.execute("INSERT INTO message_quoted VALUES (102, 'MOD_KEY_101', 'Ola, seguem os registros solicitados...')")

    cur.execute(
        """
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, message_type, text_data, sort_id)
        VALUES (103, 1, 0, 'MOD_KEY_103', 2, 0, 1761574510000, 1761574511000, 1, 'Imagem com divergencia detectada entre hash do banco e disco', 103)
        """
    )
    cur.execute(
        """
        INSERT INTO message_media (message_row_id, mime_type, file_size, file_path, file_hash)
        VALUES (103, 'image/jpeg', ?, 'Media/WhatsApp Images/IMG-DEMO-TAMPERED.jpg', ?)
        """,
        (len(tampered_disk), _sha256_b64(tampered_original)),
    )
    cur.execute("INSERT INTO message_forwarded VALUES (103, 3)")

    # Audio 1 (para demonstrar transcricao IA revisada pelo perito)
    cur.execute(
        """
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, receipt_server_timestamp, message_type, text_data, sort_id)
        VALUES (104, 1, 1, 'MOD_KEY_104', 1, 8, 1761574800000, 1761574801000, 1761574801000, 2, '', 104)
        """
    )
    cur.execute(
        """
        INSERT INTO message_media (message_row_id, mime_type, file_size, media_duration, file_path, raw_transcription_text, file_hash)
        VALUES (104, 'audio/ogg; codecs=opus', ?, 14, ?, 'Confirmando recebimento do laudo preliminar com assinatura SHA-256.', ?)
        """,
        (len(audio1_bytes), audio1_rel, _sha256_b64(audio1_bytes)),
    )
    cur.execute("INSERT INTO receipt_user VALUES (104, 1761574860000, 1761574865000)")

    # Chat 3: Empresa Beta Oficial + Audio 2 (IA pendente de revisao)
    cur.execute(
        """
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, message_type, text_data, sort_id)
        VALUES (201, 3, 0, 'MOD_KEY_201', 3, 0, 1761501600000, 1761501601000, 0, 'Protocolo de atendimento registrado sob numero 2026-9910.', 201)
        """
    )
    cur.execute(
        """
        INSERT INTO message (_id, chat_row_id, from_me, key_id, sender_jid_row_id, status, timestamp, received_timestamp, message_type, text_data, sort_id)
        VALUES (203, 3, 0, 'MOD_KEY_203', 3, 0, 1761502200000, 1761502202000, 2, '', 203)
        """
    )
    cur.execute(
        """
        INSERT INTO message_media (message_row_id, mime_type, file_size, media_duration, file_path, file_hash)
        VALUES (203, 'audio/ogg; codecs=opus', ?, 18, ?, ?)
        """,
        (len(audio2_bytes), audio2_rel, _sha256_b64(audio2_bytes)),
    )

    conn.commit()
    conn.close()


def _create_transcriptions_index(out_dir: Path, media: dict[str, object]) -> None:
    audio1_bytes = bytes(media["audio1_bytes"])  # type: ignore[arg-type]
    audio1_rel = str(media["audio1_rel"])
    audio1_sha = _sha256_hex(audio1_bytes)

    audio2_bytes = bytes(media["audio2_bytes"])  # type: ignore[arg-type]
    audio2_rel = str(media["audio2_rel"])
    audio2_sha = _sha256_hex(audio2_bytes)

    trans_dir = out_dir / "transcriptions"
    trans_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": "wa-viewer-forensic-transcriptions-v1",
        "updatedUtc": "2026-10-27T15:05:00Z",
        "records": {
            audio1_sha: {
                "audioSha256Hex": audio1_sha,
                "audioFilename": audio1_rel,
                "audioSizeBytes": len(audio1_bytes),
                "durationSeconds": 14.2,
                "engine": "faster-whisper",
                "modelName": "small",
                "device": "cpu",
                "computeType": "int8",
                "parameters": {
                    "temperature": 0.0,
                    "beam_size": 5,
                    "vad_filter": True,
                    "condition_on_previous_text": False,
                },
                "detectedLanguage": "pt",
                "languageProbability": 0.986,
                "transcribedUtc": "2026-10-27T14:50:12Z",
                "rawAiText": "Confirmando recebimento do laudo preliminar com asinatura sha duzentos e cinquenta e seis.",
                "segments": [
                    {
                        "id": 0,
                        "start": 0.0,
                        "end": 4.6,
                        "text": "Confirmando recebimento do laudo preliminar",
                        "avgLogprob": -0.18,
                        "noSpeechProb": 0.03,
                        "lowConfidence": False,
                    },
                    {
                        "id": 1,
                        "start": 4.6,
                        "end": 9.4,
                        "text": "com asinatura sha duzentos",
                        "avgLogprob": -0.24,
                        "noSpeechProb": 0.05,
                        "lowConfidence": False,
                    },
                    {
                        "id": 2,
                        "start": 9.4,
                        "end": 14.2,
                        "text": "e cinquenta e seis.",
                        "avgLogprob": -0.21,
                        "noSpeechProb": 0.04,
                        "lowConfidence": False,
                    },
                ],
                "confidenceLevel": "ALTA",
                "avgLogprob": -0.21,
                "provenanceLabel": "Revisada pelo Perito (base IA faster-whisper/small)",
                "reviewStatus": "REVIEWED_BY_EXAMINER",
                "reviewedText": "Confirmando recebimento do laudo preliminar com assinatura SHA-256.",
                "reviewedBy": "Perito Digital (Demo)",
                "reviewedUtc": "2026-10-27T15:05:00Z",
                "reviewNotes": "Corrigida grafia tecnica de assinatura e sigla SHA-256 apos audicao integral do audio.",
            },
            audio2_sha: {
                "audioSha256Hex": audio2_sha,
                "audioFilename": audio2_rel,
                "audioSizeBytes": len(audio2_bytes),
                "durationSeconds": 18.0,
                "engine": "faster-whisper",
                "modelName": "small",
                "device": "cpu",
                "computeType": "int8",
                "parameters": {
                    "temperature": 0.0,
                    "beam_size": 5,
                    "vad_filter": True,
                    "condition_on_previous_text": False,
                },
                "detectedLanguage": "pt",
                "languageProbability": 0.941,
                "transcribedUtc": "2026-10-26T18:12:45Z",
                "rawAiText": "Protocolo dois zero dois seis barra nove nove um zero confirmado, ruido ao fundo na sala tecnica, aguardando envio do comprovante.",
                "segments": [
                    {
                        "id": 0,
                        "start": 0.0,
                        "end": 5.2,
                        "text": "Protocolo dois zero dois seis barra nove nove um zero confirmado,",
                        "avgLogprob": -0.32,
                        "noSpeechProb": 0.06,
                        "lowConfidence": False,
                    },
                    {
                        "id": 1,
                        "start": 5.2,
                        "end": 11.8,
                        "text": "ruido ao fundo na sala tecnica,",
                        "avgLogprob": -1.12,
                        "noSpeechProb": 0.42,
                        "lowConfidence": True,
                    },
                    {
                        "id": 2,
                        "start": 11.8,
                        "end": 18.0,
                        "text": "aguardando envio do comprovante.",
                        "avgLogprob": -0.48,
                        "noSpeechProb": 0.09,
                        "lowConfidence": False,
                    },
                ],
                "confidenceLevel": "MEDIA",
                "avgLogprob": -0.64,
                "provenanceLabel": "Transcricao IA Offline (faster-whisper/small) — Pendente de Revisao",
                "reviewStatus": "UNREVIEWED_AI",
            },
        },
    }
    (trans_dir / "index.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Gera caso sintetico completo para demonstracao do WhatsApp Viewer Forensic Edition.")
    parser.add_argument(
        "--out",
        default=str(Path(__file__).resolve().parent / "demo-case" / "generated"),
        help="Diretorio de destino para o caso sintetico (padrao: examples/demo-case/generated)",
    )
    parser.add_argument("--clean", action="store_true", help="Remove diretorio de destino antes de gerar.")
    args = parser.parse_args()

    out_dir = Path(args.out).resolve()
    if args.clean and out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    media = _create_media(out_dir)
    _create_wa_db(out_dir)
    _create_msgstore_db(out_dir, media)
    _create_transcriptions_index(out_dir, media)

    print(f"Caso demonstrativo sintetico gerado em: {out_dir}")
    print("  - msgstore.db / wa.db / Media/")
    print("  - transcriptions/index.json (2 audios indexados por SHA-256)")


if __name__ == "__main__":
    main()
