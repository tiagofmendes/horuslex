"""Granular automated test suite for the Web-First Python/FastAPI Forensic Backend."""

from __future__ import annotations

import os
import sys
import zlib
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "generated"
sys.path.insert(0, str(REPO_ROOT / "backend"))

os.environ["WA_EVIDENCE_ROOT"] = str(FIXTURES_DIR)

from app.forensics.crypt15 import load_key_crypt15  # noqa: E402
from app.main import app, state  # noqa: E402


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    state.evidence_root = FIXTURES_DIR.resolve()
    state.workspace_dir = (tmp_path / "workspace").resolve()
    state.workspace_dir.mkdir(parents=True, exist_ok=True)
    if state.session is not None:
        state.session.close()
        state.session = None
    return TestClient(app)


def _build_synthetic_crypt15(plain_db: Path, out_enc: Path, hex_key: str) -> None:
    plain_bytes = plain_db.read_bytes()
    enc_key = load_key_crypt15(hex_key)
    iv = bytes.fromhex("3d3ad87daeb033f4da0f62945dc56d66")
    compressed = zlib.compress(plain_bytes)
    ct_and_tag = AESGCM(enc_key).encrypt(iv, compressed, None)

    c15_iv = bytes([0x0A, 16]) + iv
    meta_msg = bytes([0x0A, len(b"2.26.46.82")]) + b"2.26.46.82"
    proto = (
        bytes([0x08, 0x0F, 0x1A, len(c15_iv)])
        + c15_iv
        + bytes([0x22, len(meta_msg)])
        + meta_msg
    )
    header = bytes([len(proto), 0x01]) + proto
    out_enc.write_bytes(header + ct_and_tag)


def test_health_and_browse_jailed(client: TestClient) -> None:
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert "SQLITE_OPEN_READONLY" in body["accessMode"]

    b = client.get("/api/evidence/browse")
    assert b.status_code == 200
    names = {e["name"] for e in b.json()["entries"]}
    assert "modern_msgstore.db" in names

    # Path traversal outside evidence root must be rejected (403)
    escape = client.get("/api/evidence/browse", params={"path": "../../.."})
    assert escape.status_code == 403

    # Auto-discovery endpoint finds DBs and Media without scanning media subtrees
    disc = client.get("/api/evidence/discover")
    assert disc.status_code == 200
    dj = disc.json()
    assert any(d["name"] == "modern_msgstore.db" for d in dj["databases"])
    assert any(w["name"] == "wa.db" for w in dj["waDatabases"])
    assert any(m["name"] == "Media" for m in dj["mediaDirs"])


def test_open_modern_case_messages_media_range_and_reports(client: TestClient) -> None:
    opened = client.post(
        "/api/case/open",
        json={"dbPath": "modern_msgstore.db", "waDbPath": "wa.db"},
    )
    assert opened.status_code == 200
    case_data = opened.json()
    assert case_data["totalChats"] == 2
    assert case_data["databaseMetadata"]["modernSchema"] is True
    assert len(case_data["databaseMetadata"]["sha256"]) == 64

    chats_by_key = {c["key"]: c for c in case_data["chats"]}
    assert "5511999990001@s.whatsapp.net" in chats_by_key
    alfa = chats_by_key["5511999990001@s.whatsapp.net"]
    assert alfa["contactName"] == "Contato Teste Alfa"
    assert "wa.db" in alfa["displayNameSource"]
    assert alfa["avatarSource"].startswith("Foto em disco")

    # Fetch messages for unified PN + LID chat
    msgs_res = client.get("/api/chats/5511999990001@s.whatsapp.net/messages")
    assert msgs_res.status_code == 200
    msgs = msgs_res.json()["messages"]
    assert len(msgs) == 6
    statuses = {m["forensicMetadata"].get("diskMediaStatus") for m in msgs}
    assert "SHA-256 OK" in statuses
    assert "HASH DIVERGENTE" in statuses
    assert "AUSENTE EM DISCO" in statuses

    # Media streaming with HTTP Range 206 Partial Content
    media_res = client.get(
        "/api/media",
        params={"path": "Media/WhatsApp Voice Notes/202601/PTT-TEST-001.opus"},
        headers={"Range": "bytes=0-7"},
    )
    assert media_res.status_code == 206
    assert len(media_res.content) == 8

    # Path traversal rejected
    bad_media = client.get("/api/media", params={"path": "../../README.md"})
    assert bad_media.status_code == 400

    # Avatar endpoint
    av_res = client.get("/api/avatar", params={"jid": "5511999990001@s.whatsapp.net"})
    assert av_res.status_code == 200
    assert len(av_res.content) > 0

    # Global cross-chat search
    search_res = client.get("/api/search", params={"q": "Evidencia"})
    assert search_res.status_code == 200
    assert search_res.json()["count"] >= 1

    # ISO Chain-of-Custody Report in JSON, MD and HTML
    rep_json = client.get("/api/report/json")
    assert rep_json.status_code == 200
    rj = rep_json.json()
    assert rj["integrityPreserved"] is True
    assert rj["statistics"]["mediaSha256Ok"] >= 1
    assert rj["statistics"]["mediaHashDivergent"] >= 1
    assert rj["statistics"]["mediaMissingOnDisk"] >= 1

    rep_md = client.get("/api/report/md")
    assert rep_md.status_code == 200
    assert "INTEGRIDADE PRESERVADA" in rep_md.text

    rep_html = client.get("/api/report/html")
    assert rep_html.status_code == 200
    assert "ISO/IEC 27037" in rep_html.text

    # Case progress endpoint
    prog_res = client.get("/api/case/progress")
    assert prog_res.status_code == 200
    assert prog_res.json()["percent"] == 100

    # On-demand media SHA-256 verification endpoint
    ver_res = client.get(
        "/api/media/verify",
        params={"path": "Media/WhatsApp Voice Notes/202601/PTT-TEST-001.opus", "expected_hash": ""},
    )
    assert ver_res.status_code == 200
    assert ver_res.json()["diskMediaStatus"] == "PRESENTE"

    # Individual chat export (PDF A4 / HTML High-Contrast A4 / JSON / TXT)
    exp_pdf = client.get("/api/chats/5511999990001@s.whatsapp.net/export/pdf")
    assert exp_pdf.status_code == 200
    assert exp_pdf.headers["content-type"] == "application/pdf"
    assert exp_pdf.content.startswith(b"%PDF-")
    assert len(exp_pdf.content) > 1500

    exp_html = client.get("/api/chats/5511999990001@s.whatsapp.net/export/html")
    assert exp_html.status_code == 200
    assert "Extrato Pericial Individual" in exp_html.text
    assert "#DCF4E6" in exp_html.text
    assert "Metodologia, Reprodutibilidade" in exp_html.text

    exp_json = client.get("/api/chats/5511999990001@s.whatsapp.net/export/json")
    assert exp_json.status_code == 200
    ej = exp_json.json()
    assert ej["chat"]["totalExportedMessages"] == 6
    assert ej["forensicMethodology"]["license"] == "MIT License"

    exp_txt = client.get("/api/chats/5511999990001@s.whatsapp.net/export/txt")
    assert exp_txt.status_code == 200
    assert "EXTRATO INDIVIDUAL DE CONVERSA" in exp_txt.text

    # Methodology & scientific transparency endpoint
    meth_res = client.get("/api/methodology")
    assert meth_res.status_code == 200
    mj = meth_res.json()
    assert mj["license"] == "MIT License"
    assert any("ISO/IEC 27037" in s for s in mj["standards"])
    assert mj["asrOfflineMethodology"]["deterministicParameters"]["temperature"] == 0.0
    assert len(mj["reproducibilityCommands"]) >= 3

    # Windows host-path translation inside Docker (:ro path-jail preserved)
    prev_host = state.host_evidence_dir
    try:
        state.host_evidence_dir = r"D:\mock_case\whatsapp"
        translated = state._translate_host_path(r"D:\mock_case\whatsapp\Media")
        assert translated == "Media"
        assert state._translate_host_path(r"D:\mock_case\whatsapp\..\..\etc\passwd").endswith("passwd")
    finally:
        state.host_evidence_dir = prev_host


def test_crypt15_decrypt_endpoint_roundtrip(client: TestClient, tmp_path: Path) -> None:
    hex_key = "00112233 44556677 8899aabb ccddeeff 10213243 54657687 98a9bacb dcddedfe"
    enc_file = FIXTURES_DIR / "pytest_synthetic.db.crypt15"
    _build_synthetic_crypt15(FIXTURES_DIR / "modern_msgstore.db", enc_file, hex_key)
    try:
        res = client.post(
            "/api/case/decrypt15",
            json={
                "encryptedPath": "pytest_synthetic.db.crypt15",
                "keyInput": hex_key,
                "autoOpen": True,
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["decryptionAudit"]["appVersion"] == "2.26.46.82"
        assert body["case"]["totalChats"] == 2
        assert Path(body["decryptionAudit"]["decryptedPath"]).parent == (state.workspace_dir / "decrypted")
    finally:
        if enc_file.exists():
            enc_file.unlink()


def test_offline_audio_transcription_and_human_review(client: TestClient, tmp_path: Path) -> None:
    from app.forensics.transcriber import ForensicAudioTranscriber

    # Open modern fixture case
    open_res = client.post(
        "/api/case/open",
        json={
            "dbPath": "modern_msgstore.db",
            "waDbPath": "wa.db",
            "mediaRootPath": ".",
        },
    )
    assert open_res.status_code == 200

    # Inject deterministic offline ASR engine for CI (no 500MB download needed)
    def fake_asr(audio_path: Path, model_name: str, lang: str) -> dict:
        return {
            "engine": "faster-whisper 1.1.0 (test-stub)",
            "detectedLanguage": lang,
            "languageProbability": 0.99,
            "durationSeconds": 4.2,
            "segments": [
                {
                    "id": 0,
                    "start": 0.0,
                    "end": 4.2,
                    "text": "Confirmacao de entrega da evidencia digital.",
                    "avgLogprob": -0.22,
                    "noSpeechProb": 0.01,
                    "lowConfidence": False,
                }
            ],
        }

    prev_transcriber = state.transcriber
    state.transcriber = ForensicAudioTranscriber(workspace_dir=tmp_path, engine_override=fake_asr)
    try:
        st_res = client.get("/api/transcribe/status")
        assert st_res.status_code == 200
        assert st_res.json()["available"] is True

        # 1st call: fresh transcription
        t1 = client.post(
            "/api/transcribe/audio",
            json={"path": "Media/WhatsApp Voice Notes/202601/PTT-TEST-001.opus", "model": "small"},
        )
        assert t1.status_code == 200
        b1 = t1.json()
        assert b1["cached"] is False
        rec = b1["transcription"]
        assert len(rec["audioSha256Hex"]) == 64
        assert rec["confidenceLevel"] == "ALTA"
        assert rec["reviewStatus"] == "UNREVIEWED_AI"

        # 2nd call: instant SHA-256 cache hit
        t2 = client.post(
            "/api/transcribe/audio",
            json={"path": "Media/WhatsApp Voice Notes/202601/PTT-TEST-001.opus", "model": "small"},
        )
        assert t2.status_code == 200
        assert t2.json()["cached"] is True

        # Batch chat transcription
        batch = client.post(
            "/api/chats/5511999990001@s.whatsapp.net/transcribe",
            json={"model": "small"},
        )
        assert batch.status_code == 200
        assert batch.json()["fromCache"] >= 1

        # Human-in-the-Loop forensic review preserves immutable rawAiText
        rev = client.put(
            "/api/transcribe/review",
            json={
                "audioSha256Hex": rec["audioSha256Hex"],
                "reviewedText": "Confirmacao de entrega da evidencia digital (validado).",
                "reviewedBy": "Perito Teste 01",
                "reviewNotes": "Audio nitido sem ruido.",
            },
        )
        assert rev.status_code == 200
        rev_rec = rev.json()["transcription"]
        assert rev_rec["reviewStatus"] == "REVIEWED_BY_EXAMINER"
        assert rev_rec["rawAiText"] == "Confirmacao de entrega da evidencia digital."
        assert "validado" in rev_rec["reviewedText"]

        # Verify enrichment in chat export & ISO report
        exp_html = client.get("/api/chats/5511999990001@s.whatsapp.net/export/html")
        assert exp_html.status_code == 200
        assert "Perito Teste 01" in exp_html.text

        rep = client.get("/api/report/json").json()
        assert rep["audioTranscriptionAudit"]["totalTranscribedAudios"] == 1
        assert rep["audioTranscriptionAudit"]["reviewedByExaminer"] == 1
    finally:
        state.transcriber = prev_transcriber


def test_pdf_and_html_embed_real_disk_images_and_preserve_integrity(tmp_path: Path) -> None:
    import shutil
    from PIL import Image
    from app.forensics.chat_exporter import export_chat_html, export_chat_pdf
    from app.forensics.database import ForensicWhatsAppSession
    from app.forensics.integrity import compute_sha256_hex

    # Create isolated temp evidence directory with a real Pillow-encoded JPEG image
    shutil.copy2(FIXTURES_DIR / "modern_msgstore.db", tmp_path / "modern_msgstore.db")
    img_dir = tmp_path / "Media" / "WhatsApp Images"
    img_dir.mkdir(parents=True, exist_ok=True)
    real_img_path = img_dir / "IMG-TEST-OK.jpg"
    Image.new("RGB", (320, 240), color=(33, 192, 99)).save(real_img_path, format="JPEG")
    pre_img_sha = compute_sha256_hex(real_img_path)

    sess = ForensicWhatsAppSession(tmp_path / "modern_msgstore.db", media_root_path=tmp_path / "Media")
    try:
        chat = sess.chats_by_key["5511999990001@s.whatsapp.net"]
        msgs = sess.get_chat_messages(chat["key"], limit=100, offset=0, latest=False)

        html_out = export_chat_html(sess, chat, msgs)
        assert "data:image/jpeg;base64," in html_out
        assert "Imagem original em disco" in html_out
        assert "INTEGRIDADE PRESERVADA" in html_out

        pdf_bytes = export_chat_pdf(sess, chat, msgs)
        assert pdf_bytes.startswith(b"%PDF-")
        assert len(pdf_bytes) > 4000
        assert compute_sha256_hex(real_img_path) == pre_img_sha
    finally:
        sess.close()


def test_media_counts_around_row_id_upload_isolation_and_methodology(client: TestClient) -> None:
    # 1. Chat summary includes pre-computed mediaCount & mediaAlertCount for lazy-loading filters
    opened = client.post(
        "/api/case/open",
        json={"dbPath": "modern_msgstore.db", "waDbPath": "wa.db"},
    )
    assert opened.status_code == 200
    case_data = opened.json()
    chats_by_key = {c["key"]: c for c in case_data["chats"]}
    alfa = chats_by_key["5511999990001@s.whatsapp.net"]
    assert alfa["mediaCount"] >= 4
    assert alfa["mediaAlertCount"] >= 1  # IMG-MISSING.jpg

    # 2. Contextual jump via around_row_id returns window containing the target row
    around_res = client.get(
        "/api/chats/5511999990001@s.whatsapp.net/messages",
        params={"limit": 2, "around_row_id": 103},
    )
    assert around_res.status_code == 200
    around_row_ids = {m["forensicMetadata"]["rowId"] for m in around_res.json()["messages"]}
    assert 103 in around_row_ids

    # 3. Tested compatibility matrix & media linking policy in /api/methodology
    meth = client.get("/api/methodology")
    assert meth.status_code == 200
    mj = meth.json()
    compat = mj["testedCompatibility"]
    assert compat["whatsappAndroidVersion"] == "2.26.46.82"
    assert compat["androidOsVersion"] == "Android 14 (UP1A.231005.007)"
    assert compat["androidSecurityPatch"] == "2024-10-01"
    assert "Crypt 15" in compat["encryptionVersion"]
    assert "mediaLinkingPolicy" in mj["extractionAndProvenanceRules"]

    # 4. Multi-case isolation: uploading DB to /workspace/uploads must NOT auto-link /evidence/Media
    db_bytes = (FIXTURES_DIR / "modern_msgstore.db").read_bytes()
    up = client.post(
        "/api/evidence/upload",
        files={"file": ("isolated_case.db", db_bytes, "application/octet-stream")},
    )
    assert up.status_code == 200
    uploaded_path = up.json()["path"]

    opened_up = client.post("/api/case/open", json={"dbPath": uploaded_path})
    assert opened_up.status_code == 200
    up_meta = opened_up.json()["databaseMetadata"]
    assert up_meta["mediaRootPath"] == ""
    assert up_meta["mediaFilesIndexed"] == 0


def test_message_conversation_and_media_hashes_consistency(client: TestClient) -> None:
    opened = client.post(
        "/api/case/open",
        json={"dbPath": "modern_msgstore.db", "waDbPath": "wa.db"},
    )
    assert opened.status_code == 200

    chat_key = "5511999990001@s.whatsapp.net"
    msgs_res = client.get(f"/api/chats/{chat_key}/messages", params={"limit": 100})
    assert msgs_res.status_code == 200
    msgs = msgs_res.json()["messages"]
    assert len(msgs) == 6

    by_id = {m["id"]: m for m in msgs}
    for m in msgs:
        fm = m["forensicMetadata"]
        assert len(fm["messageSha256Hex"]) == 64
        assert fm["messageHashAlgorithm"] == "SHA-256(canonical-utf8-json-v1)"

    # Image OK, audio & video must have matching 64-char hex DB & Disk SHA-256
    for ok_id in ("MOD_KEY_102", "MOD_KEY_104", "MOD_KEY_106"):
        fm_ok = by_id[ok_id]["forensicMetadata"]
        assert fm_ok["diskMediaStatus"] == "SHA-256 OK"
        assert len(fm_ok["mediaFileHashSha256Hex"]) == 64
        assert fm_ok["mediaDiskSha256Hex"] == fm_ok["mediaFileHashSha256Hex"]

    # Tampered image must expose distinct DB vs Disk SHA-256 hex digests
    fm_tamp = by_id["MOD_KEY_103"]["forensicMetadata"]
    assert fm_tamp["diskMediaStatus"] == "HASH DIVERGENTE"
    assert len(fm_tamp["mediaFileHashSha256Hex"]) == 64
    assert len(fm_tamp["mediaDiskSha256Hex"]) == 64
    assert fm_tamp["mediaDiskSha256Hex"] != fm_tamp["mediaFileHashSha256Hex"]

    # Individual exports include conversation chain SHA-256, per-message SHA-256, and media hex SHA-256
    exp_json = client.get(f"/api/chats/{chat_key}/export/json")
    assert exp_json.status_code == 200
    ej = exp_json.json()
    conv_sha = ej["chat"]["conversationSha256Hex"]
    assert len(conv_sha) == 64
    assert ej["chat"]["messageHashAlgorithm"] == "SHA-256(canonical-utf8-json-v1)"

    exp_html = client.get(f"/api/chats/{chat_key}/export/html")
    assert exp_html.status_code == 200
    assert conv_sha in exp_html.text
    assert by_id["MOD_KEY_101"]["forensicMetadata"]["messageSha256Hex"] in exp_html.text
    assert by_id["MOD_KEY_104"]["forensicMetadata"]["mediaDiskSha256Hex"] in exp_html.text

    exp_txt = client.get(f"/api/chats/{chat_key}/export/txt")
    assert exp_txt.status_code == 200
    assert f"SHA-256 Conversa (Cadeia): {conv_sha}" in exp_txt.text
    assert f"[SHA-256 Msg] {by_id['MOD_KEY_101']['forensicMetadata']['messageSha256Hex']}" in exp_txt.text
    assert f"SHA256_Disco_Hex: {by_id['MOD_KEY_102']['forensicMetadata']['mediaDiskSha256Hex']}" in exp_txt.text

    exp_pdf = client.get(f"/api/chats/{chat_key}/export/pdf")
    assert exp_pdf.status_code == 200
    assert exp_pdf.content.startswith(b"%PDF-")

    # Global ISO Report must match the exact conversation chain SHA-256 & list media manifest
    rep_json = client.get("/api/report/json")
    assert rep_json.status_code == 200
    rj = rep_json.json()
    digests_by_key = {
        d["chatKey"]: d["conversationSha256Hex"]
        for d in rj["messageIntegritySummary"]["conversationDigests"]
    }
    assert digests_by_key[chat_key] == conv_sha
    assert len(rj["messageIntegritySummary"]["globalMessagesSha256Hex"]) == 64
    manifest_paths = {it["mediaPath"] for it in rj["mediaCryptographicManifest"]["items"]}
    assert "Media/WhatsApp Images/IMG-TEST-OK.jpg" in manifest_paths
    assert "Media/WhatsApp Voice Notes/202601/PTT-TEST-001.opus" in manifest_paths
    assert "Media/WhatsApp Video/VID-TEST-001.mp4" in manifest_paths

    rep_html = client.get("/api/report/html")
    assert rep_html.status_code == 200
    assert conv_sha in rep_html.text
    assert "Manifesto Criptografico de Midias" in rep_html.text

    rep_md = client.get("/api/report/md")
    assert rep_md.status_code == 200
    assert conv_sha in rep_md.text
    assert "Manifesto Criptografico de Midias" in rep_md.text


def test_pdf_renders_emojis_reactions_and_chat_db_id(client: TestClient) -> None:
    from app.forensics.chat_exporter import _safe_pdf_text, export_chat_pdf

    opened = client.post(
        "/api/case/open",
        json={"dbPath": "modern_msgstore.db", "waDbPath": "wa.db"},
    )
    assert opened.status_code == 200
    chats_by_key = {c["key"]: c for c in opened.json()["chats"]}
    chat_key = "5511999990001@s.whatsapp.net"
    alfa = chats_by_key[chat_key]
    assert alfa["chatRowIds"] == [1, 2]

    msgs_res = client.get(f"/api/chats/{chat_key}/messages", params={"limit": 50})
    assert msgs_res.status_code == 200
    mj = msgs_res.json()
    assert len(mj["conversationSha256Hex"]) == 64
    assert mj["chat"]["chatRowIds"] == [1, 2]

    # Verify emojis are NEVER silently dropped in PDF rendering
    rendered_txt = _safe_pdf_text("Teste 👍🔥🇧🇷 ❤️", is_ttf=True, allow_emoji_img=True)
    assert ("<img src=" in rendered_txt and ".png" in rendered_txt) or "[EMOJI:" in rendered_txt
    assert "Teste " in rendered_txt

    # Export PDF containing emojis in body and reactions + verify chatRowIds in TXT/HTML/JSON
    exp_json = client.get(f"/api/chats/{chat_key}/export/json").json()
    assert exp_json["chat"]["chatRowIds"] == [1, 2]
    assert exp_json["chat"]["conversationSha256Hex"] == mj["conversationSha256Hex"]

    exp_txt = client.get(f"/api/chats/{chat_key}/export/txt").text
    assert "ID Conversa (DB):       #1, #2" in exp_txt

    exp_html = client.get(f"/api/chats/{chat_key}/export/html").text
    assert "<strong>ID Conversa (DB):</strong> #1, #2" in exp_html

    synthetic_msgs = [
        {
            "id": "EMOJI_MSG_1",
            "timestamp": "2026-10-27T14:10:00Z",
            "fromMe": True,
            "type": "text",
            "text": "Aprovado 👍🔥🇧🇷 ❤️",
            "reactions": ["👍", "❤️"],
            "forensicMetadata": {
                "rowId": 999,
                "messageSha256Hex": "a" * 64,
                "timestampLocal": "2026-10-27 11:10:00",
            },
        }
    ]
    pdf_bytes = export_chat_pdf(state.session, alfa, synthetic_msgs)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 2500


def test_transcription_cache_strict_sha256_isolation_across_cases(
    client: TestClient, tmp_path: Path
) -> None:
    import shutil
    from app.forensics.transcriber import ForensicAudioTranscriber

    rel_audio = Path("Media/WhatsApp Voice Notes/202601/PTT-TEST-001.opus")

    def _prepare_case(name: str, audio_bytes: bytes) -> Path:
        case_dir = tmp_path / name
        case_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(FIXTURES_DIR / "modern_msgstore.db", case_dir / "modern_msgstore.db")
        shutil.copy2(FIXTURES_DIR / "wa.db", case_dir / "wa.db")
        audio_file = case_dir / rel_audio
        audio_file.parent.mkdir(parents=True, exist_ok=True)
        audio_file.write_bytes(audio_bytes)
        return case_dir

    _prepare_case("case_a", b"OggS-CASE-A-EVIDENCE-AUDIO-BYTES-001")
    _prepare_case("case_b", b"OggS-CASE-B-DIFFERENT-AUDIO-BYTES-002")
    case_c_dir = _prepare_case("case_c", b"OggS" + (b"C" * (2_200_000)))

    def fake_asr(audio_path: Path, model_name: str, lang: str) -> dict:
        tag = "CASO-A-SEGREDO" if "case_a" in str(audio_path) else "CASO-C-GRANDE"
        return {
            "engine": "faster-whisper 1.1.0 (test-stub)",
            "detectedLanguage": lang,
            "languageProbability": 0.99,
            "durationSeconds": 3.5,
            "segments": [
                {
                    "id": 0,
                    "start": 0.0,
                    "end": 3.5,
                    "text": f"Transcricao exclusiva {tag}.",
                    "avgLogprob": -0.2,
                    "noSpeechProb": 0.01,
                    "lowConfidence": False,
                }
            ],
        }

    prev_root = state.evidence_root
    prev_transcriber = state.transcriber
    state.evidence_root = tmp_path.resolve()
    state.transcriber = ForensicAudioTranscriber(
        workspace_dir=tmp_path / "shared_ws", engine_override=fake_asr
    )

    try:
        # 1. Open Case A and transcribe PTT-TEST-001.opus
        open_a = client.post(
            "/api/case/open",
            json={
                "dbPath": "case_a/modern_msgstore.db",
                "waDbPath": "case_a/wa.db",
                "mediaRootPath": "case_a/Media",
            },
        )
        assert open_a.status_code == 200

        tr_a = client.post(
            "/api/transcribe/audio",
            json={"path": rel_audio.as_posix(), "model": "small"},
        )
        assert tr_a.status_code == 200
        assert "CASO-A-SEGREDO" in tr_a.json()["transcription"]["rawAiText"]

        msgs_a = client.get("/api/chats/5511999990001@s.whatsapp.net/messages").json()["messages"]
        audio_a = [m for m in msgs_a if m["type"] == "audio"][0]
        assert audio_a["forensicMetadata"].get("aiTranscription") is not None
        assert "CASO-A-SEGREDO" in audio_a["forensicMetadata"]["aiTranscription"]["rawAiText"]

        rep_a = client.get("/api/report/json").json()
        assert rep_a["audioTranscriptionAudit"]["totalTranscribedAudios"] == 1

        # 2. Switch to Case B (identical relative filename, different bytes) -> ZERO leakage
        open_b = client.post(
            "/api/case/open",
            json={
                "dbPath": "case_b/modern_msgstore.db",
                "waDbPath": "case_b/wa.db",
                "mediaRootPath": "case_b/Media",
            },
        )
        assert open_b.status_code == 200

        msgs_b = client.get("/api/chats/5511999990001@s.whatsapp.net/messages").json()["messages"]
        audio_b = [m for m in msgs_b if m["type"] == "audio"][0]
        assert audio_b["forensicMetadata"].get("aiTranscription") is None

        exp_html_b = client.get("/api/chats/5511999990001@s.whatsapp.net/export/html").text
        assert "CASO-A-SEGREDO" not in exp_html_b

        rep_b = client.get("/api/report/json").json()
        assert rep_b["audioTranscriptionAudit"]["totalTranscribedAudios"] == 0

        # 3. Large audio (>2 MiB inline threshold) still attaches on demand via SHA-256,
        #    and immediately stops attaching if disk bytes change
        open_c = client.post(
            "/api/case/open",
            json={
                "dbPath": "case_c/modern_msgstore.db",
                "waDbPath": "case_c/wa.db",
                "mediaRootPath": "case_c/Media",
            },
        )
        assert open_c.status_code == 200

        tr_c = client.post(
            "/api/transcribe/audio",
            json={"path": rel_audio.as_posix(), "model": "small"},
        )
        assert tr_c.status_code == 200
        sha_c = tr_c.json()["transcription"]["audioSha256Hex"]

        msgs_c = client.get("/api/chats/5511999990001@s.whatsapp.net/messages").json()["messages"]
        audio_c = [m for m in msgs_c if m["type"] == "audio"][0]
        assert audio_c["forensicMetadata"].get("mediaDiskSha256Hex") == sha_c
        assert audio_c["forensicMetadata"].get("aiTranscription") is not None
        assert "CASO-C-GRANDE" in audio_c["forensicMetadata"]["aiTranscription"]["rawAiText"]

        # Mutate 1 byte of the large audio file and clear session RAM hash cache
        large_file = case_c_dir / rel_audio
        mutated = bytearray(large_file.read_bytes())
        mutated[-1] ^= 0xFF
        large_file.write_bytes(bytes(mutated))
        state.session._media_hash_cache.clear()

        msgs_c_mut = client.get("/api/chats/5511999990001@s.whatsapp.net/messages").json()["messages"]
        audio_c_mut = [m for m in msgs_c_mut if m["type"] == "audio"][0]
        assert audio_c_mut["forensicMetadata"].get("mediaDiskSha256Hex") != sha_c
        assert audio_c_mut["forensicMetadata"].get("aiTranscription") is None
    finally:
        if state.session is not None:
            state.session.close()
            state.session = None
        state.evidence_root = prev_root
        state.transcriber = prev_transcriber
