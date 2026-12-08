"""Individual forensic chat exporter (PDF A4, HTML5 High-Contrast A4, JSON, TXT)."""

from __future__ import annotations

import base64
import hashlib
import html
import io
import json
import platform
import re
import sqlite3
import tempfile
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from PIL import Image, ImageDraw, ImageFont, ImageOps
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (
    Image as RLImage,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from .database import ForensicWhatsAppSession
from .integrity import compute_conversation_sha256_hex, compute_sha256_hex
from .media_resolver import resolve_external_media_path

TOOL_VERSION = "HorusLex v2.2.3-forensic"
IMAGE_DISK_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp"}

_REGISTERED_FONT_PAIR: Optional[tuple[str, str]] = None
_EMOJI_FONT_CACHE: Optional[Any] = False
_EMOJI_PNG_CACHE: dict[str, Optional[Path]] = {}
_EMOJI_CACHE_DIR = Path(tempfile.gettempdir()) / "wa_forensic_emoji_cache"


def sanitize_export_filename(name: str, fallback: str = "conversa") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", name or "").strip("._-")
    return cleaned[:64] or fallback


def _pil_to_jpeg_bytes(img: Image.Image, max_width: int, max_height: int) -> bytes:
    """Normalize EXIF orientation, flatten alpha over white, resize in RAM, and encode JPEG."""
    normalized = ImageOps.exif_transpose(img)
    if normalized.mode in ("RGBA", "LA") or (
        normalized.mode == "P" and "transparency" in normalized.info
    ):
        rgba = normalized.convert("RGBA")
        bg = Image.new("RGB", rgba.size, (255, 255, 255))
        bg.paste(rgba, mask=rgba.split()[-1])
        rgb = bg
    elif normalized.mode != "RGB":
        rgb = normalized.convert("RGB")
    else:
        rgb = normalized

    if rgb.width > max_width or rgb.height > max_height:
        rgb.thumbnail((max_width, max_height), Image.Resampling.LANCZOS)

    out = io.BytesIO()
    rgb.save(out, format="JPEG", quality=84, optimize=True)
    return out.getvalue()


def _load_embedded_image_jpeg(
    session: ForensicWhatsAppSession,
    message: dict[str, Any],
    max_width: int = 960,
    max_height: int = 960,
    max_disk_bytes: int = 20 * 1024 * 1024,
) -> tuple[Optional[bytes], str]:
    """Load real image/sticker read-only into RAM (or fallback to DB thumbnail)."""
    fname = str(message.get("filename") or "").strip()
    mtype = str(message.get("type") or "").lower()
    ext = Path(fname).suffix.lower() if fname else ""

    if fname and (mtype in ("image", "sticker") or ext in IMAGE_DISK_EXTENSIONS):
        resolved = resolve_external_media_path(session.db_path, fname, session.media_root_path)
        if resolved is not None:
            disk_file, disk_size = resolved
            if 0 < disk_size <= max_disk_bytes:
                try:
                    with Image.open(disk_file) as im:
                        jpeg_bytes = _pil_to_jpeg_bytes(im, max_width=max_width, max_height=max_height)
                        return jpeg_bytes, "Imagem original em disco (redimensionada apenas para visualizacao)"
                except Exception:  # noqa: BLE001
                    pass

    thumb_b64 = message.get("image")
    if isinstance(thumb_b64, str) and thumb_b64.strip():
        try:
            raw_thumb = base64.b64decode(thumb_b64.strip())
            with Image.open(io.BytesIO(raw_thumb)) as im:
                jpeg_bytes = _pil_to_jpeg_bytes(im, max_width=max_width, max_height=max_height)
                return jpeg_bytes, "Miniatura armazenada no banco (arquivo original ausente em disco)"
        except Exception:  # noqa: BLE001
            pass

    return None, ""


def build_methodology_summary(
    session: Optional[ForensicWhatsAppSession] = None,
    post_sha256: Optional[str] = None,
) -> dict[str, Any]:
    """Build transparent forensic methodology, standards, parameters, and independent verification guide."""
    db_meta = session.get_database_metadata() if session is not None else {}
    initial_sha = str(db_meta.get("sha256") or "")
    final_sha = post_sha256 or (
        compute_sha256_hex(session.db_path) if session is not None else ""
    )
    integrity_preserved = bool(initial_sha) and (initial_sha == final_sha)

    return {
        "toolVersion": TOOL_VERSION,
        "license": "MIT License",
        "licenseUrl": "https://opensource.org/licenses/MIT",
        "openSourceNotice": (
            "Versao evoluida e aprimorada (Forensic Edition) do projeto open-source original "
            "WhatsApp Viewer (andreas-mausch/whatsapp-viewer v1.15, 2021), licenciada sob MIT License "
            "com codigo-fonte 100% auditavel por peritos e assistentes tecnicos."
        ),
        "testedCompatibility": {
            "upstreamOrigin": "Versao melhorada do projeto original andreas-mausch/whatsapp-viewer (v1.15, 2021, MIT)",
            "whatsappAndroidVersion": "2.26.46.82",
            "androidOsVersion": "Android 14 (UP1A.231005.007)",
            "androidSecurityPatch": "2024-10-01",
            "encryptionVersion": "Crypt 15 (.crypt15 — Protobuf + HKDF-SHA256 + AES-256-GCM + Zlib) + legado .crypt5-.crypt14",
            "supportedSchemas": "Schema Moderno (chat/message/jid/jid_map) e Schema Legado (chat_list/messages)",
        },
        "standards": [
            "ISO/IEC 27037:2012 (Identificacao, Coleta, Aquisicao e Preservacao)",
            "ISO/IEC 27042:2015 (Analise e Interpretacao de Evidencias Digitais)",
            "ISO/IEC 27043:2015 (Principios e Processos de Investigacao de Incidentes)",
            "NIST SP 800-86 (Integrating Forensic Techniques into Incident Response)",
            "SWGDE Best Practices for Digital Audio/Evidence Examination",
            "CPP Brasil arts. 158-A a 158-F (Cadeia de Custodia e Integridade)",
        ],
        "runtimeEnvironment": {
            "pythonVersion": platform.python_version(),
            "sqliteVersion": sqlite3.sqlite_version,
            "sqliteAccessMode": "SQLITE_OPEN_READONLY + URI mode=ro&immutable=1 + PRAGMA query_only=ON",
            "containerIsolation": "Volume de evidencia montado com :ro a nivel de kernel; artefatos derivados isolados em /workspace",
        },
        "chainOfCustodyVerification": {
            "databaseFilename": db_meta.get("filename", ""),
            "initialSha256": initial_sha,
            "postExportSha256": final_sha,
            "integrityPreserved": integrity_preserved if initial_sha else None,
            "md5": db_meta.get("md5", ""),
        },
        "extractionAndProvenanceRules": {
            "schemaDetection": (
                "Deteccao automatica dual-schema (legado: messages/chat_list; moderno 2023-2026+: message/chat/jid/jid_map) "
                "com unificacao deterministica entre @lid e @s.whatsapp.net via jid_map."
            ),
            "identityProvenance": (
                "Ordem de precedencia explicita e rotulada: (1) wa.db (wa_contacts / wa_vnames), "
                "(2) msgstore.db (lid_display_name / message_vcard), (3) chat.subject (grupos), "
                "(4) formatacao visual do JID canonico quando ausente na extracao."
            ),
            "mediaIntegrity": (
                "Conferencia em disco somente-leitura comparando SHA-256 Base64 calculado sobre o arquivo fisico "
                "contra message_media.file_hash; divergencias sao sempre expostas como HASH DIVERGENTE."
            ),
            "mediaLinkingPolicy": (
                "O banco msgstore.db armazena apenas miniaturas em baixa resolucao (message_thumbnail / media_hash_thumbnail) "
                "e ponteiros/hashes (message_media.file_path / file_hash). Audios, videos e fotos originais residem "
                "externamente na pasta Media/, vinculada automaticamente apenas quando pertence a mesma evidencia em /evidence:ro "
                "ou quando informada explicitamente (nunca misturada automaticamente em bancos avulsos de /workspace/uploads)."
            ),
            "imageExportPolicy": (
                "Imagens presentes em Media/ sao lidas estritamente em memoria RAM, ajustadas por orientacao EXIF "
                "e redimensionadas proporcionalmente (ate 960px no HTML / 95x105mm no PDF A4) apenas para visualizacao "
                "em folha A4, mantendo o arquivo original em disco bit-a-bit inalterado."
            ),
        },
        "cryptographicAlgorithms": {
            "hashes": "SHA-256 (FIPS 180-4, streaming 64 KB) + MD5 (legado comparativo)",
            "messageRecordHash": (
                "SHA-256(canonical-utf8-json-v1): JSON compacto ordenado (sort_keys=True, separators=(',',':')) "
                "sobre {v:1, chatKey, rowId, keyId, fromMe, timestampUtc, rawMessageType, senderJid, senderLid, "
                "rawText, rawCaption, mediaPath, mediaSha256DbBase64, quotedKeyId}."
            ),
            "conversationChainHash": (
                "SHA-256 em ASCII/UTF-8 sobre os hashes SHA-256 individuais das mensagens em ordem cronologica "
                "(timestamp ASC, _id ASC) separados por '\\n', comprovando integridade e nao-supressao."
            ),
            "crypt15Decryption": (
                "Parsing Protobuf do cabecalho + derivacao de chave RFC 5869 HKDF-SHA256 (info='backup encryption') "
                "+ decifragem AES-256-GCM + descompressao Zlib, gravando copia derivada somente em /workspace/decrypted."
            ),
        },
        "asrOfflineMethodology": {
            "engine": "faster-whisper (CTranslate2, CPU int8 — execucao 100% local/offline sem envio a nuvem)",
            "deterministicParameters": {
                "temperature": 0.0,
                "beamSize": 5,
                "vadFilter": True,
                "conditionOnPreviousText": False,
            },
            "probativeRule": (
                "Transcricoes de IA constituem artefatos derivados de apoio analitico, indexados pelo SHA-256 do audio "
                "em /workspace/transcriptions/index.json. A revisao humana (Human-in-the-Loop) registra texto validado "
                "pelo perito preservando integralmente o texto bruto original da IA (rawAiText)."
            ),
        },
        "reproducibilityCommands": [
            "sha256sum msgstore.db            # Linux/macOS: deve coincidir com SHA-256 Inicial e Pos-Analise",
            "certutil -hashfile msgstore.db SHA256   # Windows: validacao independente de integridade",
            "sqlite3 -readonly file:msgstore.db?mode=ro&immutable=1 \"SELECT COUNT(*) FROM message;\"",
            "openssl sha256 -binary Media/<arquivo> | openssl base64   # Confere message_media.file_hash",
        ],
    }


def _get_pdf_font_pair() -> tuple[str, str]:
    """Register Unicode TTF fonts once when available on Linux/Windows; fallback cleanly to Helvetica."""
    global _REGISTERED_FONT_PAIR
    if _REGISTERED_FONT_PAIR is not None:
        return _REGISTERED_FONT_PAIR

    candidates = [
        (
            Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
            Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
            "ForensicSans",
            "ForensicSans-Bold",
        ),
        (
            Path("C:/Windows/Fonts/segoeui.ttf"),
            Path("C:/Windows/Fonts/segoeuib.ttf"),
            "ForensicSegoe",
            "ForensicSegoe-Bold",
        ),
        (
            Path("C:/Windows/Fonts/arial.ttf"),
            Path("C:/Windows/Fonts/arialbd.ttf"),
            "ForensicArial",
            "ForensicArial-Bold",
        ),
    ]
    for reg_path, bold_path, reg_name, bold_name in candidates:
        if reg_path.is_file() and bold_path.is_file():
            try:
                pdfmetrics.registerFont(TTFont(reg_name, str(reg_path)))
                pdfmetrics.registerFont(TTFont(bold_name, str(bold_path)))
                _REGISTERED_FONT_PAIR = (reg_name, bold_name)
                return _REGISTERED_FONT_PAIR
            except Exception:  # noqa: BLE001
                continue

    _REGISTERED_FONT_PAIR = ("Helvetica", "Helvetica-Bold")
    return _REGISTERED_FONT_PAIR


def _get_emoji_font() -> Optional[ImageFont.FreeTypeFont]:
    """Load an offline color/vector emoji TTF once (NotoColorEmoji on Linux/Docker, Segoe UI Emoji on Windows)."""
    global _EMOJI_FONT_CACHE
    if _EMOJI_FONT_CACHE is not False:
        return _EMOJI_FONT_CACHE  # type: ignore[return-value]

    candidates = [
        Path("/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf"),
        Path("C:/Windows/Fonts/seguiemj.ttf"),
        Path("/usr/share/fonts/truetype/noto/NotoEmoji-Regular.ttf"),
        Path("/usr/share/fonts/truetype/ancient-scripts/Symbola_hint.ttf"),
    ]
    for font_path in candidates:
        if not font_path.is_file():
            continue
        for sz in (109, 64, 48, 32):
            try:
                loaded = ImageFont.truetype(str(font_path), sz)
                _EMOJI_FONT_CACHE = loaded
                return loaded
            except OSError:
                continue

    _EMOJI_FONT_CACHE = None
    return None


def _is_emoji_base(cp: int) -> bool:
    if cp >= 0x1F000:
        return True
    if 0x2600 <= cp <= 0x27BF or 0x2300 <= cp <= 0x23FF or 0x2B00 <= cp <= 0x2BFF:
        return True
    return cp in (
        0x00A9,
        0x00AE,
        0x203C,
        0x2049,
        0x2122,
        0x2139,
        0x2194,
        0x2195,
        0x2196,
        0x2197,
        0x2198,
        0x2199,
        0x21A9,
        0x21AA,
        0x24C2,
        0x25AA,
        0x25AB,
        0x25B6,
        0x25C0,
        0x25FB,
        0x25FC,
        0x25FD,
        0x25FE,
        0x3030,
        0x303D,
        0x3297,
        0x3299,
    )


def _split_emoji_sequences(text: str) -> list[tuple[bool, str]]:
    """Split text into [(is_emoji, segment)] preserving ZWJ, flags, skin tones & keycaps."""
    out: list[tuple[bool, str]] = []
    plain_buf: list[str] = []
    n = len(text)
    i = 0

    def _flush_plain() -> None:
        if plain_buf:
            out.append((False, "".join(plain_buf)))
            plain_buf.clear()

    while i < n:
        ch = text[i]
        cp = ord(ch)

        # Keycap sequence: [0-9#*] + optional FE0F + 20E3
        if ch in "0123456789#*" and (
            (i + 1 < n and ord(text[i + 1]) == 0x20E3)
            or (i + 2 < n and ord(text[i + 1]) == 0xFE0F and ord(text[i + 2]) == 0x20E3)
        ):
            _flush_plain()
            end = i + (2 if ord(text[i + 1]) == 0x20E3 else 3)
            out.append((True, text[i:end]))
            i = end
            continue

        # Regional indicator flag pair (e.g. BR)
        if 0x1F1E6 <= cp <= 0x1F1FF:
            _flush_plain()
            if i + 1 < n and 0x1F1E6 <= ord(text[i + 1]) <= 0x1F1FF:
                out.append((True, text[i : i + 2]))
                i += 2
            else:
                out.append((True, ch))
                i += 1
            continue

        if _is_emoji_base(cp):
            _flush_plain()
            seq = [ch]
            j = i + 1
            while j < n:
                ncp = ord(text[j])
                if ncp in (0xFE0E, 0xFE0F) or (0x1F3FB <= ncp <= 0x1F3FF):
                    seq.append(text[j])
                    j += 1
                    continue
                if ncp == 0x200D and j + 1 < n:
                    seq.append(text[j])
                    seq.append(text[j + 1])
                    j += 2
                    continue
                break
            out.append((True, "".join(seq)))
            i = j
            continue

        if cp in (0xFE0E, 0xFE0F, 0x200D):
            i += 1
            continue

        plain_buf.append(ch)
        i += 1

    _flush_plain()
    return out


def _render_emoji_png(seq: str) -> Optional[Path]:
    """Render a Unicode emoji sequence to a cached RGBA PNG in /tmp for ReportLab inline <img>."""
    if seq in _EMOJI_PNG_CACHE:
        cached = _EMOJI_PNG_CACHE[seq]
        if cached is None or cached.is_file():
            return cached

    font = _get_emoji_font()
    if font is None:
        _EMOJI_PNG_CACHE[seq] = None
        return None

    try:
        _EMOJI_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha1(seq.encode("utf-8")).hexdigest()
        png_path = _EMOJI_CACHE_DIR / f"emoji_{digest}.png"
        if png_path.is_file() and png_path.stat().st_size > 0:
            _EMOJI_PNG_CACHE[seq] = png_path
            return png_path

        canvas = Image.new("RGBA", (160, 160), (0, 0, 0, 0))
        draw = ImageDraw.Draw(canvas)
        try:
            draw.text((16, 16), seq, font=font, embedded_color=True)
        except TypeError:
            draw.text((16, 16), seq, font=font, fill=(17, 24, 32, 255))

        bbox = canvas.getbbox()
        if bbox is None:
            _EMOJI_PNG_CACHE[seq] = None
            return None

        cropped = canvas.crop(bbox)
        side = max(cropped.width, cropped.height, 1)
        square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
        square.paste(cropped, ((side - cropped.width) // 2, (side - cropped.height) // 2), cropped)
        square.thumbnail((48, 48), Image.Resampling.LANCZOS)
        square.save(png_path, format="PNG")
        _EMOJI_PNG_CACHE[seq] = png_path
        return png_path
    except Exception:  # noqa: BLE001
        _EMOJI_PNG_CACHE[seq] = None
        return None


def _emoji_forensic_fallback(seq: str) -> str:
    cps = [ord(c) for c in seq if ord(c) not in (0xFE0E, 0xFE0F, 0x200D)]
    if not cps:
        return ""
    first_name = unicodedata.name(chr(cps[0]), f"U+{cps[0]:04X}")
    codes = " ".join(f"U+{c:04X}" for c in cps)
    return html.escape(f"[EMOJI: {first_name} ({codes})]")


def _format_chat_row_ids(chat: dict[str, Any]) -> str:
    rids = chat.get("chatRowIds") or []
    return ", ".join(f"#{cid}" for cid in rids) if rids else "-"


def _safe_pdf_text(
    raw: str,
    is_ttf: bool,
    allow_emoji_img: bool = True,
    emoji_size_pt: float = 9.5,
) -> str:
    """Escape XML entities for ReportLab Paragraph and embed offline color emoji PNGs (never drop glyphs)."""
    cleaned = "".join(ch for ch in (raw or "") if ch == "\n" or ord(ch) >= 32)
    parts: list[str] = []

    for is_emoji, seg in _split_emoji_sequences(cleaned):
        if is_emoji:
            png_path = _render_emoji_png(seg) if allow_emoji_img else None
            if png_path is not None:
                src_attr = html.escape(png_path.as_posix(), quote=True)
                sz = f"{emoji_size_pt:.1f}"
                parts.append(
                    f'<img src="{src_attr}" width="{sz}" height="{sz}" valign="-2" />'
                )
            else:
                parts.append(_emoji_forensic_fallback(seg))
            continue

        if not is_ttf:
            out_chars: list[str] = []
            for ch in seg:
                if ord(ch) <= 255:
                    out_chars.append(ch)
                else:
                    out_chars.append(f"[U+{ord(ch):04X}]")
            seg_text = "".join(out_chars)
        else:
            out_chars = []
            for ch in seg:
                if ord(ch) <= 0xFFFF:
                    out_chars.append(ch)
                else:
                    out_chars.append(f"[U+{ord(ch):04X}]")
            seg_text = "".join(out_chars)
        parts.append(html.escape(seg_text).replace("\n", "<br/>"))

    return "".join(parts)


class _ForensicNumberedCanvas(rl_canvas.Canvas):
    """Two-pass canvas adding chain-of-custody page numbering footer on every A4 page."""

    def __init__(self, *args: Any, footer_prefix: str = "", font_name: str = "Helvetica", **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict[str, Any]] = []
        self._footer_prefix = footer_prefix
        self._font_name = font_name

    def showPage(self) -> None:  # noqa: N802
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        num_pages = len(self._saved_page_states)
        for state_dict in self._saved_page_states:
            self.__dict__.update(state_dict)
            self._draw_footer(num_pages)
            super().showPage()
        super().save()

    def _draw_footer(self, page_count: int) -> None:
        self.saveState()
        self.setStrokeColor(colors.HexColor("#CBD2D9"))
        self.setLineWidth(0.5)
        self.line(14 * mm, 12 * mm, A4[0] - 14 * mm, 12 * mm)
        self.setFont(self._font_name, 7.5)
        self.setFillColor(colors.HexColor("#3D4852"))
        self.drawString(14 * mm, 8.2 * mm, self._footer_prefix)
        self.drawRightString(A4[0] - 14 * mm, 8.2 * mm, f"Pagina {self._pageNumber} de {page_count}")
        self.restoreState()


def _resolve_conversation_sha256(
    session: ForensicWhatsAppSession,
    chat: dict[str, Any],
    messages: list[dict[str, Any]],
) -> str:
    try:
        db_digest = session.get_chat_conversation_sha256(chat["key"])
        if db_digest:
            return db_digest
    except Exception:  # noqa: BLE001
        pass
    return compute_conversation_sha256_hex(
        [str((m.get("forensicMetadata") or {}).get("messageSha256Hex") or "") for m in messages]
    )


def export_chat_json(
    session: ForensicWhatsAppSession,
    chat: dict[str, Any],
    messages: list[dict[str, Any]],
) -> str:
    post_sha = compute_sha256_hex(session.db_path)
    conversation_sha = _resolve_conversation_sha256(session, chat, messages)
    payload = {
        "exportStandard": "ISO/IEC 27037:2012; ISO/IEC 27042:2015; ISO/IEC 27043:2015; NIST SP 800-86",
        "exportedUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "integrityPostExportSha256": post_sha,
        "databaseMetadata": session.get_database_metadata(),
        "chat": {
            "key": chat["key"],
            "chatRowIds": chat.get("chatRowIds") or [],
            "contactName": chat["contactName"],
            "subject": chat.get("subject") or "",
            "displayNameSource": chat.get("displayNameSource") or "",
            "avatarSource": chat.get("avatarSource") or "",
            "totalExportedMessages": len(messages),
            "conversationSha256Hex": conversation_sha,
            "messageHashAlgorithm": "SHA-256(canonical-utf8-json-v1)",
        },
        "forensicMethodology": build_methodology_summary(session, post_sha256=post_sha),
        "messages": messages,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def export_chat_txt(
    session: ForensicWhatsAppSession,
    chat: dict[str, Any],
    messages: list[dict[str, Any]],
) -> str:
    meta = session.get_database_metadata()
    post_sha = compute_sha256_hex(session.db_path)
    conversation_sha = _resolve_conversation_sha256(session, chat, messages)
    lines = [
        "======================================================================",
        "WHATSAPP FORENSIC VIEWER — EXTRATO INDIVIDUAL DE CONVERSA (ISO 27037)",
        "Licenca Open Source: MIT License | Modo: SQLITE_OPEN_READONLY + immutable=1",
        "======================================================================",
        f"Exportado em (UTC):     {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"ID Conversa (DB):       {_format_chat_row_ids(chat)}",
        f"Conversa:               {chat['contactName']} ({chat['key']})",
        f"Proveniencia Nome:      {chat.get('displayNameSource') or '-'}",
        f"Banco Origem:           {meta['filename']}",
        f"SHA-256 Inicial:        {meta['sha256']}",
        f"SHA-256 Pos-Exportacao: {post_sha} ({'INTEGRIDADE PRESERVADA' if post_sha == meta['sha256'] else 'DIVERGENTE'})",
        f"SHA-256 Conversa (Cadeia): {conversation_sha}",
        f"Total Mensagens:        {len(messages)}",
        "----------------------------------------------------------------------",
        "",
    ]
    for m in messages:
        fm = m.get("forensicMetadata") or {}
        who = (
            (meta.get("ownerPushName") or "Proprietario")
            if m.get("fromMe")
            else (m.get("remoteResourceDisplayName") or m.get("remoteResource") or chat["contactName"])
        )
        ts_utc = m.get("timestamp") or "-"
        ts_loc = fm.get("timestampLocal") or ts_utc
        body = m.get("caption") or m.get("text") or f"[{m.get('type', 'mensagem')}]"
        lines.append(f"[{ts_loc} | UTC {ts_utc}] {who} (#{fm.get('rowId')} | {m.get('id')}):")
        lines.append(f"  {body}")
        lines.append(f"  [SHA-256 Msg] {fm.get('messageSha256Hex') or '-'}")
        if m.get("filename"):
            lines.append(
                f"  [Midia] {m['filename']} | Status: {fm.get('diskMediaStatus') or '-'} | "
                f"SHA256_Disco_Hex: {fm.get('mediaDiskSha256Hex') or '-'} | "
                f"SHA256_DB_Hex: {fm.get('mediaFileHashSha256Hex') or '-'} | "
                f"SHA256_DB_B64: {fm.get('mediaFileHashSha256Base64') or '-'}"
            )
        if fm.get("transcription"):
            lines.append(f"  [Transcricao Nativa msgstore.db] {fm['transcription']}")
        ai_t = fm.get("aiTranscription")
        if isinstance(ai_t, dict):
            shown_txt = ai_t.get("reviewedText") or ai_t.get("rawAiText") or ""
            lines.append(
                f"  [Transcricao Offline — {ai_t.get('provenanceLabel', 'IA Local')} | "
                f"Modelo: {ai_t.get('modelName', '')} | Confianca: {ai_t.get('confidenceLevel', '')} | "
                f"Audio SHA-256: {ai_t.get('audioSha256Hex', '')}]"
            )
            lines.append(f"    {shown_txt}")
            if ai_t.get("reviewedText") and ai_t.get("rawAiText"):
                lines.append(f"    [Texto Bruto IA Original]: {ai_t['rawAiText']}")
        lines.append("")
    return "\n".join(lines)


def export_chat_html(
    session: ForensicWhatsAppSession,
    chat: dict[str, Any],
    messages: list[dict[str, Any]],
) -> str:
    esc = html.escape
    meta = session.get_database_metadata()
    exported_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conversation_sha = _resolve_conversation_sha256(session, chat, messages)

    bubbles: list[str] = []
    embedded_images_count = 0
    for m in messages:
        fm = m.get("forensicMetadata") or {}
        from_me = bool(m.get("fromMe"))
        cls = "out" if from_me else "in"
        sender = (
            ""
            if from_me
            else f"<div class='sender'>{esc(m.get('remoteResourceDisplayName') or m.get('remoteResource') or chat['contactName'])}</div>"
        )
        body_parts: list[str] = []

        img_bytes, img_origin = _load_embedded_image_jpeg(session, m, max_width=960, max_height=960)
        if img_bytes is not None:
            embedded_images_count += 1
            b64_jpg = base64.b64encode(img_bytes).decode("ascii")
            status_lbl = fm.get("diskMediaStatus") or "PRESENTE"
            body_parts.append(
                "<figure class='img-wrap'>"
                f"<img class='chat-img' src='data:image/jpeg;base64,{b64_jpg}' alt='Evidencia visual' />"
                f"<figcaption>{esc(img_origin)} &#8226; {esc(status_lbl)}</figcaption>"
                "</figure>"
            )

        if m.get("filename"):
            status_tag = fm.get("diskMediaStatus") or "MIDIA"
            disk_hex = str(fm.get("mediaDiskSha256Hex") or "")
            db_hex = str(fm.get("mediaFileHashSha256Hex") or "")
            db_b64 = str(fm.get("mediaFileHashSha256Base64") or "")
            hash_bits = []
            if disk_hex:
                hash_bits.append(f"SHA-256 Disco (Hex): {disk_hex}")
            if db_hex:
                hash_bits.append(f"SHA-256 DB (Hex): {db_hex}")
            elif db_b64:
                hash_bits.append(f"SHA-256 DB (Base64): {db_b64}")
            hash_html = (
                f"<div class='media-hash'>{esc(' | '.join(hash_bits))}</div>"
                if hash_bits
                else ""
            )
            body_parts.append(
                f"<div class='media-chip'><strong>Arquivo:</strong> {esc(m['filename'])} <span>[{esc(status_tag)}]</span>{hash_html}</div>"
            )
        text_val = m.get("caption") or m.get("text") or ""
        if text_val:
            body_parts.append(f"<div class='body'>{esc(text_val).replace(chr(10), '<br/>')}</div>")
        if fm.get("transcription"):
            body_parts.append(
                f"<div class='trans'><div class='trans-lbl'>Transcricao Nativa (msgstore.db)</div>{esc(fm['transcription'])}</div>"
            )
        ai_t = fm.get("aiTranscription")
        if isinstance(ai_t, dict):
            shown_txt = ai_t.get("reviewedText") or ai_t.get("rawAiText") or ""
            badge = esc(ai_t.get("provenanceLabel") or "IA Local (nao revisada)")
            sha_short = esc(str(ai_t.get("audioSha256Hex") or "")[:16])
            raw_extra = (
                f"<div class='trans-raw'><strong>IA bruta preservada:</strong> {esc(str(ai_t.get('rawAiText') or ''))}</div>"
                if ai_t.get("reviewedText") and ai_t.get("rawAiText")
                else ""
            )
            body_parts.append(
                f"<div class='trans'>"
                f"<div class='trans-lbl'>{badge} &#8226; {esc(str(ai_t.get('modelName') or ''))} "
                f"&#8226; Confianca {esc(str(ai_t.get('confidenceLevel') or '-'))} &#8226; SHA256:{sha_short}...</div>"
                f"<div>{esc(shown_txt)}</div>"
                f"{raw_extra}"
                f"</div>"
            )
        if m.get("reactions"):
            body_parts.append(f"<div class='react'>{' '.join(esc(r) for r in m['reactions'])}</div>")

        meta_bits = [f"RowID #{fm.get('rowId')}", f"Local {fm.get('timestampLocal') or '-'}", f"UTC {m.get('timestamp') or '-'}"]
        if fm.get("forwardScore"):
            meta_bits.append(f"Encaminhada ({fm['forwardScore']})")
        if fm.get("editedTimestampUtc"):
            meta_bits.append("Editada")
        if fm.get("revokeTimestampUtc"):
            meta_bits.append("Apagada")

        msg_sha = str(fm.get("messageSha256Hex") or "")
        msg_hash_html = (
            f"<div class='hash-line'>SHA-256 Msg: {esc(msg_sha)}</div>"
            if msg_sha
            else ""
        )

        bubbles.append(
            f"<div class='row {cls}'><div class='bubble {cls}'>"
            f"{sender}{''.join(body_parts)}"
            f"<div class='meta'>{esc(' • '.join(meta_bits))}</div>"
            f"{msg_hash_html}"
            f"</div></div>"
        )

    post_sha = compute_sha256_hex(session.db_path)
    integrity_ok = bool(meta["sha256"]) and (post_sha == meta["sha256"])
    integrity_txt = (
        "INTEGRIDADE PRESERVADA (SHA-256 INALTERADO POS-EXPORTACAO)"
        if integrity_ok
        else "ALERTA: DIVERGENCIA DE SHA-256 DETECTADA"
    )

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8" />
<title>Extrato Pericial A4 — {esc(chat['contactName'])}</title>
<style>
  @page {{ size: A4; margin: 14mm; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; padding:18px 0; font-family:'Segoe UI',Arial,sans-serif; background:#EEF1F4; color:#111820; }}
  .sheet {{ max-width:210mm; margin:0 auto; background:#FFFFFF; border:1px solid #CBD2D9; border-radius:8px; overflow:hidden; box-shadow:0 4px 18px rgba(17,24,32,0.08); }}
  .hdr {{ background:#F4F6F8; padding:18px 22px; border-top:4px solid #0E7A4B; border-bottom:1px solid #CBD2D9; }}
  .hdr h1 {{ margin:0 0 6px; font-size:18px; color:#0B5D38; }}
  .hdr .sub {{ font-family:Consolas,monospace; font-size:11px; color:#1A232B; line-height:1.55; }}
  .custody-badge {{ display:inline-block; margin-top:8px; padding:4px 9px; border-radius:4px; font-family:Consolas,monospace; font-size:11px; font-weight:700; background:#DCF4E6; color:#0B5D38; border:1px solid #86C5A2; }}
  .chat {{ padding:18px 20px; display:flex; flex-direction:column; gap:10px; background:#FFFFFF; }}
  .row {{ display:flex; page-break-inside:avoid; break-inside:avoid; }}
  .row.out {{ justify-content:flex-end; }}
  .row.in {{ justify-content:flex-start; }}
  .bubble {{ max-width:78%; padding:10px 13px; border-radius:10px; font-size:13.5px; line-height:1.48; }}
  .bubble.out {{ background:#DCF4E6; border:1px solid #86C5A2; color:#0F1A14; border-top-right-radius:2px; }}
  .bubble.in {{ background:#F1F3F5; border:1px solid #CBD2D9; color:#111820; border-top-left-radius:2px; }}
  .sender {{ font-size:11.5px; font-weight:700; color:#0B5D38; margin-bottom:4px; }}
  .img-wrap {{ margin:0 0 7px; }}
  .chat-img {{ max-width:100%; max-height:360px; width:auto; border-radius:6px; border:1px solid #CBD2D9; display:block; background:#FFFFFF; }}
  .img-wrap figcaption {{ font-family:Consolas,monospace; font-size:10px; color:#3D4852; margin-top:3px; }}
  .media-chip {{ font-family:Consolas,monospace; font-size:11px; color:#111820; background:#FFFFFF; border:1px solid #CBD2D9; padding:4px 8px; border-radius:5px; margin-bottom:6px; word-break:break-all; }}
  .media-chip span {{ color:#0B5D38; font-weight:700; }}
  .media-hash {{ font-size:9.5px; color:#3D4852; margin-top:3px; word-break:break-all; }}
  .trans {{ font-size:12.5px; color:#111820; background:#F8FAFC; border:1px solid #D5DCE2; border-left:3.5px solid #0E7A4B; padding:7px 9px; border-radius:4px; margin-top:6px; font-style:normal; }}
  .trans-lbl {{ font-family:Consolas,monospace; font-size:10.5px; font-weight:700; color:#0B5D38; margin-bottom:3px; }}
  .trans-raw {{ font-size:11px; color:#3D4852; margin-top:4px; padding-top:4px; border-top:1px dashed #CBD2D9; }}
  .react {{ font-size:12px; margin-top:4px; }}
  .meta {{ font-family:Consolas,monospace; font-size:10.5px; color:#3D4852; margin-top:6px; text-align:right; }}
  .hash-line {{ font-family:Consolas,monospace; font-size:9.5px; color:#3D4852; margin-top:2px; text-align:right; word-break:break-all; }}
  .method {{ background:#F4F6F8; border-top:1px solid #CBD2D9; padding:14px 22px; font-size:11px; color:#1A232B; line-height:1.5; }}
  .method h2 {{ margin:0 0 6px; font-size:13px; color:#0B5D38; }}
  .method code {{ font-family:Consolas,monospace; background:#FFFFFF; border:1px solid #CBD2D9; padding:1px 4px; border-radius:3px; }}
  @media print {{
    body {{ background:#FFFFFF; padding:0; }}
    .sheet {{ border:none; box-shadow:none; max-width:none; border-radius:0; }}
  }}
</style>
</head>
<body>
  <div class="sheet">
    <header class="hdr">
      <h1>{esc(chat['contactName'])} — Extrato Pericial Individual (Padrao A4)</h1>
      <div class="sub">
        <strong>ID Conversa (DB):</strong> {esc(_format_chat_row_ids(chat))} | <strong>JID Canonico:</strong> {esc(chat['key'])} | <strong>Proveniencia do Nome:</strong> {esc(chat.get('displayNameSource') or '-')}<br/>
        <strong>Banco Origem:</strong> {esc(meta['filename'])} | <strong>Modo:</strong> {esc(meta.get('accessMode') or 'SQLITE_OPEN_READONLY')}<br/>
        <strong>SHA-256 Inicial:</strong> {esc(meta['sha256'])}<br/>
        <strong>SHA-256 Pos-Exportacao:</strong> {esc(post_sha)} | <strong>Exportado (UTC):</strong> {esc(exported_utc)} | <strong>Msgs:</strong> {len(messages)} | <strong>Imagens Embutidas:</strong> {embedded_images_count}<br/>
        <strong>SHA-256 da Conversa (Cadeia):</strong> {esc(conversation_sha)}
      </div>
      <div class="custody-badge">{esc(integrity_txt)}</div>
    </header>
    <main class="chat">
      {''.join(bubbles) or '<p style="color:#3D4852">Nenhuma mensagem nesta conversa.</p>'}
    </main>
    <footer class="method">
      <h2>Metodologia, Reprodutibilidade &amp; Licenciamento Open Source</h2>
      <div>
        <strong>Normas:</strong> ISO/IEC 27037:2012, ISO/IEC 27042:2015, ISO/IEC 27043:2015, NIST SP 800-86 e SWGDE.<br/>
        <strong>Integridade &amp; Nao-Repudio de Mensagens:</strong> Cada mensagem possui digest canonico <code>SHA-256(canonical-utf8-json-v1)</code> calculado sobre os campos imutaveis do SQLite; o <code>SHA-256 da Conversa (Cadeia)</code> encadeia cronologicamente todos os hashes das mensagens.<br/>
        <strong>Politica de Imagens &amp; Audios:</strong> Imagens presentes em <code>Media/</code> foram lidas estritamente em RAM e redimensionadas (ate 960px JPEG) apenas para compor este extrato; os arquivos originais permanecem bit-a-bit inalterados. Transcricoes de audio por IA local (<code>faster-whisper</code> CPU int8, <code>temperature=0</code>, Silero VAD) sao artefatos de apoio vinculados ao <code>SHA-256</code> do audio original.<br/>
        <strong>Ferramenta &amp; Licenca:</strong> {esc(TOOL_VERSION)} (MIT License) &#8226; SQLite <code>{esc(sqlite3.sqlite_version)}</code> &#8226; Conferencia independente: <code>sha256sum {esc(meta['filename'])}</code>.
      </div>
    </footer>
  </div>
</body>
</html>"""


def export_chat_pdf(
    session: ForensicWhatsAppSession,
    chat: dict[str, Any],
    messages: list[dict[str, Any]],
) -> bytes:
    """Generate a high-contrast A4 Forensic PDF with Chain of Custody, embedded images & ASR transcripts."""
    font_reg, font_bold = _get_pdf_font_pair()
    is_ttf = font_reg not in ("Helvetica", "Times-Roman", "Courier")

    meta = session.get_database_metadata()
    exported_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    post_sha = compute_sha256_hex(session.db_path)
    integrity_ok = bool(meta.get("sha256")) and (post_sha == meta.get("sha256"))
    conversation_sha = _resolve_conversation_sha256(session, chat, messages)

    buf = io.BytesIO()
    page_w, _page_h = A4
    usable_w = page_w - 28 * mm

    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=14 * mm,
        rightMargin=14 * mm,
        topMargin=16 * mm,
        bottomMargin=17 * mm,
        title=f"Extrato Pericial - {chat.get('contactName') or chat['key']}",
        author=TOOL_VERSION,
    )

    s_title = ParagraphStyle(
        "ForensicTitle", fontName=font_bold, fontSize=14, leading=17, textColor=colors.HexColor("#0B5D38")
    )
    s_sub = ParagraphStyle(
        "ForensicSub", fontName=font_reg, fontSize=8.5, leading=11.5, textColor=colors.HexColor("#1A232B")
    )
    s_sec = ParagraphStyle(
        "ForensicSec", fontName=font_bold, fontSize=10, leading=13, textColor=colors.HexColor("#0B5D38"), spaceBefore=4, spaceAfter=3
    )
    s_sender = ParagraphStyle(
        "BubbleSender", fontName=font_bold, fontSize=8.5, leading=11, textColor=colors.HexColor("#0B5D38"), spaceAfter=2
    )
    s_body = ParagraphStyle(
        "BubbleBody", fontName=font_reg, fontSize=9.2, leading=12.6, textColor=colors.HexColor("#111820")
    )
    s_img_cap = ParagraphStyle(
        "ImgCap", fontName=font_reg, fontSize=7.5, leading=9.5, textColor=colors.HexColor("#3D4852"), spaceBefore=2, spaceAfter=3
    )
    s_trans_hdr = ParagraphStyle(
        "TransHdr", fontName=font_bold, fontSize=7.8, leading=10, textColor=colors.HexColor("#0B5D38"), spaceAfter=1
    )
    s_trans_txt = ParagraphStyle(
        "TransTxt", fontName=font_reg, fontSize=8.5, leading=11.5, textColor=colors.HexColor("#111820")
    )
    s_meta = ParagraphStyle(
        "BubbleMeta", fontName=font_reg, fontSize=7.3, leading=9.5, textColor=colors.HexColor("#3D4852"), alignment=2, spaceBefore=3
    )
    s_hash = ParagraphStyle(
        "BubbleHash",
        fontName=font_reg,
        fontSize=6.8,
        leading=8.8,
        textColor=colors.HexColor("#3D4852"),
        wordWrap="CJK",
        spaceBefore=1.5,
    )
    s_method = ParagraphStyle(
        "MethodBox", fontName=font_reg, fontSize=7.8, leading=10.5, textColor=colors.HexColor("#1A232B")
    )

    story: list[Any] = []

    # 1. Header & Chain of Custody Block
    story.append(
        Paragraph(
            _safe_pdf_text(f"{chat.get('contactName') or chat['key']} — Extrato Pericial Individual (A4)", is_ttf),
            s_title,
        )
    )
    story.append(Spacer(1, 2 * mm))

    status_custody = (
        "INTEGRIDADE PRESERVADA (SHA-256 INALTERADO POS-EXPORTACAO)"
        if integrity_ok
        else "ALERTA: DIVERGENCIA DE SHA-256"
    )
    custody_rows = [
        [
            Paragraph(_safe_pdf_text("ID DB / JID Canonico", is_ttf, allow_emoji_img=False), s_sub),
            Paragraph(
                _safe_pdf_text(
                    f"ID Conversa (DB): {_format_chat_row_ids(chat)} | JID: {chat['key']} | Origem do Nome: {chat.get('displayNameSource') or '-'}",
                    is_ttf,
                    allow_emoji_img=False,
                ),
                s_sub,
            ),
        ],
        [
            Paragraph(_safe_pdf_text("Banco & Acesso", is_ttf), s_sub),
            Paragraph(
                _safe_pdf_text(
                    f"{meta.get('filename', '')} ({meta.get('fileSizeBytes', 0)} bytes) | "
                    f"{meta.get('accessMode', 'SQLITE_OPEN_READONLY')}",
                    is_ttf,
                ),
                s_sub,
            ),
        ],
        [
            Paragraph(_safe_pdf_text("SHA-256 Inicial", is_ttf), s_sub),
            Paragraph(_safe_pdf_text(str(meta.get("sha256", "")), is_ttf), s_sub),
        ],
        [
            Paragraph(_safe_pdf_text("SHA-256 Pos-Exportacao", is_ttf), s_sub),
            Paragraph(_safe_pdf_text(f"{post_sha}\n[{status_custody}]", is_ttf), s_sub),
        ],
        [
            Paragraph(_safe_pdf_text("MD5 / Midias / Data UTC", is_ttf), s_sub),
            Paragraph(
                _safe_pdf_text(
                    f"MD5: {meta.get('md5', '-')} | Midias: {meta.get('mediaRootPath') or 'Nenhuma vinculada'} | "
                    f"Exportado UTC: {exported_utc} | Mensagens: {len(messages)}",
                    is_ttf,
                ),
                s_sub,
            ),
        ],
        [
            Paragraph(_safe_pdf_text("SHA-256 Conversa (Cadeia)", is_ttf), s_sub),
            Paragraph(_safe_pdf_text(conversation_sha, is_ttf), s_sub),
        ],
    ]
    custody_tbl = Table(custody_rows, colWidths=[38 * mm, usable_w - 38 * mm])
    custody_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F4F6F8")),
                ("BACKGROUND", (0, 3), (-1, 3), colors.HexColor("#DCF4E6" if integrity_ok else "#FCE8E6")),
                ("BOX", (0, 0), (-1, -1), 0.7, colors.HexColor("#0E7A4B")),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD2D9")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(custody_tbl)
    story.append(Spacer(1, 3 * mm))

    # 2. Methodology & Reproducibility Banner
    method_text = (
        f"Metodologia & Reprodutibilidade ({TOOL_VERSION} • MIT License): "
        f"Normas ISO/IEC 27037:2012, 27042:2015, 27043:2015, NIST SP 800-86 e SWGDE. "
        f"Abertura SQLite {sqlite3.sqlite_version} em modo estrito somente-leitura. "
        "Cada mensagem possui hash canonico SHA-256(canonical-utf8-json-v1) e a conversa inteira possui hash de cadeia cronologica para nao-repudio. "
        "Imagens presentes em disco foram lidas em RAM e redimensionadas apenas para visualizacao A4 sem alterar originais. "
        "Transcricoes offline (faster-whisper CPU int8, temperature=0, Silero VAD) sao vinculadas ao SHA-256 do audio original."
    )
    method_tbl = Table([[Paragraph(_safe_pdf_text(method_text, is_ttf), s_method)]], colWidths=[usable_w])
    method_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD2D9")),
                ("LINEBEFORE", (0, 0), (0, -1), 2.5, colors.HexColor("#0E7A4B")),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.append(method_tbl)
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(_safe_pdf_text("Registro Cronologico da Conversa", is_ttf), s_sec))

    # 3. Messages as High-Contrast Left/Right Bubbles
    bubble_w = usable_w * 0.78
    spacer_w = usable_w - bubble_w
    max_img_w_pt = 95 * mm
    max_img_h_pt = 105 * mm

    if not messages:
        story.append(Paragraph(_safe_pdf_text("Nenhuma mensagem registrada nesta conversa.", is_ttf), s_body))
    else:
        for m in messages:
            fm = m.get("forensicMetadata") or {}
            from_me = bool(m.get("fromMe"))
            flow: list[Any] = []

            if not from_me:
                sender_name = (
                    m.get("remoteResourceDisplayName")
                    or m.get("remoteResource")
                    or chat.get("contactName")
                    or chat["key"]
                )
                flow.append(Paragraph(_safe_pdf_text(str(sender_name), is_ttf), s_sender))

            # Embedded real image (or DB thumbnail fallback)
            img_bytes, img_origin = _load_embedded_image_jpeg(session, m, max_width=960, max_height=960)
            if img_bytes is not None:
                try:
                    with Image.open(io.BytesIO(img_bytes)) as pil_im:
                        iw, ih = pil_im.size
                    if iw > 0 and ih > 0:
                        scale = min(max_img_w_pt / float(iw), max_img_h_pt / float(ih), 1.0)
                        draw_w = min(iw * scale, bubble_w - 14)
                        draw_h = draw_w * (float(ih) / float(iw))
                        if draw_h > max_img_h_pt:
                            draw_h = max_img_h_pt
                            draw_w = draw_h * (float(iw) / float(ih))
                        flow.append(RLImage(io.BytesIO(img_bytes), width=draw_w, height=draw_h))
                        status_lbl = fm.get("diskMediaStatus") or "PRESENTE"
                        flow.append(
                            Paragraph(
                                _safe_pdf_text(f"{img_origin} • {status_lbl}", is_ttf),
                                s_img_cap,
                            )
                        )
                except Exception:  # noqa: BLE001
                    pass

            if m.get("filename"):
                status_tag = fm.get("diskMediaStatus") or "MIDIA"
                flow.append(
                    Paragraph(
                        _safe_pdf_text(f"[Arquivo: {m['filename']} | Status: {status_tag}]", is_ttf),
                        s_img_cap,
                    )
                )
                disk_hex = str(fm.get("mediaDiskSha256Hex") or "")
                db_hex = str(fm.get("mediaFileHashSha256Hex") or "")
                db_b64 = str(fm.get("mediaFileHashSha256Base64") or "")
                if disk_hex:
                    flow.append(
                        Paragraph(_safe_pdf_text(f"SHA-256 Midia Disco (Hex): {disk_hex}", is_ttf), s_hash)
                    )
                if db_hex:
                    flow.append(
                        Paragraph(_safe_pdf_text(f"SHA-256 Midia DB (Hex): {db_hex}", is_ttf), s_hash)
                    )
                elif db_b64:
                    flow.append(
                        Paragraph(_safe_pdf_text(f"SHA-256 Midia DB (Base64): {db_b64}", is_ttf), s_hash)
                    )

            text_val = m.get("caption") or m.get("text") or ""
            if text_val:
                flow.append(Paragraph(_safe_pdf_text(str(text_val), is_ttf), s_body))

            # Transcriptions (Native DB + Offline AI / Examiner Review)
            if fm.get("transcription"):
                tr_tbl = Table(
                    [
                        [
                            Paragraph(_safe_pdf_text("Transcricao Nativa (msgstore.db)", is_ttf), s_trans_hdr),
                        ],
                        [
                            Paragraph(_safe_pdf_text(str(fm["transcription"]), is_ttf), s_trans_txt),
                        ],
                    ],
                    colWidths=[bubble_w - 14],
                )
                tr_tbl.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                            ("LINEBEFORE", (0, 0), (0, -1), 2.5, colors.HexColor("#0E7A4B")),
                            ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#D5DCE2")),
                            ("TOPPADDING", (0, 0), (-1, -1), 3),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                            ("LEFTPADDING", (0, 0), (-1, -1), 6),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                        ]
                    )
                )
                flow.append(Spacer(1, 1.5 * mm))
                flow.append(tr_tbl)

            ai_t = fm.get("aiTranscription")
            if isinstance(ai_t, dict):
                shown_txt = str(ai_t.get("reviewedText") or ai_t.get("rawAiText") or "")
                prov = str(ai_t.get("provenanceLabel") or "IA Local (nao revisada)")
                mdl = str(ai_t.get("modelName") or "")
                conf = str(ai_t.get("confidenceLevel") or "-")
                sha16 = str(ai_t.get("audioSha256Hex") or "")[:16]
                ai_rows: list[list[Any]] = [
                    [
                        Paragraph(
                            _safe_pdf_text(f"{prov} • {mdl} • Conf: {conf} • SHA256:{sha16}...", is_ttf),
                            s_trans_hdr,
                        )
                    ],
                    [Paragraph(_safe_pdf_text(shown_txt, is_ttf), s_trans_txt)],
                ]
                if ai_t.get("reviewedText") and ai_t.get("rawAiText"):
                    ai_rows.append(
                        [
                            Paragraph(
                                _safe_pdf_text(f"Texto bruto IA preservado: {ai_t['rawAiText']}", is_ttf),
                                s_img_cap,
                            )
                        ]
                    )
                ai_tbl = Table(ai_rows, colWidths=[bubble_w - 14])
                ai_tbl.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                            ("LINEBEFORE", (0, 0), (0, -1), 2.5, colors.HexColor("#0E7A4B")),
                            ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#D5DCE2")),
                            ("TOPPADDING", (0, 0), (-1, -1), 3),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                            ("LEFTPADDING", (0, 0), (-1, -1), 6),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                        ]
                    )
                )
                flow.append(Spacer(1, 1.5 * mm))
                flow.append(ai_tbl)

            if not flow:
                flow.append(Paragraph(_safe_pdf_text(f"[{m.get('type', 'mensagem')}]", is_ttf), s_body))

            reactions = m.get("reactions") or []
            if reactions:
                react_txt = "Reacoes: " + " ".join(str(r) for r in reactions)
                flow.append(
                    Paragraph(
                        _safe_pdf_text(react_txt, is_ttf, allow_emoji_img=True, emoji_size_pt=9.0),
                        s_img_cap,
                    )
                )

            meta_bits = [
                f"RowID #{fm.get('rowId')}",
                f"Local {fm.get('timestampLocal') or '-'}",
                f"UTC {m.get('timestamp') or '-'}",
            ]
            if fm.get("forwardScore"):
                meta_bits.append(f"Encaminhada ({fm['forwardScore']})")
            if fm.get("editedTimestampUtc"):
                meta_bits.append("Editada")
            if fm.get("revokeTimestampUtc"):
                meta_bits.append("Apagada")
            flow.append(Paragraph(_safe_pdf_text(" • ".join(meta_bits), is_ttf, allow_emoji_img=False), s_meta))
            if fm.get("messageSha256Hex"):
                flow.append(
                    Paragraph(
                        _safe_pdf_text(f"SHA-256 Msg: {fm['messageSha256Hex']}", is_ttf, allow_emoji_img=False),
                        s_hash,
                    )
                )

            bg_hex = "#DCF4E6" if from_me else "#F1F3F5"
            bd_hex = "#86C5A2" if from_me else "#CBD2D9"
            inner_bubble = Table([[flow]], colWidths=[bubble_w])
            inner_bubble.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg_hex)),
                        ("BOX", (0, 0), (-1, -1), 0.65, colors.HexColor(bd_hex)),
                        ("TOPPADDING", (0, 0), (-1, -1), 5),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                        ("LEFTPADDING", (0, 0), (-1, -1), 7),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                    ]
                )
            )

            outer_row = (
                Table([["", inner_bubble]], colWidths=[spacer_w, bubble_w])
                if from_me
                else Table([[inner_bubble, ""]], colWidths=[bubble_w, spacer_w])
            )
            outer_row.setStyle(
                TableStyle(
                    [
                        ("LEFTPADDING", (0, 0), (-1, -1), 0),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                        ("TOPPADDING", (0, 0), (-1, -1), 0),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]
                )
            )
            story.append(outer_row)
            story.append(Spacer(1, 2.2 * mm))

    footer_prefix = (
        f"HorusLex Forensic Edition (MIT) | ISO/IEC 27037 / 27042 | DB SHA-256: {str(meta.get('sha256', ''))[:16]}..."
    )
    doc.build(
        story,
        canvasmaker=lambda *args, **kwargs: _ForensicNumberedCanvas(
            *args, footer_prefix=footer_prefix, font_name=font_reg, **kwargs
        ),
    )
    return buf.getvalue()
