"""FastAPI Web-First Forensic Backend (Option A: Python 3.12 + Docker :ro + React SPA)."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, File, HTTPException, Query, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .forensics.chat_exporter import (
    build_methodology_summary,
    export_chat_html,
    export_chat_json,
    export_chat_pdf,
    export_chat_txt,
    sanitize_export_filename,
)
from .forensics.crypt15 import decrypt_crypt15
from .forensics.database import ForensicWhatsAppSession
from .forensics.media_resolver import (
    find_avatar_file,
    guess_media_mime_type,
    resolve_external_media_path,
)
from .forensics.report_generator import (
    build_custody_report_data,
    render_report_html,
    render_report_json,
    render_report_markdown,
)
from .forensics.transcriber import ForensicAudioTranscriber


def _resolve_default_evidence_root() -> Path:
    env_val = os.environ.get("WA_EVIDENCE_ROOT", "").strip()
    if env_val:
        return Path(env_val).resolve()
    docker_evidence = Path("/evidence")
    if docker_evidence.is_dir():
        return docker_evidence.resolve()
    repo_fixtures = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "generated"
    if repo_fixtures.is_dir():
        return repo_fixtures.resolve()
    return Path.cwd().resolve()


def _resolve_workspace_dir() -> Path:
    env_val = os.environ.get("WA_WORKSPACE_DIR", "").strip()
    if env_val:
        p = Path(env_val).resolve()
    else:
        p = Path(tempfile.gettempdir()) / "wa_viewer_forensic_workspace"
    p.mkdir(parents=True, exist_ok=True)
    return p


class OpenCaseRequest(BaseModel):
    dbPath: str
    waDbPath: Optional[str] = None
    mediaRootPath: Optional[str] = None


class Decrypt15Request(BaseModel):
    encryptedPath: str
    keyInput: str
    outputFilename: Optional[str] = None
    autoOpen: bool = True
    waDbPath: Optional[str] = None
    mediaRootPath: Optional[str] = None


class TranscribeAudioRequest(BaseModel):
    path: str
    model: Optional[str] = None
    language: str = "pt"
    force: bool = False


class TranscribeChatRequest(BaseModel):
    model: Optional[str] = None
    language: str = "pt"
    force: bool = False


class ReviewTranscriptionRequest(BaseModel):
    audioSha256Hex: str
    reviewedText: str
    reviewedBy: str = ""
    reviewNotes: str = ""


class BackendState:
    def __init__(self) -> None:
        self.evidence_root: Path = _resolve_default_evidence_root()
        self.host_evidence_dir: str = os.environ.get("WA_HOST_EVIDENCE_DIR", "").strip()
        self.workspace_dir: Path = _resolve_workspace_dir()
        self.session: Optional[ForensicWhatsAppSession] = None
        self.transcriber: ForensicAudioTranscriber = ForensicAudioTranscriber(
            workspace_dir=self.workspace_dir,
            default_model=os.environ.get("WA_WHISPER_MODEL", "small").strip() or "small",
        )
        self.progress: dict[str, Any] = {
            "active": False,
            "percent": 0,
            "stage": "",
            "detail": "",
            "error": "",
        }
        self.transcribe_progress: dict[str, Any] = {
            "active": False,
            "percent": 0,
            "current": 0,
            "total": 0,
            "currentFile": "",
            "doneCount": 0,
            "skippedCached": 0,
            "errorCount": 0,
        }

    def attach_cached_transcriptions(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Attach cached AI transcriptions strictly by verified SHA-256 (never filename alone)."""
        if not messages or not self.transcriber.has_any_records():
            return messages
        for m in messages:
            if m.get("type") not in ("audio", "video"):
                continue
            fm = m.get("forensicMetadata")
            if not isinstance(fm, dict):
                continue

            fname = str(m.get("filename") or "")
            disk_hex = str(fm.get("mediaDiskSha256Hex") or "").strip().lower()
            db_hex = str(fm.get("mediaFileHashSha256Hex") or "").strip().lower()
            resolved_disk_path = str(fm.get("resolvedDiskPath") or "")

            rec: Optional[dict[str, Any]] = None
            if disk_hex:
                rec = self.transcriber.get_cached_by_sha256(disk_hex)
            elif resolved_disk_path and self.session is not None:
                # For large (>2 MiB) disk audio/video not hashed inline, compute SHA-256 on demand
                # only if the DB hash or filename hint indicates a cached transcription may exist.
                might_exist = bool(
                    (db_hex and self.transcriber.get_cached_by_sha256(db_hex) is not None)
                    or (fname and self.transcriber.has_cached_relpath(fname))
                )
                if might_exist:
                    computed_hex = self.session.get_disk_file_sha256_hex(resolved_disk_path)
                    if computed_hex:
                        fm["mediaDiskSha256Hex"] = computed_hex
                        rec = self.transcriber.get_cached_by_sha256(computed_hex)
            elif db_hex:
                rec = self.transcriber.get_cached_by_sha256(db_hex)

            if rec is not None:
                fm["aiTranscription"] = rec
        return messages

    def set_progress(
        self,
        active: bool,
        percent: int,
        stage: str,
        detail: str = "",
        error: str = "",
    ) -> None:
        self.progress = {
            "active": active,
            "percent": max(0, min(100, int(percent))),
            "stage": stage,
            "detail": detail,
            "error": error,
        }

    def allowed_roots(self) -> list[Path]:
        return [
            self.evidence_root.resolve(),
            (self.workspace_dir / "decrypted").resolve(),
            (self.workspace_dir / "uploads").resolve(),
        ]

    def _translate_host_path(self, raw_path: str) -> str:
        """Translate Windows host paths pasted into Docker (Linux) cleanly into /evidence relative paths."""
        cleaned = raw_path.strip().strip('"').strip("'")
        if not cleaned:
            return cleaned
        norm = cleaned.replace("\\", "/")
        # Reject any path traversal outright before translation
        if ".." in norm.split("/"):
            return cleaned

        if self.host_evidence_dir:
            host_norm = self.host_evidence_dir.strip().strip('"').strip("'").replace("\\", "/").rstrip("/")
            if host_norm and norm.lower() == host_norm.lower():
                return "."
            if host_norm and norm.lower().startswith(host_norm.lower() + "/"):
                return norm[len(host_norm) + 1 :]

        # If running on POSIX (Docker Linux) and user pasted a Windows drive path like D:/.../Media
        if os.name != "nt" and len(norm) >= 3 and norm[1] == ":" and norm[2] == "/":
            parts = [p for p in norm[3:].split("/") if p]
            for i in range(len(parts)):
                rel_try = Path(*parts[i:])
                candidate = (self.evidence_root / rel_try).resolve()
                try:
                    candidate.relative_to(self.evidence_root.resolve())
                except ValueError:
                    continue
                if candidate.exists():
                    return rel_try.as_posix()

        return norm

    def resolve_jailed_path(self, raw_path: str, must_exist: bool = True) -> Path:
        """Resolve a user-supplied relative or absolute path strictly within allowed roots."""
        if not raw_path or "\x00" in raw_path:
            raise HTTPException(status_code=400, detail="Caminho invalido.")
        translated = self._translate_host_path(raw_path)
        candidate = Path(translated)
        if not candidate.is_absolute():
            candidate = self.evidence_root / candidate
        resolved = candidate.resolve()

        allowed = False
        for root in self.allowed_roots():
            try:
                resolved.relative_to(root)
                allowed = True
                break
            except ValueError:
                continue

        if not allowed:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"Acesso negado: caminho fora da pasta de evidencia autorizada ({self.evidence_root}). "
                    "Use o caminho relativo dentro de /evidence (ex.: Media ou data-base/.../wa.db)."
                ),
            )
        if must_exist and not resolved.exists():
            raise HTTPException(
                status_code=404,
                detail=(
                    f"Arquivo ou pasta nao encontrado em {self.evidence_root}: '{raw_path}'. "
                    "Dica: clique diretamente no item no explorador ao lado."
                ),
            )
        return resolved

    def open_case(
        self,
        db_path: Path,
        wa_db_path: Optional[Path] = None,
        media_root_path: Optional[Path] = None,
    ) -> ForensicWhatsAppSession:
        self.set_progress(True, 5, "Iniciando abertura", f"Preparando {db_path.name}...")
        try:
            if self.session is not None:
                self.session.close()
                self.session = None

            uploads_root = (self.workspace_dir / "uploads").resolve()
            is_uploaded_db = False
            try:
                db_path.resolve().relative_to(uploads_root)
                is_uploaded_db = True
            except ValueError:
                is_uploaded_db = False

            resolved_media = media_root_path
            if resolved_media is None and not is_uploaded_db:
                candidate_media = self.evidence_root / "Media"
                if candidate_media.is_dir():
                    resolved_media = candidate_media
                elif self.evidence_root.is_dir():
                    resolved_media = self.evidence_root

            self.session = ForensicWhatsAppSession(
                db_path=db_path,
                wa_db_path=wa_db_path,
                media_root_path=resolved_media,
                progress_cb=lambda pct, stg, det: self.set_progress(True, pct, stg, det),
            )
            self.set_progress(
                False,
                100,
                "Caso carregado",
                f"{len(self.session.chats)} conversas prontas em modo somente-leitura.",
            )
            return self.session
        except Exception as exc:
            self.set_progress(False, 0, "Erro ao abrir caso", "", str(exc))
            raise


state = BackendState()

# Auto-open default DB if WA_AUTO_OPEN_DB is set (useful for 1-command Docker launches)
_auto_db = os.environ.get("WA_AUTO_OPEN_DB", "").strip()
if _auto_db:
    try:
        _db_p = state.resolve_jailed_path(_auto_db)
        _wa_env = os.environ.get("WA_AUTO_OPEN_WADB", "").strip()
        _media_env = os.environ.get("WA_AUTO_OPEN_MEDIA", "").strip()
        state.open_case(
            db_path=_db_p,
            wa_db_path=state.resolve_jailed_path(_wa_env) if _wa_env else None,
            media_root_path=state.resolve_jailed_path(_media_env) if _media_env else None,
        )
    except Exception:  # noqa: BLE001
        pass


app = FastAPI(
    title="HorusLex — Forensic WhatsApp API",
    version="2.2.3-web-docker",
    description="Strictly read-only forensic WhatsApp SQLite & Media API (ISO/IEC 27037, 27042, 27043)",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8080",
        "http://127.0.0.1:8080",
        "http://localhost:8090",
        "http://127.0.0.1:8090",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)


@app.get("/api/health")
def api_health() -> dict[str, Any]:
    return {
        "status": "ok",
        "version": "2.2.3-web-docker",
        "accessMode": "SQLITE_OPEN_READONLY + immutable=1 + PRAGMA query_only=ON",
        "evidenceRoot": str(state.evidence_root),
        "hostEvidenceDir": state.host_evidence_dir or "",
        "hasActiveCase": state.session is not None,
        "activeDatabase": state.session.get_database_metadata() if state.session else None,
    }


@app.get("/api/evidence/discover")
def api_discover_evidence() -> dict[str, Any]:
    """Fast shallow scan (depth <= 4, skipping Media subtrees) to auto-discover DBs, crypt15 & Media roots."""
    root = state.evidence_root.resolve()
    databases: list[dict[str, Any]] = []
    wa_databases: list[dict[str, Any]] = []
    encrypted: list[dict[str, Any]] = []
    media_dirs: list[dict[str, Any]] = []

    def _walk(cur: Path, depth: int) -> None:
        if depth > 4:
            return
        try:
            items = sorted(cur.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return
        for item in items:
            try:
                rel = item.resolve().relative_to(root).as_posix()
            except (OSError, ValueError):
                continue
            name_low = item.name.lower()
            if item.is_dir():
                if name_low == "media":
                    media_dirs.append({"name": item.name, "relativePath": rel})
                    continue  # Never recurse into tens of thousands of media files
                if name_low.startswith(".") or name_low in ("node_modules", ".git", "__pycache__"):
                    continue
                _walk(item, depth + 1)
            elif item.is_file():
                try:
                    size = item.stat().st_size
                except OSError:
                    size = 0
                if name_low.endswith(".crypt15"):
                    encrypted.append({"name": item.name, "relativePath": rel, "sizeBytes": size})
                elif name_low.endswith(".db"):
                    if "wa.db" in name_low or name_low.startswith("wa_") or name_low == "wa.db":
                        wa_databases.append({"name": item.name, "relativePath": rel, "sizeBytes": size})
                    else:
                        databases.append({"name": item.name, "relativePath": rel, "sizeBytes": size})

    if root.is_dir():
        _walk(root, 0)

    # Also include previously uploaded / decrypted files in /workspace
    uploaded_files: list[dict[str, Any]] = []
    for sub_name in ("decrypted", "uploads"):
        sub_dir = state.workspace_dir / sub_name
        if sub_dir.is_dir():
            for f in sorted(sub_dir.iterdir(), key=lambda p: p.name.lower()):
                if f.is_file():
                    uploaded_files.append(
                        {
                            "name": f.name,
                            "path": str(f.resolve()),
                            "source": sub_name,
                            "sizeBytes": f.stat().st_size,
                        }
                    )

    return {
        "evidenceRoot": str(root),
        "hostEvidenceDir": state.host_evidence_dir or "",
        "databases": databases,
        "waDatabases": wa_databases,
        "encryptedFiles": encrypted,
        "mediaDirs": media_dirs,
        "workspaceFiles": uploaded_files,
    }


@app.post("/api/evidence/upload")
async def api_upload_workspace_file(file: UploadFile = File(...)) -> dict[str, Any]:
    """Copy a single DB/key/.crypt15 file into isolated /workspace/uploads (never touches /evidence:ro)."""
    raw_name = Path(file.filename or "uploaded.db").name
    safe_name = "".join(c if (c.isalnum() or c in "._-") else "_" for c in raw_name).strip("._") or "uploaded.db"
    uploads_dir = state.workspace_dir / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    dest = (uploads_dir / safe_name).resolve()
    dest.relative_to(uploads_dir.resolve())

    total = 0
    with dest.open("wb") as out:
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
            total += len(chunk)

    return {
        "name": safe_name,
        "path": str(dest),
        "sizeBytes": total,
        "ext": dest.suffix.lower(),
    }


@app.get("/api/evidence/browse")
def api_browse_evidence(path: str = Query(default="")) -> dict[str, Any]:
    """Read-only directory browser jailed inside EVIDENCE_ROOT (+ decrypted workspace)."""
    target_dir = state.evidence_root if not path.strip() else state.resolve_jailed_path(path)
    if not target_dir.is_dir():
        raise HTTPException(status_code=400, detail="O caminho informado nao e um diretorio.")

    entries: list[dict[str, Any]] = []
    try:
        for child in sorted(target_dir.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            try:
                is_dir = child.is_dir()
                size = 0 if is_dir else child.stat().st_size
                rel = child.resolve().relative_to(state.evidence_root.resolve()).as_posix()
                entries.append(
                    {
                        "name": child.name,
                        "relativePath": rel,
                        "isDir": is_dir,
                        "sizeBytes": size,
                        "ext": child.suffix.lower() if not is_dir else "",
                    }
                )
            except (OSError, ValueError):
                continue
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"Erro ao listar diretorio: {exc}") from exc

    decrypted_dir = state.workspace_dir / "decrypted"
    decrypted_files: list[dict[str, Any]] = []
    if decrypted_dir.is_dir():
        for child in sorted(decrypted_dir.iterdir(), key=lambda p: p.name.lower()):
            if child.is_file():
                decrypted_files.append(
                    {
                        "name": child.name,
                        "path": str(child.resolve()),
                        "sizeBytes": child.stat().st_size,
                    }
                )

    rel_current = ""
    try:
        rel_current = target_dir.resolve().relative_to(state.evidence_root.resolve()).as_posix()
        if rel_current == ".":
            rel_current = ""
    except ValueError:
        rel_current = ""

    return {
        "evidenceRoot": str(state.evidence_root),
        "hostEvidenceDir": state.host_evidence_dir or "",
        "currentPath": rel_current,
        "entries": entries,
        "decryptedFiles": decrypted_files,
    }


@app.post("/api/case/open")
def api_open_case(req: OpenCaseRequest) -> dict[str, Any]:
    db_path = state.resolve_jailed_path(req.dbPath)
    if not db_path.is_file():
        raise HTTPException(status_code=400, detail="dbPath deve apontar para um arquivo msgstore.db valido.")
    wa_path = state.resolve_jailed_path(req.waDbPath) if req.waDbPath and req.waDbPath.strip() else None
    media_root = state.resolve_jailed_path(req.mediaRootPath) if req.mediaRootPath and req.mediaRootPath.strip() else None
    if media_root is not None and not media_root.is_dir():
        raise HTTPException(status_code=400, detail="mediaRootPath deve ser um diretorio.")

    try:
        session = state.open_case(db_path=db_path, wa_db_path=wa_path, media_root_path=media_root)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Falha ao abrir banco WhatsApp: {exc}") from exc

    return {
        "databaseMetadata": session.get_database_metadata(),
        "totalChats": len(session.chats),
        "chats": session.chats,
    }


@app.post("/api/case/decrypt15")
def api_decrypt15(req: Decrypt15Request) -> dict[str, Any]:
    enc_path = state.resolve_jailed_path(req.encryptedPath)
    if not enc_path.is_file():
        raise HTTPException(status_code=400, detail="Arquivo .crypt15 nao encontrado.")

    out_name = (req.outputFilename or f"{enc_path.stem}.decrypted.db").strip()
    out_name = Path(out_name).name  # prevent traversal in output filename
    out_path = (state.workspace_dir / "decrypted" / out_name).resolve()

    try:
        audit = decrypt_crypt15(enc_path, out_path, req.keyInput)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    opened_case = None
    if req.autoOpen:
        wa_path = state.resolve_jailed_path(req.waDbPath) if req.waDbPath and req.waDbPath.strip() else None
        media_root = (
            state.resolve_jailed_path(req.mediaRootPath)
            if req.mediaRootPath and req.mediaRootPath.strip()
            else None
        )
        session = state.open_case(db_path=out_path, wa_db_path=wa_path, media_root_path=media_root)
        opened_case = {
            "databaseMetadata": session.get_database_metadata(),
            "totalChats": len(session.chats),
            "chats": session.chats,
        }

    return {"decryptionAudit": audit, "case": opened_case}


@app.get("/api/case/progress")
def api_get_case_progress() -> dict[str, Any]:
    return state.progress


@app.get("/api/case")
def api_get_case() -> dict[str, Any]:
    if state.session is None:
        raise HTTPException(status_code=404, detail="Nenhum caso aberto no momento.")
    return {
        "databaseMetadata": state.session.get_database_metadata(),
        "totalChats": len(state.session.chats),
        "chats": state.session.chats,
    }


@app.get("/api/methodology")
def api_get_methodology() -> dict[str, Any]:
    return build_methodology_summary(state.session)


@app.get("/api/chats/{chat_key:path}/export/{fmt}")
def api_export_chat(
    chat_key: str,
    fmt: str,
    limit: int = Query(default=50000, ge=1, le=200000),
) -> Response:
    if state.session is None:
        raise HTTPException(status_code=404, detail="Nenhum caso aberto no momento.")
    chat = state.session.chats_by_key.get(chat_key)
    if chat is None:
        raise HTTPException(status_code=404, detail="Conversa nao encontrada.")
    fmt_low = fmt.lower()
    if fmt_low not in ("pdf", "html", "json", "txt"):
        raise HTTPException(status_code=400, detail="Formato invalido. Use pdf, html, json ou txt.")

    messages = state.attach_cached_transcriptions(
        state.session.get_chat_messages(
            chat_key, limit=limit, offset=0, verify_media_hash=True, latest=False
        )
    )
    base = sanitize_export_filename(chat.get("contactName") or chat_key, fallback="conversa")
    if fmt_low == "pdf":
        pdf_bytes = export_chat_pdf(state.session, chat, messages)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{base}-forense.pdf"'},
        )
    if fmt_low == "json":
        return Response(
            content=export_chat_json(state.session, chat, messages),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{base}-forense.json"'},
        )
    if fmt_low == "txt":
        return Response(
            content=export_chat_txt(state.session, chat, messages),
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{base}-forense.txt"'},
        )
    return Response(
        content=export_chat_html(state.session, chat, messages),
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{base}-forense.html"'},
    )


@app.get("/api/chats/{chat_key:path}/messages")
def api_get_chat_messages(
    chat_key: str,
    limit: int = Query(default=500, ge=1, le=50000),
    offset: int = Query(default=0, ge=0),
    latest: bool = Query(default=True),
    around_row_id: Optional[int] = Query(default=None, ge=1),
) -> dict[str, Any]:
    if state.session is None:
        raise HTTPException(status_code=404, detail="Nenhum caso aberto no momento.")
    chat = state.session.chats_by_key.get(chat_key)
    if chat is None:
        raise HTTPException(status_code=404, detail="Conversa nao encontrada.")
    messages = state.attach_cached_transcriptions(
        state.session.get_chat_messages(
            chat_key,
            limit=limit,
            offset=offset,
            verify_media_hash=False,
            latest=latest,
            around_row_id=around_row_id,
        )
    )
    conv_sha = state.session.get_chat_conversation_sha256(chat_key)
    total_expected = int(chat.get("messagesSent", 0)) + int(chat.get("messagesReceived", 0))
    has_more = (
        len(messages) < total_expected
        if around_row_id is not None
        else (offset + len(messages)) < total_expected
    )
    return {
        "chat": chat,
        "conversationSha256Hex": conv_sha,
        "count": len(messages),
        "totalMessages": max(total_expected, len(messages)),
        "hasMore": has_more,
        "messages": messages,
    }


@app.get("/api/media/verify")
def api_verify_media(
    path: str = Query(..., min_length=1),
    expected_hash: str = Query(default=""),
) -> dict[str, Any]:
    if state.session is None:
        raise HTTPException(status_code=404, detail="Nenhum caso aberto.")
    if ".." in path or path.startswith(("/", "\\")) or ":" in path:
        raise HTTPException(status_code=400, detail="Caminho de midia invalido.")
    return state.session.verify_media_file(path, expected_hash)


@app.get("/api/search")
def api_global_search(
    q: str = Query(..., min_length=1),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    if state.session is None:
        raise HTTPException(status_code=404, detail="Nenhum caso aberto no momento.")
    hits = state.session.search_global(q, limit=limit)
    return {"query": q, "count": len(hits), "results": hits}


@app.get("/api/media")
def api_serve_media(path: str = Query(..., min_length=1)) -> FileResponse:
    """Stream external media strictly read-only with native HTTP Range 206 support."""
    if state.session is None:
        raise HTTPException(status_code=404, detail="Nenhum caso aberto.")
    if ".." in path or path.startswith(("/", "\\")) or ":" in path:
        raise HTTPException(status_code=400, detail="Caminho de midia invalido.")

    resolved = resolve_external_media_path(state.session.db_path, path, state.session.media_root_path)
    if resolved is None:
        raise HTTPException(status_code=404, detail="Midia nao localizada em disco.")
    disk_file, _size = resolved
    return FileResponse(path=str(disk_file), media_type=guess_media_mime_type(disk_file))


@app.get("/api/avatar")
def api_serve_avatar(jid: str = Query(..., min_length=1)) -> FileResponse:
    if state.session is None:
        raise HTTPException(status_code=404, detail="Nenhum caso aberto.")
    avatar_file = state.session.resolve_avatar_path(jid) or find_avatar_file(
        state.session.db_path, jid, state.session.media_root_path
    )
    if avatar_file is None:
        raise HTTPException(status_code=404, detail="Avatar ausente na extracao.")
    return FileResponse(path=str(avatar_file), media_type=guess_media_mime_type(avatar_file))


@app.get("/api/transcribe/status")
def api_transcribe_status() -> dict[str, Any]:
    return state.transcriber.get_status()


@app.get("/api/transcribe/progress")
def api_transcribe_progress() -> dict[str, Any]:
    return state.transcribe_progress


@app.post("/api/transcribe/audio")
def api_transcribe_single_audio(req: TranscribeAudioRequest) -> dict[str, Any]:
    if state.session is None:
        raise HTTPException(status_code=404, detail="Nenhum caso aberto.")
    if ".." in req.path or req.path.startswith(("/", "\\")) or ":" in req.path:
        raise HTTPException(status_code=400, detail="Caminho de audio invalido.")

    resolved = resolve_external_media_path(state.session.db_path, req.path, state.session.media_root_path)
    if resolved is None:
        raise HTTPException(status_code=404, detail="Arquivo de audio nao localizado em /evidence:ro.")
    disk_file, _size = resolved
    try:
        record, was_cached = state.transcriber.transcribe_file(
            audio_path=disk_file,
            rel_path=req.path,
            model_name=req.model,
            language=req.language,
            force=req.force,
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Falha na transcricao offline: {exc}") from exc
    return {"cached": was_cached, "transcription": record}


@app.post("/api/chats/{chat_key:path}/transcribe")
def api_transcribe_chat_audios(chat_key: str, req: TranscribeChatRequest) -> dict[str, Any]:
    if state.session is None:
        raise HTTPException(status_code=404, detail="Nenhum caso aberto.")
    if chat_key not in state.session.chats_by_key:
        raise HTTPException(status_code=404, detail="Conversa nao encontrada.")

    msgs = state.session.get_chat_messages(chat_key, limit=20000, offset=0, latest=False)
    audio_msgs = [m for m in msgs if m.get("type") == "audio" and m.get("filename")]
    total = len(audio_msgs)

    state.transcribe_progress = {
        "active": True,
        "percent": 0,
        "current": 0,
        "total": total,
        "currentFile": "",
        "doneCount": 0,
        "skippedCached": 0,
        "errorCount": 0,
    }
    transcribed_map: dict[str, dict[str, Any]] = {}
    errors: list[str] = []

    try:
        for idx, m in enumerate(audio_msgs, start=1):
            rel = str(m.get("filename") or "")
            state.transcribe_progress["current"] = idx
            state.transcribe_progress["currentFile"] = Path(rel).name
            state.transcribe_progress["percent"] = int((idx - 1) * 100 / max(1, total))

            resolved = resolve_external_media_path(
                state.session.db_path, rel, state.session.media_root_path
            )
            if resolved is None:
                state.transcribe_progress["errorCount"] += 1
                errors.append(f"Ausente: {rel}")
                continue
            disk_file, _sz = resolved
            try:
                rec, was_cached = state.transcriber.transcribe_file(
                    audio_path=disk_file,
                    rel_path=rel,
                    model_name=req.model,
                    language=req.language,
                    force=req.force,
                )
                transcribed_map[m["id"]] = rec
                if was_cached:
                    state.transcribe_progress["skippedCached"] += 1
                else:
                    state.transcribe_progress["doneCount"] += 1
            except Exception as exc:  # noqa: BLE001
                state.transcribe_progress["errorCount"] += 1
                errors.append(f"{Path(rel).name}: {exc}")
                # Abort early if engine itself is missing
                if "nao instalado" in str(exc):
                    raise HTTPException(status_code=503, detail=str(exc)) from exc
    finally:
        state.transcribe_progress["active"] = False
        state.transcribe_progress["percent"] = 100

    return {
        "chatKey": chat_key,
        "totalAudios": total,
        "transcribedNow": state.transcribe_progress["doneCount"],
        "fromCache": state.transcribe_progress["skippedCached"],
        "errorCount": state.transcribe_progress["errorCount"],
        "errors": errors[:10],
        "transcriptionsByMessageId": transcribed_map,
    }


@app.put("/api/transcribe/review")
def api_review_transcription(req: ReviewTranscriptionRequest) -> dict[str, Any]:
    if not req.reviewedText.strip():
        raise HTTPException(status_code=400, detail="O texto revisado nao pode estar vazio.")
    try:
        updated = state.transcriber.save_human_review(
            audio_sha256_hex=req.audioSha256Hex,
            reviewed_text=req.reviewedText,
            reviewed_by=req.reviewedBy,
            review_notes=req.reviewNotes,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"transcription": updated}


@app.get("/api/report/{fmt}")
def api_generate_report(
    fmt: str,
    fullHash: bool = Query(default=False),
) -> Response:
    if state.session is None:
        raise HTTPException(status_code=404, detail="Nenhum caso aberto.")
    fmt_low = fmt.lower()
    if fmt_low not in ("html", "md", "json"):
        raise HTTPException(status_code=400, detail="Formato invalido. Use html, md ou json.")

    case_records = state.session.filter_case_transcription_records(
        state.transcriber.list_all_records()
    )
    data = build_custody_report_data(
        state.session,
        full_media_hash=fullHash,
        transcription_records=case_records,
    )
    if fmt_low == "json":
        return Response(
            content=render_report_json(data),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="Laudo-Forense-ISO27037.json"'},
        )
    if fmt_low == "md":
        return Response(
            content=render_report_markdown(data),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="Laudo-Forense-ISO27037.md"'},
        )
    return Response(
        content=render_report_html(data),
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="Laudo-Forense-ISO27037.html"'},
    )


# Serve built React SPA (`web/dist`) automatically in Docker / production mode
_web_dist = Path(os.environ.get("WA_WEB_DIST_DIR", str(Path(__file__).resolve().parents[3] / "web" / "dist")))
if _web_dist.is_dir() and (_web_dist / "index.html").is_file():
    _assets_dir = _web_dist / "assets"
    if _assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str) -> FileResponse:
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint nao encontrado.")
        candidate = (_web_dist / full_path).resolve()
        try:
            candidate.relative_to(_web_dist.resolve())
            if candidate.is_file():
                return FileResponse(str(candidate))
        except ValueError:
            pass
        return FileResponse(str(_web_dist / "index.html"))
