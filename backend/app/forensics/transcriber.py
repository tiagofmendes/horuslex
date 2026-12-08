"""Offline forensic audio transcription engine (faster-whisper CPU int8 + Silero VAD).

Aligned with ISO/IEC 27037, ISO/IEC 27042, NIST SP 800-86 & SWGDE guidelines:
- 100% offline/local execution (zero external cloud API transmission).
- Never modifies files in /evidence:ro; models and transcriptions live strictly under /workspace.
- Every transcription is cryptographically bound to the original audio file's SHA-256.
- Preserves immutable raw AI output alongside optional examiner (Human-in-the-Loop) review.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .integrity import compute_sha256_hex


def _decode_audio_ffmpeg_float32(audio_path: Path, sample_rate: int = 16000) -> Any:
    """Decode any audio (.opus/.m4a/.ogg/.amr/.mp3) to 16kHz mono float32 numpy array via ffmpeg pipe.

    Bypasses PyAV >= 16 `av.open(..., metadata_errors='ignore')` incompatibility in faster-whisper
    and performs zero disk writes (pure in-memory stdout pipe).
    """
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        return str(audio_path)
    import numpy as np  # type: ignore

    cmd = [
        ffmpeg_bin,
        "-nostdin",
        "-v",
        "error",
        "-i",
        str(audio_path),
        "-f",
        "f32le",
        "-acodec",
        "pcm_f32le",
        "-ac",
        "1",
        "-ar",
        str(sample_rate),
        "-",
    ]
    proc = subprocess.run(cmd, capture_output=True, check=False)
    if proc.returncode != 0 or not proc.stdout:
        err_txt = proc.stderr.decode("utf-8", errors="ignore").strip()
        raise RuntimeError(f"ffmpeg falhou ao decodificar audio: {err_txt or 'saida vazia'}")
    return np.frombuffer(proc.stdout, dtype=np.float32).copy()

AVAILABLE_MODELS: list[dict[str, str]] = [
    {"id": "base", "label": "Whisper Base (~145 MB • Triagem ultra-rapida CPU)"},
    {"id": "small", "label": "Whisper Small (~480 MB • Recomendado PT-BR CPU)"},
    {"id": "medium", "label": "Whisper Medium (~1.5 GB • Alta precisao PT-BR)"},
    {"id": "large-v3-turbo", "label": "Whisper Large-v3-Turbo (~1.6 GB • Precisao maxima)"},
]

VALID_MODEL_IDS = {m["id"] for m in AVAILABLE_MODELS}


def _classify_confidence(segments: list[dict[str, Any]]) -> tuple[str, float]:
    if not segments:
        return "SEM FALA DETECTADA", 0.0
    avg_lp = sum(float(s.get("avgLogprob", -1.0)) for s in segments) / len(segments)
    avg_nsp = sum(float(s.get("noSpeechProb", 0.0)) for s in segments) / len(segments)
    if avg_lp >= -0.45 and avg_nsp < 0.45:
        return "ALTA", round(avg_lp, 3)
    if avg_lp >= -0.85 and avg_nsp < 0.70:
        return "MEDIA", round(avg_lp, 3)
    return "BAIXA", round(avg_lp, 3)


def check_faster_whisper_available() -> tuple[bool, str]:
    try:
        import faster_whisper  # type: ignore

        ver = getattr(faster_whisper, "__version__", "installed")
        return True, f"faster-whisper {ver}"
    except Exception as exc:  # noqa: BLE001
        return False, f"Indisponivel ({exc})"


class ForensicAudioTranscriber:
    """Thread-safe offline forensic ASR manager with SHA-256 cache under /workspace."""

    def __init__(
        self,
        workspace_dir: Path,
        default_model: str = "small",
        engine_override: Optional[Callable[[Path, str, str], dict[str, Any]]] = None,
    ) -> None:
        self.workspace_dir = workspace_dir.resolve()
        self.models_dir = self.workspace_dir / "models"
        self.transcriptions_dir = self.workspace_dir / "transcriptions"
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self.transcriptions_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.transcriptions_dir / "index.json"

        self.default_model = default_model if default_model in VALID_MODEL_IDS else "small"
        self._engine_override = engine_override
        self._lock = threading.RLock()
        self._loaded_models: dict[str, Any] = {}
        self._records_by_sha256: dict[str, dict[str, Any]] = {}
        self._relpath_candidates: dict[str, set[str]] = {}
        self._load_cache()

    def _load_cache(self) -> None:
        if not self.index_path.is_file():
            return
        try:
            raw = json.loads(self.index_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                recs = raw.get("records", {})
                if isinstance(recs, dict):
                    self._records_by_sha256 = recs
                    for sha, rec in recs.items():
                        rel = str(rec.get("audioFilename") or "").replace("\\", "/").lower()
                        if rel:
                            self._relpath_candidates.setdefault(rel, set()).add(sha)
        except Exception:  # noqa: BLE001
            self._records_by_sha256 = {}
            self._relpath_candidates = {}

    def _save_cache(self) -> None:
        payload = {
            "schema": "wa-viewer-forensic-transcriptions-v1",
            "updatedUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "records": self._records_by_sha256,
        }
        tmp = self.index_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.index_path)

    def get_status(self) -> dict[str, Any]:
        avail, engine_str = (
            (True, "mock-forensic-asr 1.0")
            if self._engine_override is not None
            else check_faster_whisper_available()
        )
        reviewed = sum(
            1
            for r in self._records_by_sha256.values()
            if r.get("reviewStatus") == "REVIEWED_BY_EXAMINER"
        )
        return {
            "available": avail,
            "engine": engine_str,
            "device": "cpu",
            "computeType": "int8",
            "defaultModel": self.default_model,
            "availableModels": AVAILABLE_MODELS,
            "cachedCount": len(self._records_by_sha256),
            "reviewedCount": reviewed,
            "modelsDir": str(self.models_dir),
            "cacheBindingPolicy": "SHA-256 estrito (isolamento criptografico entre casos)",
            "offlinePolicy": "100% local/offline (zero envio para APIs externas)",
        }

    def has_any_records(self) -> bool:
        with self._lock:
            return bool(self._records_by_sha256)

    def has_cached_relpath(self, rel_path: str) -> bool:
        """Hint-only check whether any cached SHA-256 once used this relative filename."""
        if not rel_path:
            return False
        key = rel_path.replace("\\", "/").lower()
        with self._lock:
            return bool(self._relpath_candidates.get(key))

    def get_cached_by_sha256(self, sha256_hex: str) -> Optional[dict[str, Any]]:
        if not sha256_hex:
            return None
        with self._lock:
            return self._records_by_sha256.get(sha256_hex.strip().lower())

    def list_all_records(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._records_by_sha256.values())

    def _get_or_load_model(self, model_name: str) -> Any:
        with self._lock:
            if model_name in self._loaded_models:
                return self._loaded_models[model_name]
        from faster_whisper import WhisperModel  # type: ignore

        cpu_threads = max(2, min(8, (os.cpu_count() or 4)))
        model = WhisperModel(
            model_name,
            device="cpu",
            compute_type="int8",
            cpu_threads=cpu_threads,
            download_root=str(self.models_dir),
        )
        with self._lock:
            self._loaded_models[model_name] = model
        return model

    def transcribe_file(
        self,
        audio_path: Path,
        rel_path: str,
        model_name: Optional[str] = None,
        language: str = "pt",
        force: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        """Transcribe a read-only audio file; returns (record, was_cached)."""
        chosen_model = model_name if (model_name in VALID_MODEL_IDS) else self.default_model
        chosen_lang = (language or "pt").strip().lower() or "pt"
        resolved = audio_path.resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"Arquivo de audio nao encontrado: {rel_path}")

        sha256_hex = compute_sha256_hex(resolved)
        file_size = resolved.stat().st_size
        rel_norm = rel_path.replace("\\", "/")

        with self._lock:
            existing = self._records_by_sha256.get(sha256_hex)
            if existing is not None and not force:
                self._relpath_candidates.setdefault(rel_norm.lower(), set()).add(sha256_hex)
                return existing, True

        if self._engine_override is not None:
            raw_res = self._engine_override(resolved, chosen_model, chosen_lang)
            segments = raw_res.get("segments", [])
            detected_lang = str(raw_res.get("detectedLanguage", chosen_lang))
            lang_prob = float(raw_res.get("languageProbability", 1.0))
            duration = float(raw_res.get("durationSeconds", 0.0))
            engine_label = str(raw_res.get("engine", "mock-forensic-asr 1.0"))
        else:
            avail, engine_label = check_faster_whisper_available()
            if not avail:
                raise RuntimeError(
                    "Motor faster-whisper nao instalado neste ambiente. "
                    "Execute no container Docker ou instale faster-whisper no backend/.venv."
                )
            model = self._get_or_load_model(chosen_model)
            audio_input = _decode_audio_ffmpeg_float32(resolved, sample_rate=16000)
            seg_iter, info = model.transcribe(
                audio_input,
                language=None if chosen_lang == "auto" else chosen_lang,
                beam_size=5,
                temperature=0.0,
                vad_filter=True,
                vad_parameters={"min_silence_duration_ms": 500},
                condition_on_previous_text=False,
            )
            segments = []
            for idx, seg in enumerate(seg_iter):
                text_clean = (seg.text or "").strip()
                if not text_clean:
                    continue
                avg_lp = float(getattr(seg, "avg_logprob", -0.5))
                no_sp = float(getattr(seg, "no_speech_prob", 0.0))
                segments.append(
                    {
                        "id": idx,
                        "start": round(float(seg.start), 2),
                        "end": round(float(seg.end), 2),
                        "text": text_clean,
                        "avgLogprob": round(avg_lp, 3),
                        "noSpeechProb": round(no_sp, 3),
                        "lowConfidence": bool(avg_lp < -0.85 or no_sp > 0.65),
                    }
                )
            detected_lang = str(getattr(info, "language", chosen_lang) or chosen_lang)
            lang_prob = round(float(getattr(info, "language_probability", 0.0) or 0.0), 3)
            duration = round(float(getattr(info, "duration", 0.0) or 0.0), 2)

        raw_ai_text = " ".join(s["text"] for s in segments).strip()
        conf_label, avg_lp_overall = _classify_confidence(segments)

        record: dict[str, Any] = {
            "audioSha256Hex": sha256_hex,
            "audioFilename": rel_norm,
            "audioSizeBytes": file_size,
            "durationSeconds": duration,
            "engine": engine_label,
            "modelName": chosen_model,
            "device": "cpu",
            "computeType": "int8",
            "parameters": {
                "language": chosen_lang,
                "temperature": 0.0,
                "beamSize": 5,
                "vadFilter": True,
                "conditionOnPreviousText": False,
            },
            "detectedLanguage": detected_lang,
            "languageProbability": lang_prob,
            "transcribedUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "rawAiText": raw_ai_text or "[Sem fala inteligivel detectada]",
            "segments": segments,
            "confidenceLevel": conf_label,
            "avgLogprob": avg_lp_overall,
            "provenanceLabel": f"IA Local ({chosen_model} • nao revisada)",
            "reviewStatus": "UNREVIEWED_AI",
            "reviewedText": None,
            "reviewedBy": None,
            "reviewedUtc": None,
            "reviewNotes": None,
        }

        with self._lock:
            self._records_by_sha256[sha256_hex] = record
            self._relpath_candidates.setdefault(rel_norm.lower(), set()).add(sha256_hex)
            self._save_cache()

        return record, False

    def save_human_review(
        self,
        audio_sha256_hex: str,
        reviewed_text: str,
        reviewed_by: str = "",
        review_notes: str = "",
    ) -> dict[str, Any]:
        """Record Human-in-the-Loop forensic verification without overwriting rawAiText."""
        sha_key = audio_sha256_hex.strip().lower()
        with self._lock:
            rec = self._records_by_sha256.get(sha_key)
            if rec is None:
                raise KeyError("Transcricao nao encontrada para o SHA-256 informado.")
            updated = dict(rec)
            updated["reviewStatus"] = "REVIEWED_BY_EXAMINER"
            updated["reviewedText"] = reviewed_text.strip()
            updated["reviewedBy"] = reviewed_by.strip() or "Perito Responsavel"
            updated["reviewedUtc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            updated["reviewNotes"] = review_notes.strip() or None
            updated["provenanceLabel"] = f"Revisada pelo Perito ({updated['reviewedBy']})"
            self._records_by_sha256[sha_key] = updated
            self._save_cache()
            return updated
