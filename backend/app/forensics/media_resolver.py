"""Read-only media & avatar path resolution with strict path-jail validation."""

from __future__ import annotations

import mimetypes
from pathlib import Path
from typing import Optional

AVATAR_PALETTE = [
    "#00A884",
    "#0088CC",
    "#8E44AD",
    "#E67E22",
    "#16A085",
    "#2980B9",
    "#D35400",
    "#C0392B",
]

AVATAR_EXTENSIONS = (".jpg", ".jpeg", ".png", ".webp", ".j")


def _extract_user_part(jid_key: str) -> str:
    return jid_key.split("@", 1)[0] if "@" in jid_key else jid_key


def get_avatar_color_hex(jid_key: str) -> str:
    h = 2166136261
    for b in jid_key.encode("utf-8", errors="ignore"):
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return AVATAR_PALETTE[h % len(AVATAR_PALETTE)]


def extract_avatar_initials(display_name: str, jid_key: str) -> str:
    has_letters = any(ch.isalpha() for ch in display_name)
    if display_name and display_name != jid_key and has_letters:
        words = [w for w in display_name.replace("-", " ").replace("_", " ").split() if any(c.isalnum() for c in w)]
        first_chars = []
        for w in words:
            for c in w:
                if c.isalnum():
                    first_chars.append(c.upper())
                    break
        if len(first_chars) >= 2:
            return first_chars[0] + first_chars[-1]
        alnums = [c.upper() for c in display_name if c.isalnum()]
        if len(alnums) >= 2:
            return alnums[0] + alnums[1]
        if len(alnums) == 1:
            return alnums[0]

    user = _extract_user_part(jid_key)
    digits = "".join(c for c in user if c.isdigit())
    if len(digits) >= 2:
        return digits[-2:]
    if digits:
        return digits
    if user:
        return user[0].upper()
    return "WA"


def _is_safe_relative_path(relative_path: str) -> bool:
    if not relative_path or relative_path.startswith(("/", "\\")):
        return False
    norm = relative_path.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return False
    if any(p == ".." or ":" in p for p in parts):
        return False
    return True


def _is_inside_base(candidate: Path, base: Path) -> bool:
    try:
        candidate.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False


def build_media_file_index(
    db_path: Optional[Path],
    explicit_media_root: Optional[Path] = None,
) -> dict[str, tuple[Path, int]]:
    """Walk Media/ root ONCE into an O(1) lookup dict (rel_lower -> (path, size_bytes))."""
    import os

    roots: list[Path] = []
    if explicit_media_root is not None and explicit_media_root.is_dir():
        roots.append(explicit_media_root.resolve())
    elif db_path is not None:
        db_dir = db_path.parent
        for base in (db_dir, db_dir.parent, db_dir.parent.parent):
            cand = base / "Media"
            if cand.is_dir():
                roots.append(cand.resolve())
                break

    index: dict[str, tuple[Path, int]] = {}
    for root in roots:
        root_is_media = root.name.lower() == "media"
        for dirpath, _dirnames, filenames in os.walk(root):
            dp = Path(dirpath)
            for fname in filenames:
                fp = dp / fname
                try:
                    sz = fp.stat().st_size
                except OSError:
                    continue
                rel = fp.relative_to(root).as_posix().lower()
                index[rel] = (fp, sz)
                if root_is_media:
                    index[f"media/{rel}"] = (fp, sz)
    return index


def resolve_external_media_path(
    db_path: Optional[Path],
    relative_file_path: str,
    explicit_media_root: Optional[Path] = None,
) -> Optional[tuple[Path, int]]:
    """Resolve a WhatsApp Media/... relative path strictly inside allowed roots (fast stat-first)."""
    if not _is_safe_relative_path(relative_file_path):
        return None

    rel_norm = relative_file_path.replace("\\", "/")
    rel_path = Path(rel_norm)
    candidates: list[tuple[Path, Path]] = []

    if explicit_media_root is not None:
        if rel_norm.lower().startswith("media/") and explicit_media_root.name.lower() == "media":
            stripped = Path(rel_norm[6:])
            candidates.append((explicit_media_root, explicit_media_root / stripped))
            candidates.append((explicit_media_root, explicit_media_root / rel_path))
        else:
            candidates.append((explicit_media_root, explicit_media_root / rel_path))
            if rel_norm.lower().startswith("media/"):
                stripped = Path(rel_norm[6:])
                candidates.append((explicit_media_root, explicit_media_root / stripped))

    if db_path is not None:
        db_dir = db_path.parent
        for base in (db_dir, db_dir.parent, db_dir.parent.parent):
            if base:
                candidates.append((base, base / rel_path))

    for base, candidate in candidates:
        try:
            st = candidate.stat()
            if not candidate.is_file():
                continue
            resolved = candidate.resolve()
            if _is_inside_base(resolved, base):
                return resolved, st.st_size
        except OSError:
            continue

    return None


def _avatar_candidate_folders(
    db_path: Optional[Path],
    explicit_media_root: Optional[Path] = None,
) -> list[Path]:
    folders: list[Path] = []
    if explicit_media_root is not None:
        folders.extend(
            [
                explicit_media_root,
                explicit_media_root / "WhatsApp Profile Photos",
                explicit_media_root / "Media" / "WhatsApp Profile Photos",
                explicit_media_root / "Avatars",
                explicit_media_root / "files" / "Avatars",
                explicit_media_root / "Databases" / "Avatars",
            ]
        )

    if db_path is not None:
        db_dir = db_path.parent
        for base in (db_dir, db_dir.parent, db_dir.parent.parent):
            for sub in (
                Path("Media") / "WhatsApp Profile Photos",
                Path("Avatars"),
                Path("files") / "Avatars",
                Path("Databases") / "Avatars",
            ):
                folders.append(base / sub)

    seen: set[Path] = set()
    existing: list[Path] = []
    for folder in folders:
        try:
            resolved = folder.resolve()
            if resolved not in seen and resolved.is_dir():
                seen.add(resolved)
                existing.append(resolved)
        except OSError:
            continue
    return existing


def build_avatar_index(
    db_path: Optional[Path],
    explicit_media_root: Optional[Path] = None,
) -> dict[str, Path]:
    """Scan existing avatar directories ONCE (O(N_files)) for O(1) lookup across thousands of chats."""
    index: dict[str, Path] = {}
    ext_rank = {ext: idx for idx, ext in enumerate(AVATAR_EXTENSIONS)}
    best_rank: dict[str, int] = {}

    for folder in _avatar_candidate_folders(db_path, explicit_media_root):
        try:
            for entry in folder.iterdir():
                if not entry.is_file():
                    continue
                ext = entry.suffix.lower()
                if ext not in ext_rank:
                    continue
                stem_key = entry.stem.lower()
                rank = ext_rank[ext]
                if stem_key not in index or rank < best_rank[stem_key]:
                    index[stem_key] = entry.resolve()
                    best_rank[stem_key] = rank
        except OSError:
            continue
    return index


def lookup_avatar_in_index(index: dict[str, Path], jid_key: str) -> Optional[Path]:
    if not jid_key or "/" in jid_key or "\\" in jid_key or ".." in jid_key:
        return None
    direct = index.get(jid_key.lower())
    if direct is not None:
        return direct
    user_part = _extract_user_part(jid_key).lower()
    if user_part:
        return index.get(user_part)
    return None


def find_avatar_file(
    db_path: Optional[Path],
    jid_key: str,
    explicit_media_root: Optional[Path] = None,
) -> Optional[Path]:
    """Locate a real profile photo file (.jpg/.jpeg/.png/.webp/.j) in read-only mode."""
    if not jid_key or "/" in jid_key or "\\" in jid_key or ".." in jid_key:
        return None

    user_part = _extract_user_part(jid_key)
    names = [jid_key] + ([user_part] if user_part and user_part != jid_key else [])

    for folder in _avatar_candidate_folders(db_path, explicit_media_root):
        for name in names:
            for ext in AVATAR_EXTENSIONS:
                candidate = folder / f"{name}{ext}"
                if _is_inside_base(candidate, folder):
                    try:
                        if candidate.is_file():
                            return candidate.resolve()
                    except OSError:
                        continue
    return None


def guess_media_mime_type(path: Path) -> str:
    ext = path.suffix.lower()
    if ext == ".opus":
        return "audio/ogg; codecs=opus"
    if ext == ".j":
        return "image/jpeg"
    if ext == ".webp":
        return "image/webp"
    if ext == ".m4a":
        return "audio/mp4"
    guessed, _ = mimetypes.guess_type(str(path))
    return guessed or "application/octet-stream"
