"""WhatsApp .crypt15 Protobuf header parser and AES-256-GCM + Zlib decryptor."""

from __future__ import annotations

import zlib
from pathlib import Path
from typing import Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .integrity import compute_file_hashes, derive_crypt15_key


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("Invalid Protobuf varint")
    raise ValueError("Unexpected EOF reading varint")


def _skip_field(buf: bytes, pos: int, wire_type: int) -> int:
    if wire_type == 0:
        _, pos = _read_varint(buf, pos)
        return pos
    if wire_type == 1:
        return pos + 8
    if wire_type == 2:
        length, pos = _read_varint(buf, pos)
        return pos + length
    if wire_type == 5:
        return pos + 4
    raise ValueError(f"Unsupported Protobuf wire type: {wire_type}")


def load_key_crypt15(key_input: Union[str, bytes]) -> bytes:
    """Accept 64-char hex string, 32-byte raw key, or path to key file and derive AES-256 key."""
    if isinstance(key_input, bytes):
        raw = key_input
    else:
        stripped = key_input.strip()
        p = Path(stripped)
        if p.is_file():
            raw = p.read_bytes()
        else:
            raw = stripped.encode("utf-8")

    if len(raw) == 32:
        root_key = raw
    elif len(raw) == 158:
        # Classic Android /data/data/com.whatsapp/files/key (last 32 bytes)
        root_key = raw[-32:]
    else:
        hex_chars = "".join(ch for ch in raw.decode("ascii", errors="ignore") if ch in "0123456789abcdefABCDEF")
        if len(hex_chars) != 64:
            raise ValueError(
                "Chave .crypt15 invalida: informe 64 digitos hexadecimais ou um arquivo key valido (32 ou 158 bytes)."
            )
        root_key = bytes.fromhex(hex_chars)

    return derive_crypt15_key(root_key)


def parse_crypt15_header(data: bytes) -> tuple[bytes, int, str]:
    """Parse WhatsApp .crypt15 Protobuf header -> (iv_bytes, data_offset, app_version)."""
    if len(data) < 32:
        raise ValueError("Arquivo .crypt15 muito pequeno ou truncado.")

    proto_len, pos = _read_varint(data, 0)
    if pos < len(data) and data[pos] == 0x01:
        # Optional 1-byte key_type flag preceding protobuf tag 0x08
        pos += 1

    proto_end = pos + proto_len
    if proto_end > len(data):
        raise ValueError("Cabecalho Protobuf .crypt15 fora dos limites do arquivo.")

    iv_bytes = b""
    app_version = ""

    cur = pos
    while cur < proto_end:
        tag, cur = _read_varint(data, cur)
        field_num = tag >> 3
        wire_type = tag & 0x07

        if field_num == 3 and wire_type == 2:
            sub_len, cur = _read_varint(data, cur)
            sub_end = cur + sub_len
            sc = cur
            while sc < sub_end:
                stag, sc = _read_varint(data, sc)
                sfield = stag >> 3
                swire = stag & 0x07
                if sfield == 1 and swire == 2:
                    blen, sc = _read_varint(data, sc)
                    iv_bytes = data[sc : sc + blen]
                    sc += blen
                else:
                    sc = _skip_field(data, sc, swire)
            cur = sub_end
        elif field_num == 4 and wire_type == 2:
            sub_len, cur = _read_varint(data, cur)
            sub_end = cur + sub_len
            sc = cur
            while sc < sub_end:
                stag, sc = _read_varint(data, sc)
                sfield = stag >> 3
                swire = stag & 0x07
                if sfield == 1 and swire == 2:
                    blen, sc = _read_varint(data, sc)
                    app_version = data[sc : sc + blen].decode("utf-8", errors="replace")
                    sc += blen
                else:
                    sc = _skip_field(data, sc, swire)
            cur = sub_end
        else:
            cur = _skip_field(data, cur, wire_type)

    if len(iv_bytes) not in (12, 16):
        raise ValueError("IV ausente ou com tamanho invalido no cabecalho .crypt15.")

    return iv_bytes, proto_end, app_version


def decrypt_crypt15(enc_path: Path, out_path: Path, key_input: Union[str, bytes]) -> dict:
    """Decrypt .crypt15 file to out_path (outside evidence dir) and return forensic audit info."""
    enc_sha256, enc_md5, enc_size = compute_file_hashes(enc_path)
    raw = enc_path.read_bytes()
    iv_bytes, data_offset, app_version = parse_crypt15_header(raw)
    enc_key = load_key_crypt15(key_input)

    payload_with_tag = raw[data_offset:]
    if len(payload_with_tag) <= 16:
        raise ValueError("Payload criptografado .crypt15 invalido.")

    aesgcm = AESGCM(enc_key)
    decrypted_compressed = None
    last_err: Exception | None = None

    # Try exact IV length first, then 12-byte GCM standard nonce prefix if IV is 16 bytes
    iv_candidates = [iv_bytes]
    if len(iv_bytes) == 16:
        iv_candidates.append(iv_bytes[:12])

    # Some crypt15 backups append 16-byte checksum/footer after the 16-byte GCM tag
    payload_candidates = [payload_with_tag]
    if len(payload_with_tag) > 32:
        payload_candidates.append(payload_with_tag[:-16])

    for iv in iv_candidates:
        for candidate in payload_candidates:
            try:
                decrypted_compressed = aesgcm.decrypt(iv, candidate, None)
                break
            except Exception as exc:  # noqa: BLE001
                last_err = exc
        if decrypted_compressed is not None:
            break

    if decrypted_compressed is None:
        raise ValueError(f"Falha na autenticacao AES-256-GCM (.crypt15): chave incorreta ou arquivo corrompido ({last_err}).")

    plain_db = zlib.decompress(decrypted_compressed)
    if not plain_db.startswith(b"SQLite format 3\x00"):
        raise ValueError("Payload descomprimido nao possui assinatura SQLite format 3 valida.")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(plain_db)
    dec_sha256, dec_md5, dec_size = compute_file_hashes(out_path)

    return {
        "encryptedPath": str(enc_path),
        "encryptedSha256": enc_sha256,
        "encryptedMd5": enc_md5,
        "encryptedSizeBytes": enc_size,
        "decryptedPath": str(out_path),
        "decryptedSha256": dec_sha256,
        "decryptedMd5": dec_md5,
        "decryptedSizeBytes": dec_size,
        "appVersion": app_version,
    }
