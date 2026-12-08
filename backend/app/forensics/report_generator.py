"""ISO/IEC 27037, 27042, 27043 & NIST SP 800-86 Chain-of-Custody Report Generator (HTML / MD / JSON)."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any

from .database import ForensicWhatsAppSession
from .integrity import compute_sha256_hex


def build_custody_report_data(
    session: ForensicWhatsAppSession,
    full_media_hash: bool = False,
    transcription_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute complete forensic audit statistics, provenance breakdown, anomalies, and pre/post SHA-256."""
    generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    provenance = {
        "chatsNamedByContactsDb": 0,
        "chatsNamedBySubject": 0,
        "chatsFormattedFromJid": 0,
        "chatsWithDiskAvatar": 0,
        "chatsWithInitialsAvatar": 0,
    }

    for chat in session.chats:
        nsrc = chat.get("displayNameSource", "")
        if "chat.subject" in nsrc:
            provenance["chatsNamedBySubject"] += 1
        elif "Formatado visualmente" in nsrc or nsrc == "JID bruto":
            provenance["chatsFormattedFromJid"] += 1
        else:
            provenance["chatsNamedByContactsDb"] += 1

        if str(chat.get("avatarSource", "")).startswith("Foto em disco"):
            provenance["chatsWithDiskAvatar"] += 1
        else:
            provenance["chatsWithInitialsAvatar"] += 1

    stats, anomalies = session.compute_fast_report_stats(full_media_hash=full_media_hash)
    digests = session.compute_conversation_and_media_digests(full_media_hash=full_media_hash)

    final_sha256 = compute_sha256_hex(session.db_path)
    integrity_preserved = bool(session.sha256) and (final_sha256 == session.sha256)

    recs = transcription_records or []
    reviewed_cnt = sum(1 for r in recs if r.get("reviewStatus") == "REVIEWED_BY_EXAMINER")
    models_used = sorted({f"{r.get('engine', '')} / {r.get('modelName', '')}" for r in recs if r.get("modelName")})
    asr_audit = {
        "methodologyNote": (
            "Transcricoes de audio por IA local (offline) constituem artefatos derivados de apoio analitico "
            "(ISO/IEC 27042 / SWGDE), vinculados criptograficamente por SHA-256 ao audio original em /evidence:ro. "
            "Trechos probatorios devem ser confirmados por audicao humana (Human-in-the-Loop)."
        ),
        "totalTranscribedAudios": len(recs),
        "reviewedByExaminer": reviewed_cnt,
        "unreviewedAiOnly": len(recs) - reviewed_cnt,
        "modelsUsed": models_used,
        "records": [
            {
                "audioFilename": r.get("audioFilename", ""),
                "audioSha256Hex": r.get("audioSha256Hex", ""),
                "modelName": r.get("modelName", ""),
                "confidenceLevel": r.get("confidenceLevel", ""),
                "reviewStatus": r.get("reviewStatus", "UNREVIEWED_AI"),
                "reviewedBy": r.get("reviewedBy"),
                "transcribedUtc": r.get("transcribedUtc", ""),
            }
            for r in recs[:200]
        ],
    }

    return {
        "reportStandard": "ISO/IEC 27037:2012; ISO/IEC 27042:2015; ISO/IEC 27043:2015; NIST SP 800-86; SWGDE",
        "toolVersion": "HorusLex v2.2.3-forensic",
        "generatedUtc": generated_utc,
        "accessMode": "SQLITE_OPEN_READONLY + immutable=1 + PRAGMA query_only=ON",
        "integrityPreserved": integrity_preserved,
        "evidenceDatabase": {
            "filename": session.db_path.name,
            "schemaType": "modern" if session.modern_schema else "legacy",
            "schemaVersion": session.schema_version,
            "ownerPushName": session.owner_push_name,
            "mediaRootPath": str(session.media_root_path) if session.media_root_path else "",
            "fileSizeBytes": session.file_size,
            "initialSha256": session.sha256,
            "finalSha256": final_sha256,
            "md5": session.md5,
        },
        "associatedContactsDatabase": {
            "filename": session.wa_db_path.name if session.wa_db_path else "",
            "fileSizeBytes": session.wa_size,
            "sha256": session.wa_sha256,
            "md5": session.wa_md5,
        },
        "transparencyAndProvenance": provenance,
        "statistics": stats,
        "mediaAnomalies": anomalies,
        "messageIntegritySummary": {
            "algorithm": "SHA-256(canonical-utf8-json-v1)",
            "globalMessagesSha256Hex": digests["globalMessagesSha256Hex"],
            "totalConversationsHashed": digests["totalConversationsHashed"],
            "conversationDigests": digests["conversationDigests"],
        },
        "mediaCryptographicManifest": {
            "totalMediaRecords": digests["totalMediaRecords"],
            "listedCount": len(digests["mediaManifest"]),
            "truncated": digests["mediaManifestTruncated"],
            "items": digests["mediaManifest"],
        },
        "audioTranscriptionAudit": asr_audit,
    }


def render_report_json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)


def render_report_markdown(data: dict[str, Any]) -> str:
    db = data["evidenceDatabase"]
    wa = data["associatedContactsDatabase"]
    st = data["statistics"]
    pr = data["transparencyAndProvenance"]
    status_str = (
        "INTEGRIDADE PRESERVADA (SHA-256 INALTERADO)"
        if data["integrityPreserved"]
        else "ALERTA: DIVERGENCIA DE HASH DETECTADA"
    )
    lines = [
        "# Laudo Tecnico de Cadeia de Custodia Digital — HorusLex",
        "",
        f"**Normas de Referencia**: {data['reportStandard']}",
        "",
        f"- **Gerado em (UTC)**: `{data['generatedUtc']}`",
        f"- **Ferramenta**: `{data['toolVersion']}`",
        f"- **Modo de Acesso**: `{data['accessMode']}`",
        f"- **Verificacao Pre/Pos-Analise**: **{status_str}**",
        "",
        "## 1. Cadeia de Custodia & Hashes Criptograficos",
        "",
        "| Artefato | Arquivo | Tamanho (bytes) | SHA-256 Inicial / Pos-Analise | MD5 |",
        "|---|---|---:|---|---|",
        f"| Banco Principal | `{db['filename']}` | {db['fileSizeBytes']} | `{db['initialSha256']}` / `{db['finalSha256']}` | `{db['md5']}` |",
        (
            f"| Contatos (`wa.db`) | `{wa['filename']}` | {wa['fileSizeBytes']} | `{wa['sha256']}` | `{wa['md5']}` |"
            if wa["filename"]
            else "| Contatos (`wa.db`) | `(nao associado ou ausente)` | 0 | - | - |"
        ),
        "",
        f"- **Proprietario**: {db['ownerPushName'] or '(nao informado)'}",
        f"- **Pasta de Midias**: `{db['mediaRootPath'] or 'Nenhuma vinculada'}`",
        f"- **Schema**: `{db['schemaType']}` ({db['schemaVersion'] or '-'})",
        "",
        "## 2. Estatisticas Forenses Consolidadas",
        "",
        "| Metrica | Total |",
        "|---|---:|",
        f"| Conversas Analisadas | {st['totalChats']} |",
        f"| Mensagens Totais | {st['totalMessages']} |",
        f"| Enviadas / Recebidas | {st['totalSent']} / {st['totalReceived']} |",
        f"| Encaminhadas / Editadas / Revogadas | {st['totalForwarded']} / {st['totalEdited']} / {st['totalRevoked']} |",
        f"| Midias `SHA-256 OK` | {st['mediaSha256Ok']} |",
        f"| Midias `HASH DIVERGENTE` | {st['mediaHashDivergent']} |",
        f"| Midias `AUSENTE EM DISCO` | {st['mediaMissingOnDisk']} |",
        "",
        "## 3. Transparencia & Proveniencia",
        "",
        f"- Nomes por tabela oficial (`wa.db` / `lid_display_name` / `message_vcard`): **{pr['chatsNamedByContactsDb']}**",
        f"- Nomes por assunto de grupo (`chat.subject`): **{pr['chatsNamedBySubject']}**",
        f"- Telefones formatados visualmente do JID canonico: **{pr['chatsFormattedFromJid']}**",
        f"- Avatares com foto real em disco: **{pr['chatsWithDiskAvatar']}**",
        f"- Avatares com iniciais geradas deterministicamente: **{pr['chatsWithInitialsAvatar']}**",
        "",
        f"## 4. Anomalias de Midia ({len(data['mediaAnomalies'])})",
        "",
    ]
    if not data["mediaAnomalies"]:
        lines.append("Nenhuma divergencia ou ausencia detectada.")
    else:
        lines.append("| Chat | RowID | Timestamp UTC | Caminho | SHA-256 DB (Hex / B64) | SHA-256 Disco (Hex) | Status |")
        lines.append("|---|---:|---|---|---|---|---|")
        for a in data["mediaAnomalies"]:
            db_hash_str = a.get("expectedSha256Hex") or a.get("expectedSha256") or "-"
            disk_hash_str = a.get("actualSha256Hex") or "-"
            lines.append(
                f"| `{a['chatKey']}` | {a['rowId']} | `{a['timestampUtc']}` | `{a['mediaPath']}` | `{db_hash_str}` | `{disk_hash_str}` | **{a['diskStatus']}** |"
            )

    msg_int = data.get("messageIntegritySummary") or {}
    lines.extend(
        [
            "",
            "## 5. Integridade Criptografica das Conversas (SHA-256 por Conversa & Global)",
            "",
            f"- **Algoritmo por Mensagem**: `{msg_int.get('algorithm', 'SHA-256(canonical-utf8-json-v1)')}`",
            f"- **SHA-256 Global das Conversas**: `{msg_int.get('globalMessagesSha256Hex', '-')}`",
            f"- **Conversas Hasheadas**: {msg_int.get('totalConversationsHashed', 0)}",
            "",
            "| Chat JID | ID (DB) | Contato | Mensagens | SHA-256 da Conversa (Cadeia Cronologica) |",
            "|---|---|---|---:|---|",
        ]
    )
    for cd in msg_int.get("conversationDigests") or []:
        rids = ", ".join(f"#{cid}" for cid in (cd.get("chatRowIds") or [])) or "-"
        lines.append(
            f"| `{cd['chatKey']}` | {rids} | {cd['contactName']} | {cd['messageCount']} | `{cd['conversationSha256Hex']}` |"
        )

    med_man = data.get("mediaCryptographicManifest") or {}
    lines.extend(
        [
            "",
            f"## 6. Manifesto Criptografico de Midias ({med_man.get('listedCount', 0)} de {med_man.get('totalMediaRecords', 0)})",
            "",
        ]
    )
    if not med_man.get("items"):
        lines.append("Nenhuma referencia de midia registrada.")
    else:
        lines.append("| Chat / RowID | Tipo | Arquivo | SHA-256 DB (Hex) | SHA-256 Disco (Hex) | Status |")
        lines.append("|---|---|---|---|---|---|")
        for it in med_man.get("items") or []:
            lines.append(
                f"| `{it['chatKey']}` #{it['rowId']} | {it['mediaType']} | `{it['mediaPath']}` | `{it.get('sha256DbHex') or '-'}` | `{it.get('sha256DiskHex') or '-'}` | **{it['diskStatus']}** |"
            )

    asr = data.get("audioTranscriptionAudit") or {}
    lines.extend(
        [
            "",
            "## 7. Auditoria de Transcricao de Audio Offline (ISO/IEC 27042 & SWGDE)",
            "",
            f"- **Audios Transcritos (IA Offline)**: {asr.get('totalTranscribedAudios', 0)}",
            f"- **Validados por Audicao Pericial (Human-in-the-Loop)**: {asr.get('reviewedByExaminer', 0)}",
            f"- **Somente IA (Nao Revisados)**: {asr.get('unreviewedAiOnly', 0)}",
            f"- **Motores / Modelos Utilizados**: {', '.join(asr.get('modelsUsed', [])) or '(nenhum nesta sessao)'}",
            f"- **Nota Metodologica**: {asr.get('methodologyNote', '')}",
        ]
    )
    return "\n".join(lines) + "\n"


def render_report_html(data: dict[str, Any]) -> str:
    esc = html.escape
    db = data["evidenceDatabase"]
    st = data["statistics"]
    pr = data["transparencyAndProvenance"]
    banner_cls = "status-ok" if data["integrityPreserved"] else "status-err"
    banner_txt = (
        "VERIFICACAO CRIPTOGRAFICA PRE/POS-ANALISE: INTEGRIDADE PRESERVADA (SHA-256 INALTERADO)"
        if data["integrityPreserved"]
        else "ALERTA PERICIAL: DIVERGENCIA DETECTADA ENTRE SHA-256 INICIAL E POS-ANALISE"
    )
    anomaly_rows = ""
    for a in data["mediaAnomalies"]:
        cls = "badge-danger" if a["diskStatus"] == "HASH DIVERGENTE" else "badge-warn"
        db_hash_str = a.get("expectedSha256Hex") or a.get("expectedSha256") or "-"
        disk_hash_str = a.get("actualSha256Hex") or "-"
        anomaly_rows += (
            f"<tr><td><code>{esc(a['chatKey'])}</code><br/><small>{esc(a['chatName'])}</small></td>"
            f"<td>{a['rowId']}</td><td><code>{esc(a['timestampUtc'])}</code></td>"
            f"<td><code>{esc(a['mediaPath'])}</code></td>"
            f"<td><code>{esc(db_hash_str)}</code></td>"
            f"<td><code>{esc(disk_hash_str)}</code></td>"
            f"<td><span class='{cls}'>{esc(a['diskStatus'])}</span></td></tr>"
        )
    anomalies_section = (
        "<p>Nenhuma anomalia de midia detectada.</p>"
        if not anomaly_rows
        else f"<table><tr><th>Chat</th><th>RowID</th><th>UTC</th><th>Caminho</th><th>SHA-256 DB (Hex/B64)</th><th>SHA-256 Disco (Hex)</th><th>Status</th></tr>{anomaly_rows}</table>"
    )

    msg_int = data.get("messageIntegritySummary") or {}
    conv_rows = "".join(
        f"<tr><td><code>{esc(cd['chatKey'])}</code></td>"
        f"<td><code>{esc(', '.join(f'#{cid}' for cid in (cd.get('chatRowIds') or [])) or '-')}</code></td>"
        f"<td>{esc(cd['contactName'])}</td>"
        f"<td>{cd['messageCount']}</td><td><code>{esc(cd['conversationSha256Hex'])}</code></td></tr>"
        for cd in (msg_int.get("conversationDigests") or [])
    )
    msg_integrity_html = (
        "<h2>4. Integridade Criptografica das Conversas (SHA-256 por Conversa &amp; Global)</h2>"
        f"<p style='font-size:12.5px;color:#54656f'>Algoritmo por mensagem: <code>{esc(str(msg_int.get('algorithm') or ''))}</code><br/>"
        f"SHA-256 Global das Conversas ({msg_int.get('totalConversationsHashed', 0)} chats): "
        f"<code>{esc(str(msg_int.get('globalMessagesSha256Hex') or '-'))}</code></p>"
        + (
            f"<table><tr><th>Chat JID</th><th>ID (DB)</th><th>Contato</th><th>Msgs</th><th>SHA-256 da Conversa (Cadeia)</th></tr>{conv_rows}</table>"
            if conv_rows
            else "<p>Nenhuma conversa indexada.</p>"
        )
    )

    med_man = data.get("mediaCryptographicManifest") or {}
    med_rows = "".join(
        f"<tr><td><code>{esc(it['chatKey'])}</code><br/><small>RowID #{it['rowId']} • {esc(it['timestampUtc'])}</small></td>"
        f"<td>{esc(it['mediaType'])}</td><td><code>{esc(it['mediaPath'])}</code></td>"
        f"<td><code>{esc(it.get('sha256DbHex') or it.get('sha256DbBase64') or '-')}</code></td>"
        f"<td><code>{esc(it.get('sha256DiskHex') or '-')}</code></td>"
        f"<td><strong>{esc(it['diskStatus'])}</strong></td></tr>"
        for it in (med_man.get("items") or [])
    )
    media_manifest_html = (
        f"<h2>5. Manifesto Criptografico de Midias ({med_man.get('listedCount', 0)} de {med_man.get('totalMediaRecords', 0)})</h2>"
        + (
            f"<table><tr><th>Chat / RowID</th><th>Tipo</th><th>Arquivo</th><th>SHA-256 DB (Hex)</th><th>SHA-256 Disco (Hex)</th><th>Status</th></tr>{med_rows}</table>"
            if med_rows
            else "<p>Nenhuma referencia de midia registrada.</p>"
        )
    )

    asr = data.get("audioTranscriptionAudit") or {}
    asr_html = (
        f"<h2>6. Auditoria de Transcricao de Audio Offline (ISO/IEC 27042 &amp; SWGDE)</h2>"
        f"<p style='font-size:12.5px;color:#54656f'>{esc(asr.get('methodologyNote', ''))}</p>"
        f"<table><tr><th>Total Transcritos</th><td>{asr.get('totalTranscribedAudios', 0)}</td>"
        f"<th>Revisados pelo Perito</th><td>{asr.get('reviewedByExaminer', 0)}</td>"
        f"<th>Somente IA</th><td>{asr.get('unreviewedAiOnly', 0)}</td></tr>"
        f"<tr><th>Motores / Modelos</th><td colspan='5'><code>{esc(', '.join(asr.get('modelsUsed', [])) or 'Nenhum audio transcrito nesta sessao')}</code></td></tr></table>"
    )

    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="UTF-8" />
<title>Laudo Forense ISO/IEC 27037 - {esc(db['filename'])}</title>
<style>
body{{font-family:'Segoe UI',Arial,sans-serif;color:#111b21;background:#f4f6f8;margin:0;padding:24px;line-height:1.45;}}
.page{{max-width:1040px;margin:0 auto;background:#fff;border:1px solid #d9dee3;border-radius:8px;padding:28px 34px;}}
h1{{margin:0 0 6px;font-size:22px;color:#005c4b;}}
h2{{margin:22px 0 10px;font-size:15px;border-bottom:2px solid #00a884;padding-bottom:4px;}}
.subtitle{{color:#54656f;font-size:13px;margin-bottom:16px;}}
.status-ok{{background:#e6f4ea;border:1px solid #008069;color:#005c4b;padding:12px 16px;border-radius:6px;font-weight:600;}}
.status-err{{background:#fce8e6;border:1px solid #d93025;color:#a50e0e;padding:12px 16px;border-radius:6px;font-weight:600;}}
table{{width:100%;border-collapse:collapse;margin:10px 0 18px;font-size:12.5px;}}
th,td{{border:1px solid #dde2e7;padding:7px 9px;text-align:left;vertical-align:top;}}
th{{background:#f0f2f5;}}
code{{font-family:Consolas,monospace;font-size:11.5px;background:#f5f6f6;padding:1px 4px;border-radius:3px;word-break:break-all;}}
.badge-danger{{color:#d93025;font-weight:700;}}.badge-warn{{color:#b06000;font-weight:700;}}
@media print{{body{{background:#fff;padding:0;}}.page{{border:none;padding:0;}}}}
</style></head><body><div class="page">
<h1>Laudo Pericial de Cadeia de Custodia Digital — HorusLex</h1>
<div class="subtitle">{esc(data['reportStandard'])} | UTC: <code>{esc(data['generatedUtc'])}</code> | Modo: <code>{esc(data['accessMode'])}</code></div>
<div class="{banner_cls}">{banner_txt}</div>
<h2>1. Evidencia &amp; Hashes</h2>
<table>
<tr><th>Item</th><th>Detalhes</th></tr>
<tr><td>Banco Principal</td><td><code>{esc(db['filename'])}</code> ({db['fileSizeBytes']} bytes)</td></tr>
<tr><td>SHA-256 Inicial</td><td><code>{esc(db['initialSha256'])}</code></td></tr>
<tr><td>SHA-256 Final</td><td><code>{esc(db['finalSha256'])}</code></td></tr>
<tr><td>MD5</td><td><code>{esc(db['md5'])}</code></td></tr>
<tr><td>Pasta de Midias</td><td><code>{esc(db['mediaRootPath'] or 'Nenhuma vinculada')}</code></td></tr>
</table>
<h2>2. Estatisticas &amp; Proveniencia</h2>
<table>
<tr><th>Conversas</th><td>{st['totalChats']}</td><th>Midias SHA-256 OK</th><td>{st['mediaSha256Ok']}</td></tr>
<tr><th>Mensagens (Env/Rec)</th><td>{st['totalMessages']} ({st['totalSent']} / {st['totalReceived']})</td><th>HASH DIVERGENTE</th><td class="badge-danger">{st['mediaHashDivergent']}</td></tr>
<tr><th>Nomes DB / Grupo / JID</th><td>{pr['chatsNamedByContactsDb']} / {pr['chatsNamedBySubject']} / {pr['chatsFormattedFromJid']}</td><th>AUSENTE EM DISCO</th><td class="badge-warn">{st['mediaMissingOnDisk']}</td></tr>
<tr><th>Avatares Foto / Iniciais</th><td>{pr['chatsWithDiskAvatar']} / {pr['chatsWithInitialsAvatar']}</td><th>Editadas / Revogadas</th><td>{st['totalEdited']} / {st['totalRevoked']}</td></tr>
</table>
<h2>3. Anomalias de Midia ({len(data['mediaAnomalies'])})</h2>
{anomalies_section}
{msg_integrity_html}
{media_manifest_html}
{asr_html}
</div></body></html>"""
