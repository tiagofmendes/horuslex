# Exemplos Sinteticos (Mock) — WhatsApp Viewer Forensic Edition

Esta pasta contem exclusivamente **dados 100% ficticios e sinteticos**, criados para demonstrar o funcionamento completo da plataforma forense — incluindo unificacao `@lid` <-> `@s.whatsapp.net`, verificacao criptografica `SHA-256` por mensagem/conversa/midia, **transcricoes offline de audio com IA (`faster-whisper` CPU `int8` + Silero VAD)**, revisao pericial *Human-in-the-Loop*, exportacao individual e Laudo ISO/IEC 27037/27042/27043.

> **Aviso de Privacidade**: Nenhum arquivo nesta pasta representa pessoas reais, numeros de telefone reais ou casos reais. Os bancos SQLite de demonstracao nao sao versionados diretamente em binario no Git; utilize o script gerador abaixo para cria-los localmente em segundos.

---

## Arquivos Disponiveis

| Arquivo | Finalidade |
|---|---|
| `demo-case/sample-chat-export.json` | Bundle JSON completo de conversas ficticias pronto para arrastar e soltar na interface Web, contendo 2 exemplos de transcricao de audio com IA (`REVIEWED_BY_EXAMINER` e `UNREVIEWED_AI` com segmentos `[MM:SS]` e sinalizacao de baixa confianca). |
| `demo-case/sample-transcriptions-index.json` | Exemplo ilustrativo do cache persistente `/workspace/transcriptions/index.json` (schema `wa-viewer-forensic-transcriptions-v1`), indexado estritamente pelo `SHA-256` de cada audio e preservando `rawAiText` imutavel. |
| `demo-case/sample-forensic-report.md` | Modelo de Laudo Forense ISO/IEC 27037, 27042 e 27043 em Markdown com Cadeia de Custodia `SHA-256`, integridade de conversas, manifesto de midias (`SHA-256 OK` e `HASH DIVERGENTE`) e tabela de **Auditoria de Transcricao Offline de Audios (ASR)**. |
| `generate_demo_case.py` | Gerador local completo que cria um caso sintetico executavel (`msgstore.db`, `wa.db`, `Media/` com fotos e arquivos `.opus`, e `transcriptions/index.json` casando exatamente com os hashes `SHA-256` dos audios gerados). |

---

## Como Testar Rapidamente

### Opcao 1 — Visualizacao Imediata no Navegador (JSON Mockado)
1. Abra a interface Web do **WhatsApp Viewer — Forensic Edition** (a propria interface ja inicia com o dataset de demonstracao carregado, incluindo os 2 audios com transcricao IA).
2. Opcionalmente, clique em **Importar JSON** (ou arraste o arquivo para a janela) e selecione `examples/demo-case/sample-chat-export.json`.
3. Selecione **Contato Teste Alfa** (audio `PTT-DEMO-001.opus` com status `Revisada pelo Perito` preservando `rawAiText`) ou **Empresa Beta Oficial** (audio `PTT-DEMO-002.opus` com status `UNREVIEWED_AI` e segmento de baixa confianca `[00:05 - 00:11]`).

### Opcao 2 — Gerar Caso SQLite + Media + Cache ASR Completo para Montagem Docker (`:ro`)
```bash
# Gera os arquivos sinteticos em ./evidence (ignorado pelo Git)
python examples/generate_demo_case.py --out ./evidence
```

O comando criara em `./evidence/`:
- `msgstore.db` (schema moderno WhatsApp Android com `@lid` + `jid_map`, imagens `OK` e `HASH DIVERGENTE`, reacoes, edicoes e 2 mensagens de audio);
- `wa.db` (contatos ficticios `Contato Teste Alfa` e `Empresa Beta Oficial`);
- `Media/` (avatares sinteticos, imagens `.jpg` e audios `.opus` coerentes com os `file_hash` do banco);
- `transcriptions/index.json` (com os registros ASR indexados exatamente pelo `SHA-256` real dos `.opus` gerados, pronto para copia em `/workspace/transcriptions/index.json` para inspecao imediata dos selos e revisao pericial).
