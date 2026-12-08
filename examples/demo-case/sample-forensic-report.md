# Laudo Forense Digital — Cadeia de Custodia e Auditoria (Caso Demonstrativo Sintetico)

> **Documento**: Modelo Ilustrativo de Saida (Dados 100% Ficticios)  
> **Ferramenta**: WhatsApp Viewer — Forensic Edition `2.2.3-web-docker` (MIT License)  
> **Normas Aplicadas**: ISO/IEC 27037:2012 • ISO/IEC 27042:2015 • ISO/IEC 27043:2015 • NIST SP 800-86 • SWGDE  

---

## 1. Cadeia de Custodia & Prova Matematica de Nao-Contaminacao

| Campo | Valor Observado (Exemplo Sintetico) |
|---|---|
| **Arquivo Analisado** | `msgstore.db` (`2.457.600 bytes`) |
| **Schema Identificado** | `Moderno (264608200)` com `jid_map` (`@lid` <-> `@s.whatsapp.net`) |
| **Modo de Abertura** | `SQLITE_OPEN_READONLY + immutable=1 + PRAGMA query_only=ON` |
| **SHA-256 Inicial** | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| **SHA-256 Pos-Analise** | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| **Veredito de Integridade** | `INTEGRIDADE PRESERVADA (0 bytes alterados)` |

---

## 2. Integridade Criptografica das Conversas (`SHA-256`)

| Contato / Chat | JID Canonico | ID(s) no DB | Mensagens | SHA-256 da Cadeia da Conversa |
|---|---|---|---|---|
| **Contato Teste Alfa** | `5511999990001@s.whatsapp.net` | `1, 2` | `4` | `a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192` |
| **Empresa Beta Oficial** | `5511888880002@s.whatsapp.net` | `3` | `2` | `c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c` |

---

## 3. Manifesto Criptografico de Midias (`Media/` vs. `message_media.file_hash`)

| Arquivo Relativo | Tipo | Status Forense | SHA-256 Esperado (DB Hex) | SHA-256 Recalculado (Disco Hex) |
|---|---|---|---|---|
| `Media/WhatsApp Images/IMG-DEMO-OK.jpg` | `image/jpeg` | `SHA-256 OK` | `90cfa08af2468075...c38dfcae` | `90cfa08af2468075...c38dfcae` |
| `Media/WhatsApp Images/IMG-DEMO-TAMPERED.jpg` | `image/jpeg` | `HASH DIVERGENTE` | `894edc3f7872c59d...2f2457a9` | `f12a889c3b4d5e6f...a3b4c5d6e7` |
| `Media/WhatsApp Voice Notes/202643/PTT-DEMO-001.opus` | `audio/ogg` | `SHA-256 OK` | `bf33e07fa8027b95...fb917751e` | `bf33e07fa8027b95...fb917751e` |
| `Media/WhatsApp Voice Notes/202643/PTT-DEMO-002.opus` | `audio/ogg` | `SHA-256 OK` | `a1b2c3d4e5f60718...6d7e8f90` | `a1b2c3d4e5f60718...6d7e8f90` |

---

## 4. Auditoria de Transcricao Offline de Audios (ASR — `faster-whisper`)

> Todas as transcricoes abaixo foram executadas **100% offline** (`CPU int8`, `temperature=0.0`, `beam_size=5`, `vad_filter=True`) e vinculadas estritamente ao `SHA-256` do arquivo de audio original, preservando `rawAiText` imutavel mesmo apos revisao pericial (*Human-in-the-Loop*).

| Audio | SHA-256 (Prefixo) | Motor / Modelo | Confianca | Status Pericial | Texto IA Bruto (`rawAiText`) | Texto Revisado pelo Perito |
|---|---|---|---|---|---|---|
| `PTT-DEMO-001.opus` | `bf33e07fa802...` | `faster-whisper / small` | `ALTA` (`avgLogprob=-0.21`) | `Revisada pelo Perito` (`Perito Digital (Demo)`) | `Confirmando recebimento do laudo preliminar com asinatura sha duzentos e cinquenta e seis.` | `Confirmando recebimento do laudo preliminar com assinatura SHA-256.` |
| `PTT-DEMO-002.opus` | `a1b2c3d4e5f6...` | `faster-whisper / small` | `MEDIA` (`avgLogprob=-0.64`) | `UNREVIEWED_AI` (Pendente de revisao) | `Protocolo dois zero dois seis barra nove nove um zero confirmado, ruido ao fundo na sala tecnica, aguardando envio do comprovante.` | *(aguardando validacao humana; segmento `[00:05-00:11]` marcado `lowConfidence=true`)* |
