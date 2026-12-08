# Changelog — HorusLex (Forensic WhatsApp Analyzer)

## [v2.2.3-forensic] — 2026-12-08

### Distribuição Comunitária Web-First, Exemplos Mockados & Blindagem `SHA-256`
- **Pacote de Exemplos Mockados (`examples/`) & Demo Web Enriquecida**:
  - Adicionados exemplos 100% fictícios ilustrando transcrições offline de áudio com IA (`REVIEWED_BY_EXAMINER` e `UNREVIEWED_AI` com segmentos `[MM:SS]`), incluindo `examples/demo-case/sample-chat-export.json`, `examples/demo-case/sample-transcriptions-index.json`, `examples/demo-case/sample-forensic-report.md` e o gerador `examples/generate_demo_case.py`.
- **Blindagem Criptográfica (`SHA-256` Estrito) do Cache de Transcrições Entre Casos**:
  - `attach_cached_transcriptions()` e `filter_case_transcription_records()` associam transcrições armazenadas em `/workspace/transcriptions/index.json` **exclusivamente pelo `SHA-256` do arquivo de áudio** (com verificação sob demanda em disco para arquivos `> 2 MiB`), eliminando qualquer risco de colisão entre casos distintos com nomes relativos semelhantes.
- **Emojis Coloridos & Reações no PDF A4, ID/Hash da Conversa & UI**:
  - Adicionados `fonts-dejavu-core` e `fonts-noto-color-emoji` ao `Dockerfile.web`; sequências Unicode (inclusive `ZWJ`, bandeiras, tons de pele e reações `m.reactions`) são renderizadas offline em PNG via `Pillow` e embutidas no ReportLab com fallback Unicode explícito `[EMOJI: NOME (U+XXXX)]`.
  - Exposição unificada do **ID da Conversa (`chatRowIds`)** e **`SHA-256` da Conversa (`conversationSha256Hex`)** no cabeçalho do chat, no Painel Forense, nos extratos (`PDF A4`, `HTML A4`, `JSON`, `TXT`) e no Laudo ISO.

## [v2.2.2-forensic] — 2026-12-02

### Integridade, Autenticidade e Não-Repúdio por Mensagem, Conversa e Mídia (`SHA-256`)
- **Hash Canônico por Mensagem (`messageSha256Hex`) & Cadeia da Conversa (`conversationSha256Hex`)**:
  - Algoritmo determinístico `SHA-256(canonical-utf8-json-v1)` sobre campos brutos imutáveis do SQLite e encadeamento cronológico por conversa e global.
- **Hashes de Mídias em Hex + Base64**:
  - Exposição uniforme de `mediaDiskSha256Hex` (disco) e `mediaFileHashSha256Hex` / `Base64` (SQLite) na interface Web, nos extratos individuais e no Laudo Global ISO (`HTML` / `MD` / `JSON`).

## [v2.2.1-forensic] — 2026-12-02

### Prontidão Operacional, Busca Global, Isolamento Multi-Caso & Manual Forense
- **Isolamento Multi-Caso (`/workspace/uploads`)**: bancos enviados avulsos via **"Enviar do PC"** não vinculam automaticamente `/evidence/Media`, evitando mistura entre casos distintos.
- **Busca Global Cross-Chat & Filtros sob Lazy Loading**: busca textual global com salto contextual `around_row_id` e filtros `Com Mídia` / `Alertas SHA-256` com contadores pré-calculados no backend.
- **Manual de Instruções Forense (`docs/USER_MANUAL.md`)** e matriz de compatibilidade validada (**WhatsApp Android `2.26.46.82`**, **Android `14 (UP1A.231005.007)`**, patch **`2024-10-01`**, **Crypt `15`**).

## [v2.2.0-forensic] — 2026-12-02

### Plataforma Web-First Docker (`:ro`), Transcrição Offline & Exportação Pericial A4
- **Plataforma Web-First em Container Docker (`wa-forensic-web`)**: backend Python 3.12 + FastAPI estritamente somente leitura (`mode=ro&immutable=1` + `PRAGMA query_only=ON`) acoplado a interface React 18 / TypeScript / Tailwind fiel ao WhatsApp Web Dark.
- **Motor Dual SQLite (`Legacy` + `Moderno 2023–2026+`) & Descriptografia `.crypt15`**.
- **Transcrição Forense de Áudios 100% Offline (`faster-whisper` CPU `int8` + Silero VAD)** com revisão pericial *Human-in-the-Loop* preservando `rawAiText` imutável.
- **Exportação Individual Pericial A4** (`PDF` via ReportLab + Pillow com imagens reais em RAM, `HTML Alto Contraste A4`, `JSON`, `TXT`), **Laudo Global ISO/IEC 27037/27042/27043** e modal **Transparência Científica & Metodologia**.
