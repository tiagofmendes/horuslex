<p align="center">
  <img src="web/public/horuslex-logo.png" alt="HorusLex Logo" width="112" />
</p>

<h1 align="center">HorusLex</h1>
<p align="center">
  <strong>Forensic WhatsApp Analyzer &amp; Offline AI Audio Transcriber</strong><br/>
  <code>v2.2.3-forensic</code> • Open-Source MIT • Docker Read-Only (<code>:ro</code>) • ISO/IEC 27037 / 27042 / 27043
</p>

---

**HorusLex** é uma ferramenta open-source para **análise, visualização fiel, transcrição offline por IA e emissão de laudos forenses** de bases de dados do WhatsApp Android (`msgstore.db`, `wa.db`, pastas `Media/` e backups criptografados `.crypt5` a `.crypt15`), alinhada às normas **ISO/IEC 27037:2012**, **ISO/IEC 27042:2015**, **ISO/IEC 27043:2015**, **NIST SP 800-86**, **SWGDE** e **CPP Brasil (arts. 158-A a 158-F)**.

> **Origem Open Source**: Versão evoluída e especializada para perícia digital a partir do projeto clássico [andreas-mausch/whatsapp-viewer](https://github.com/andreas-mausch/whatsapp-viewer) (`v1.15`, 2021), publicada sob **[MIT License](LICENSE.md)** com código-fonte 100% auditável.

---

## Ambiente Validado & Compatibilidade Testada

| Componente | Versão / Especificação Validada |
|---|---|
| **WhatsApp Android** | `2.26.46.82` (Schema Moderno `chat` / `message` / `jid` / `jid_map` + Schema Legado) |
| **Android OS** | `Android 14` (`UP1A.231005.007`) |
| **Atualização de Segurança Android** | `2024-10-01` |
| **Criptografia de Backup** | **Crypt 15** (`.crypt15`: Protobuf + `HKDF-SHA256` + `AES-256-GCM` + `Zlib`) e legado `.crypt5`–`.crypt14` |
| **Arquitetura de Execução** | **Web-First em Docker** (Python 3.12 + FastAPI `:ro` + React 18 / TypeScript / Tailwind) |

---

## Principais Recursos (`v2.2.3-forensic`)

- **Integridade Somente-Leitura a Nível de Kernel (`:ro`)**:
  - A pasta de evidências do caso é montada no container Docker com a flag `:ro` (*Read-Only*), impedindo fisicamente qualquer gravação nos arquivos originais.
  - Todo banco SQLite é aberto exclusivamente via URI `file:...?mode=ro&immutable=1` + `PRAGMA query_only = ON` (nunca cria arquivos `-wal` ou `-shm` junto à evidência).
  - Artefatos derivados (descriptografia `.crypt15`, uploads isolados, modelos ASR e cache de transcrições) ficam segregados no volume `/workspace`.
- **Motor Dual SQLite (`Legacy` + `Moderno 2023–2026+`) & Unificação `@lid`**:
  - Detecção automática de schema, unificação transparente de conversas divididas entre `@lid` e `@s.whatsapp.net` via `jid_map` e rastreamento explícito de proveniência (`wa.db`, `lid_display_name`, `message_vcard`, `chat.subject`).
- **Descriptografia `.crypt15` Integrada**:
  - Decifragem nativa via interface Web com chave hexadecimal de 64 dígitos ou arquivo `encrypted_backup.key` de 32 bytes (armazenamento somente em `/workspace/decrypted` e cálculo automático de `SHA-256`).
- **Transcrição Forense de Áudios 100% Offline (`faster-whisper` CPU `int8` + Silero VAD)**:
  - Execução estritamente local sem qualquer envio de dados para a nuvem (`temperature=0.0`, `beam_size=5`, `vad_filter=True`), decodificação em memória via pipe `ffmpeg` (`float32` 16 kHz) compatível com máquinas sem GPU NVIDIA/CUDA.
  - Cache persistente vinculado estritamente pelo **`SHA-256` do áudio** (zero contaminação cruzada entre casos distintos), timestamps clicáveis `[MM:SS]` e revisão pericial *Human-in-the-Loop* preservando `rawAiText` imutável.
- **Não-Repúdio por Hash (`SHA-256`) & Proveniência Transparente**:
  - Hash canônico determinístico `SHA-256(canonical-utf8-json-v1)` por mensagem, encadeamento cronológico `SHA-256` por conversa (`conversationSha256Hex`) e global, além de hashes Hex (64 caracteres) e Base64 de mídias (`SHA-256 OK`, `HASH DIVERGENTE`, `PRESENTE`, `AUSENTE EM DISCO`).
- **Exportação Individual Pericial A4 & Laudo Global ISO**:
  - Extrato individual de qualquer conversa em **`PDF Pericial A4`** (ReportLab + Pillow com imagens reais embutidas em RAM, emojis coloridos e reações renderizados offline, paginação `Página X de Y` e Cadeia de Custódia pré/pós-exportação), **`HTML Alto Contraste A4`**, **`JSON`** e **`TXT`**.
  - **Laudo Forense Global ISO/IEC 27037, 27042 e 27043** em `.html`, `.md` e `.json` com prova matemática `SHA-256` pré/pós-varredura e manifesto completo de mídias e transcrições ASR.
  - Modal **Transparência Científica & Metodologia** disponível na barra lateral e em `GET /api/methodology`.

---

## Início Rápido (Docker Web-First `:ro`)

### Pré-requisitos
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) ou Docker Engine com `docker compose`.

### 1. Subir a Plataforma Montando a Pasta do Caso (`:ro`)

**Windows (PowerShell):**
```powershell
.\start.ps1 -EvidenceDir "C:\caminho\para\sua\evidencia" -Port 8080
```

**Linux / macOS:**
```bash
./start.sh /caminho/para/sua/evidencia 8080
```

**Ou diretamente com Docker Compose:**
```bash
WA_EVIDENCE_DIR=/caminho/para/sua/evidencia docker compose up -d --build
```

Acesse no navegador: **`http://127.0.0.1:8080`**

### 2. Encerrar o Ambiente
```powershell
# Windows PowerShell
.\start.ps1 -Down
```
```bash
# Linux / macOS
./start.sh --down
```

---

## Testar Rapidamente com Exemplos Mockados (Dados 100% Fictícios)

O repositório acompanha exemplos sintéticos completos em [examples/](examples/README.md) — incluindo conversas com áudios transcritos por IA (`REVIEWED_BY_EXAMINER` e `UNREVIEWED_AI`), imagens `SHA-256 OK` e `HASH DIVERGENTE` e laudo ISO modelo:

```bash
# Gerar um caso SQLite + Media/ + cache ASR sintético em ./evidence
python examples/generate_demo_case.py --out ./evidence

# Subir o container apontando para ./evidence
docker compose up -d --build
```

Você também pode visualizar imediatamente os dados mockados no navegador ao abrir a aplicação (modo demonstração embutido) ou arrastando `examples/demo-case/sample-chat-export.json` para a janela.

---

## Documentação Pública & Referências

| Documento | Finalidade |
|---|---|
| **[Manual de Instruções Forense (USER_MANUAL.md)](docs/USER_MANUAL.md)** | Passo a passo operacional Docker `:ro`, separação `msgstore.db` vs. `Media/`, proteção multi-caso, ASR offline, hashes e roteiro de contraprova |
| **[Metodologia Científica & Reprodutibilidade](docs/FORENSIC_METHODOLOGY_AND_REPRODUCIBILITY.md)** | Princípios científicos, algoritmos criptográficos, parâmetros determinísticos Whisper e comandos independentes de auditoria |
| **[Exemplos Mockados & Transcrições IA](examples/README.md)** | Arquivos JSON, Markdown e gerador Python 100% fictício |
| **[CHANGELOG.md](CHANGELOG.md)** | Histórico de versões e recursos |
| **[SECURITY.md](SECURITY.md)** | Princípios de integridade e canal responsável para reportar vulnerabilidades |
| **[CONTRIBUTING.md](CONTRIBUTING.md)** | Regras e guia de execução dos testes para contribuidores |
| **[LICENSE.md](LICENSE.md)** | Texto integral da Licença MIT |
