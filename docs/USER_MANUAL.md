# Manual de Instruções Forense — HorusLex (`USER_MANUAL.md`)

> **Versão da Ferramenta**: `v2.2.3-forensic` (**HorusLex — Forensic WhatsApp Analyzer**)  
> **Origem Open Source**: Versão aprimorada e modernizada a partir do projeto clássico [andreas-mausch/whatsapp-viewer](https://github.com/andreas-mausch/whatsapp-viewer) (`v1.15`, 2021), publicada sob **[MIT License](../LICENSE.md)** com código-fonte 100% auditável.  
> **Conformidade**: **ISO/IEC 27037:2012**, **ISO/IEC 27042:2015**, **ISO/IEC 27043:2015**, **NIST SP 800-86**, **SWGDE** e **CPP Brasil (arts. 158-A a 158-F)**.

---

## 1. Sobre a Ferramenta & Linhagem Open Source

O **WhatsApp Viewer — Forensic Edition (`wa-viewer`)** é uma evolução especializada para perícia digital a partir do projeto open-source original **WhatsApp Viewer** (criado por Andreas Mausch, encerrado na versão `v1.15` em 2021).

Esta edição forense oferece suporte às arquiteturas atuais do WhatsApp Android, unificação de identidades `@lid`, descriptografia **`.crypt15`**, verificação criptográfica automática de integridade `SHA-256`, plataforma **Web-First em Docker com montagem somente-leitura (`:ro`)**, transcrição offline de áudio (**`faster-whisper`**), exportação individual pericial em **PDF A4** e geração de **Laudo ISO de Cadeia de Custódia**.

---

## 2. Ambiente Validado & Matriz de Compatibilidade Testada

Esta versão foi testada e validada na seguinte configuração real de referência (além da suíte automatizada com schemas legados e modernos):

| Componente | Versão / Especificação Testada e Validada |
|---|---|
| **WhatsApp Android** | `2.26.46.82` (Schema Moderno com `chat`, `message`, `jid`, `jid_map`, `message_media`, `receipt_user`, etc.) |
| **Sistema Operacional** | `Android 14` (`UP1A.231005.007`) |
| **Atualização de Segurança Android** | `2024-10-01` |
| **Criptografia de Backup** | **Crypt 15** (`.crypt15` — Protobuf + `HKDF-SHA256` + `AES-256-GCM` + `Zlib`) e legado `.crypt5`–`.crypt14` |
| **Retrocompatibilidade de Schema** | Dual-Schema automático: **Moderno (2023–2026+)** e **Legado (`chat_list` / `messages`)** |

---

## 3. Como o WhatsApp Armazena Banco (`msgstore.db`) vs. Mídias (`Media/`)

Uma dúvida recorrente em perícias digitais é: ***"Se o `msgstore.db` e a pasta `Media/` foram extraídos separadamente (por exemplo, backup `.crypt15` via chave de 64 dígitos + extração de diretórios do Android por ADB ou extratores forenses), por que fotos, áudios e vídeos já aparecem quando seleciono apenas o `msgstore.db`?"***

### 3.1 O que realmente existe dentro do `msgstore.db`
O banco SQLite `msgstore.db` **nunca** armazena os arquivos originais de áudio (`.opus`), vídeo (`.mp4`), documentos (`.pdf`) ou imagens em resolução total. O que existe dentro do banco é:
1. **Miniaturas em baixa resolução (*thumbnails*)**: pequenas prévias JPEG gravadas nas tabelas `message_thumbnail` e `media_hash_thumbnail` (~100 px). Mesmo sem a pasta `Media/`, essas miniaturas continuam visíveis nos balões.
2. **O mapa de caminhos e a impressão digital (`message_media`)**: para cada anexo, a tabela `message_media` guarda:
   - `file_path`: caminho relativo original no armazenamento do Android (ex.: `Media/WhatsApp Voice Notes/202601/PTT-20260101-WA0001.opus`, `Media/WhatsApp Images/IMG-20260101-WA0002.jpg`);
   - `file_hash`: hash **`SHA-256` em Base64** do arquivo físico original.

### 3.2 Como o `wa-viewer` correlaciona o `msgstore.db` com a pasta `Media/`
Quando você sobe o container Docker apontando para a pasta do caso (`-EvidenceDir "C:\evidencias\caso-01"`), o container enxerga **ambos** os artefatos montados em `/evidence:ro`:
- Se o `msgstore.db` selecionado estiver dentro de `/evidence` (ou recém-descriptografado em `/workspace/decrypted`) e você deixar o campo `Media/` em branco, o backend localiza automaticamente `/evidence/Media` (ou a árvore do banco) e cruza cada `message_media.file_path` com os arquivos reais no disco, calculando o `SHA-256` para confirmar autenticidade.
- Além disso, na aba **Detectados** do modal **Selecionar Evidência Forense**, clicar em um `msgstore.db` já pré-preenche automaticamente o `wa.db` irmão e a pasta `Media/` mais próxima na mesma árvore.

### 3.3 Proteção Multi-Caso ao usar **"Enviar do PC"** (`/workspace/uploads`)
Se o container estiver montado com a pasta do **Caso A** (`/evidence/Media`) e você usar o botão **"Enviar do PC"** para carregar um `msgstore.db` avulso do **Caso B** (gravado em `/workspace/uploads`):
- O backend **NÃO** vincula `/evidence/Media` automaticamente quando o banco vem de `/workspace/uploads`, justamente para impedir que mídias do Caso A sejam associadas visualmente ao banco do Caso B.
- Nesses casos, a barra lateral exibirá em âmbar: `Media: Nenhuma vinculada (somente banco/miniaturas)`, mantendo visíveis apenas os dados e miniaturas contidos dentro do próprio `msgstore.db`. Caso queira vincular a pasta de mídias correspondente ao caso, monte o diretório completo do caso via `WA_EVIDENCE_DIR` ou informe o caminho explícito dentro de `/evidence`.

### 3.4 Significado Forense dos Selos de Mídia e Proveniência
| Indicador / Selo | Significado Técnico Exato |
|---|---|
| `SHA-256 OK` | Arquivo localizado na pasta `Media/` e seu `SHA-256` (Base64) coincide bit a bit com `message_media.file_hash`. |
| `HASH DIVERGENTE` | **Alerta crítico**: existe um arquivo com o mesmo nome no disco, mas o conteúdo tem `SHA-256` diferente do registrado no banco. |
| `PRESENTE` | Arquivo localizado em `Media/`, porém sem `file_hash` registrado no banco (ou aguardando verificação sob demanda). |
| `AUSENTE EM DISCO` | Referenciado em `message_media`, mas o arquivo não existe na pasta `Media/` vinculada. |
| `Imagem original em disco` (PDF/HTML A4) | Foto lida diretamente de `Media/` em RAM e redimensionada apenas para renderização na folha A4, mantendo o arquivo original intacto. |
| `Miniatura armazenada no banco` (PDF/HTML A4) | Arquivo original ausente em `Media/`; foi utilizada a miniatura interna (`message_thumbnail` / `media_hash_thumbnail`). |
| `Fotos de Perfil em Disco: 0` | Extrações lógicas Android 11–15+ sem acesso *root* frequentemente não trazem `/data/data/com.whatsapp/files/Avatars/` nem `wa.db` populado. O sistema exibe iniciais determinísticas (FNV-1a) e informa explicitamente a ausência. |

---

## 4. Passo a Passo de Operação (Plataforma Web-First Docker `:ro`)

### Etapa 1 — Preparar a Cópia de Trabalho (ou Gerar Exemplos Sintéticos)
1. Trabalhe sempre sobre uma **cópia preservada** da extração (nunca sobre a mídia original apreendida sem bloqueador de escrita).
2. Organize o diretório do caso (ex.: `C:\evidencias\caso-01\`) contendo `msgstore.db` (ou `msgstore.db.crypt15`), opcionalmente `wa.db`, e a pasta `Media/` extraída do aparelho.
3. **Para testar sem dados reais**, você pode gerar um caso sintético completo (incluindo áudios e JSONs de exemplo) com:
   ```bash
   python examples/generate_demo_case.py --out ./evidence
   ```

### Etapa 2 — Subir o Container Somente-Leitura (`:ro`)
**No Windows PowerShell** (na raiz do repositório):
```powershell
.\start.ps1 -EvidenceDir "C:\evidencias\caso-01" -Port 8080
```
**No Linux / macOS:**
```bash
./start.sh /caminho/para/caso-01 8080
```
**Ou via Docker Compose:**
```bash
WA_EVIDENCE_DIR=/caminho/para/caso-01 docker compose up -d --build
```
> O volume `/evidence` é montado com a flag **`:ro` (Read-Only)** no kernel Linux. Nenhuma gravação é fisicamente possível na pasta original; todo arquivo derivado (descriptografia `.crypt15`, uploads, modelos Whisper e cache de transcrições) fica segregado no volume isolado `/workspace`.

Acesse no navegador: **`http://127.0.0.1:8080`**

### Etapa 3 — Abrir ou Descriptografar o Caso
1. Clique no ícone de banco de dados na barra lateral (ou em **"Abrir Caso"**).
2. **Aba `Detectados`**: lista automaticamente `msgstore.db`, `wa.db`, `.crypt15` e pastas `Media/` encontrados em `/evidence:ro` (sem varrer subpastas de mídia). Basta clicar no banco desejado e confirmar **"Abrir em Modo Somente-Leitura"**.
3. **Aba `Explorar Pastas`**: navegue manualmente com breadcrumbs (`/evidence › ...`), marque `msgstore`, `wa.db` ou `Media/`, ou use **"Enviar do PC"** para enviar um arquivo avulso para `/workspace/uploads`.
4. **Aba `Descriptografar .crypt15`**: selecione o `msgstore.db.crypt15` e informe a **chave de 64 dígitos hexadecimais** (ou selecione o arquivo `encrypted_backup.key` de 32 bytes). O arquivo decifrado é salvo exclusivamente em `/workspace/decrypted/` e aberto automaticamente com verificação `SHA-256`.

### Etapa 4 — Navegação, Busca Global e Painel Forense
- **Filtros na Sidebar**:
  - `Tudo`: exibe todas as conversas unificadas (`@lid` + `@s.whatsapp.net`).
  - `Com Mídia`: filtra conversas que contêm anexos de mídia (com contador real mesmo sob *lazy loading*).
  - `Alertas SHA-256`: destaca conversas com arquivos ausentes ou divergentes em disco.
- **Busca Global Cross-Chat**: digite 2 ou mais caracteres na barra de pesquisa da Sidebar para localizar qualquer texto, legenda ou transcrição em **todas as conversas do banco**. Ao clicar em um resultado em **"Mensagens encontradas"**, a ferramenta abre o chat e carrega a janela exata ao redor da mensagem (`around_row_id`), destacando-a automaticamente.
- **Painel Forense Lateral (Direita, empilhado sem abas)**: exibe simultaneamente `01 // Metadados da Mensagem` (`RowID`, `KeyID`, `SortID`, `senderLid`, edições, revogações, efêmeras, visualização única), `02 // Linha Temporal (UTC)` e `03 // Participante, Mídia, Auditoria ASR & Custódia`.

### Etapa 5 — Transcrição Forense de Áudios 100% Offline (`faster-whisper`)
1. **Sob demanda (nunca automática na importação)**: ao abrir um caso, o sistema **não** executa transcrições de IA em lote automaticamente. O `faster-whisper` só roda quando você clica em **Transcrever** no balão de um áudio (`.opus`/`.m4a`) ou no botão **Transcrever** do cabeçalho da conversa. Se o próprio WhatsApp já tiver gravado transcrições nativas em `message_media.raw_transcription_text`, elas são lidas diretamente do SQLite com o selo `Nativa (msgstore.db)`.
2. O áudio é decodificado em memória RAM via `ffmpeg` (`float32`, 16 kHz) e processado 100% offline em **CPU `int8`** com parâmetros determinísticos (`temperature=0.0`, `beam_size=5`, `vad_filter=True` via Silero VAD).
3. **Cache persistente com vínculo criptográfico estrito (`SHA-256`)**: na 1ª execução de cada modelo (`small`, `base`, `medium`, `large-v3-turbo`), os pesos são baixados para `/workspace/models/` (no volume Docker `wa-forensic-workspace`). Todas as transcrições ficam em `/workspace/transcriptions/index.json` vinculadas **estritamente pelo `SHA-256` do arquivo de áudio** (nunca apenas pelo nome do arquivo). Isso garante reacoplamento instantâneo ao reabrir o mesmo caso e **zero contaminação cruzada entre casos distintos**, inclusive no Laudo Global ISO, mesmo que dois casos possuam áudios com o mesmo nome relativo (`PTT-...opus`). Para zerar todo o cache/modelos entre casos no Docker, execute `docker compose down -v`.
4. **Revisão Pericial (*Human-in-the-Loop*)**: os trechos são clicáveis por timestamp `[MM:SS]` para audição direta. Ao validar ou corrigir o texto na interface, o sistema grava o selo `Revisada pelo Perito` preservando o `rawAiText` original imutável para fins de auditoria judicial.

### Etapa 6 — Exportação Pericial A4 & Laudo Forense ISO
- **Exportação Pericial A4 & Não-Repúdio por Hash (`SHA-256`)**:
  - **Na interface Web**: o cabeçalho da conversa e o Painel Forense exibem o **ID da conversa no banco (`chat._id`)** e o **`SHA-256` da conversa (cadeia)** copiável; todo balão exibe `SHA256:<prefixo>…` para copiar o hash canônico de 64 caracteres da mensagem; imagens, áudios, vídeos e documentos trazem rodapé com o `SHA-256` do arquivo; o Painel Forense à direita exibe os hashes completos (Conversa, Mensagem, Mídia em Disco em Hex, Mídia no Banco em Hex e Base64) com cópia em 1 clique.
  - **Extrato Individual de Conversa** (botão **Exportar** no cabeçalho da conversa):
    - **PDF Pericial A4 (`.pdf`)**: gerado em RAM via ReportLab + Pillow com imagens originais de `Media/` (ou fallback explícito para miniatura do banco), **emojis coloridos e reações renderizados offline**, ID da conversa no banco (`chat._id`), hash `SHA-256` de cada mensagem, hashes Hex das mídias, `SHA-256` da cadeia cronológica da conversa, transcrições offline/revisadas, Cadeia de Custódia pré/pós-exportação e paginação `Página X de Y`.
    - **HTML Alto Contraste A4 (`.html`)**: pronto para impressão limpa em fundo branco (`#FFFFFF` / `#DCF4E6` / `#F1F3F5`) contendo todos os hashes por mensagem, por mídia e por conversa.
    - **JSON (`.json`)** e **TXT (`.txt`)**: dados estruturados completos, `conversationSha256Hex`, `messageSha256Hex` e manifesto metodológico.
- **Laudo Forense Global (ISO/IEC 27037, 27042, 27043)** (ícone de documento na Sidebar):
  - Emite em `.html`, `.md` e `.json` com prova matemática `SHA-256` pré e pós-varredura (`INTEGRIDADE PRESERVADA`), proveniência estatística de contatos/avatares, **Integridade Criptográfica das Conversas (`SHA-256` por conversa e global)**, **Manifesto Criptográfico de Mídias (Hex DB vs. Hex Disco)**, auditoria ASR e tabela completa de anomalias.
- **Modal de Transparência Científica** (ícone de balança na Sidebar): exibe em tempo real os hashes do caso, normas, parâmetros determinísticos, compatibilidade testada e comandos de contraprova.

### Etapa 7 — Encerrar o Ambiente
```powershell
.\start.ps1 -Down
```
```bash
./start.sh --down
```

---

## 5. Contraprova Independente (Reprodutibilidade)

Qualquer segundo perito ou assistente técnico pode validar os números e hashes gerados diretamente sobre a cópia preservada da evidência:

```bash
# 1. Validar SHA-256 do msgstore.db (deve coincidir com SHA-256 Inicial e Pos-Analise do laudo)
sha256sum msgstore.db
# Windows: certutil -hashfile msgstore.db SHA256

# 2. Abrir o banco sem criar -wal/-shm e conferir total de mensagens
sqlite3 -readonly "file:msgstore.db?mode=ro&immutable=1" "SELECT COUNT(*) FROM message;"

# 3. Conferir SHA-256 Base64 de qualquer midia contra message_media.file_hash
openssl sha256 -binary "Media/WhatsApp Images/IMG-exemplo.jpg" | openssl base64
```

---

## 6. Solução de Problemas Comuns (FAQ)

- **Aparece `Media: Nenhuma vinculada` após enviar um `.db` por "Enviar do PC"**: comportamento intencional de segurança multi-caso. Monte a pasta inteira do caso com `-EvidenceDir` ou informe o caminho da pasta `Media/` em `/evidence` ao abrir.
- **Os contatos aparecem apenas como números formatados e sem foto de perfil**: ocorre quando a extração lógica Android não trouxe `wa.db` populado nem `/data/data/com.whatsapp/files/Avatars/`. Confira no Painel Forense a seção `[PROVENIENCIA & TRANSPARENCIA]` (`Origem do Nome` / `Fotos de Perfil em Disco`).
- **A transcrição offline demorou na primeira vez**: na primeira execução de cada modelo (`small`, `medium`, `large-v3-turbo`), o container baixa os pesos do Hugging Face para o volume `/workspace/models`; execuções seguintes usam o modelo local em cache e áudios repetidos usam o cache `SHA-256` instantaneamente.
