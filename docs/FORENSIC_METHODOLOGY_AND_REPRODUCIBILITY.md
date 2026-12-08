# Metodologia Forense, Reprodutibilidade & Transparência Científica

> **Ferramenta**: WhatsApp Viewer — Forensic Edition (`v2.2.3-forensic`, versão melhorada e modernizada de `andreas-mausch/whatsapp-viewer` v1.15)  
> **Licença Open Source**: [MIT License](../LICENSE.md)  
> **Normas Aplicadas**: **ISO/IEC 27037:2012**, **ISO/IEC 27042:2015**, **ISO/IEC 27043:2015**, **NIST SP 800-86**, **SWGDE** e **CPP Brasil (arts. 158-A a 158-F)**.

### Matriz de Ambiente Testado & Validado
- **WhatsApp Android**: `2.26.46.82`
- **Sistema Operacional**: `Android 14` (`UP1A.231005.007`)
- **Atualização de Segurança Android**: `2024-10-01`
- **Criptografia de Backup**: `Crypt 15` (`.crypt15` com derivação `HKDF-SHA256` + `AES-256-GCM` + `Zlib`) + legado `.crypt5`–`.crypt14`

---

## 1. Princípio da Ciência Forense Exata & Auditável

Na perícia digital, a validade probatória de qualquer exame depende de **reprodutibilidade independente** e **rastreabilidade completa**. Um segundo perito, assistente técnico ou juízo, partindo da mesma cópia da evidência (`msgstore.db`, `wa.db`, `Media/`) e dos mesmos parâmetros publicados neste código-fonte aberto (licença MIT), deve obter **exatamente os mesmos hashes, interpretações, registros temporais e contagens**.

Este documento especifica formalmente todos os métodos, algoritmos, precedências de dados e limitações implementados pelo `wa-viewer`.

---

## 2. Garantias de Preservação & Acesso Somente-Leitura (ISO/IEC 27037)

1. **Bloqueio no Sistema de Arquivos (Docker Kernel `:ro`)**:
   - O container `wa-forensic-web` monta a pasta de evidências do host com a flag `:ro` (`Read-Only`), impedindo qualquer chamada de sistema (`open(O_WRONLY)`, `unlink`, `rename`) em nível de kernel Linux.
   - Arquivos derivados (bancos descriptografados `.crypt15`, modelos Whisper e índice de transcrições) são gravados exclusivamente no volume separado `/workspace/`.
2. **Abertura Blindada no SQLite**:
   - Todo banco SQLite (`msgstore.db`, `wa.db`) é aberto exclusivamente com URI `file:...?mode=ro&immutable=1` + `PRAGMA query_only = ON;`.
   - O parâmetro `immutable=1` garante que o SQLite **nunca crie nem modifique arquivos auxiliares `-wal` ou `-shm`** na pasta de evidência.
3. **Verificação Criptográfica Pré e Pós-Análise**:
   - Na abertura da sessão, o motor calcula integralmente `SHA-256` (streaming de `64 KB`) e `MD5` de `msgstore.db` e `wa.db`.
   - Ao emitir qualquer **Laudo Forense ISO** (`/api/report/{html,md,json}`) ou **Extrato Individual de Conversa** (`/api/chats/{key}/export/{pdf,html,json,txt}`), o `SHA-256` de `msgstore.db` é recalculado em disco e confrontado (`integrityPreserved = True`).
4. **Isolamento de Sessão em RAM**:
   - Contatos e proveniências permanecem estritamente em memória da sessão ativa, sem persistência cruzada no Registro do Windows nem entre casos distintos.

---

## 3. Esquema Dual, Unificação `@lid` e Proveniência de Identidade (ISO/IEC 27042)

- **Detecção Dual-Schema**:
  - **Legado**: presença de `messages`, `message_thumbnails`, `messages_quotes`, `messages_links`.
  - **Moderno (2023–2026+)**: presença de `message`, `chat`, `jid` (com suporte a `jid_map`, `message_media`, `message_thumbnail`, `media_hash_thumbnail`, `message_quoted`, `message_forwarded`, `message_edit_info`, `message_revoked`, `message_ephemeral`, `message_view_once_media`, `receipt_user`, `message_add_on_reaction`, `message_poll_option`, `call_log`).
- **Unificação de Chats Divididos**: quando um interlocutor possui registros paralelos com `@lid` e `@s.whatsapp.net` mapeados em `jid_map`, o motor agrupa sob o JID canônico `COALESCE(j_pn.raw_string, j.raw_string)` sem suprimir o `senderLid` bruto no Painel Forense.
- **Ordem de Precedência Explícita da Proveniência de Nomes (`displayNameSource`)**:
  1. `wa.db (wa_vnames)` / `wa.db (wa_contacts)`
  2. `msgstore.db (lid_display_name)` (ignorando placeholders mascarados com U+2219)
  3. `msgstore.db (message_vcard)` (via `FN:` + `waid=`)
  4. `msgstore.db (chat.subject)` (para grupos)
  5. Fallback explícito: *"Formatado visualmente do JID (sem nome na extracao)"* ou *"JID bruto"*.
- **Proveniência de Avatares (`avatarSource`)**: diferencia sempre entre *Foto em disco (`<arquivo>`)* e *Iniciais geradas deterministicamente (FNV-1a)* quando a extração lógica Android não contém `Media/WhatsApp Profile Photos` ou `Avatars/*.j`.

---

## 4. Criptografia `.crypt15` e Conferência de Mídias em Disco

- **Descriptografia `.crypt15`**:
  1. Parsing Protobuf do cabeçalho (leitura do IV de 16 bytes e versão do aplicativo).
  2. Derivação da chave AES-256 via **RFC 5869 HKDF-SHA256** com salt nulo de 32 bytes e `info = b"backup encryption"`.
  3. Decifragem autenticada **AES-256-GCM** + descompressão **Zlib**.
  4. Escrita exclusiva fora da evidência (`/workspace/decrypted/`).
- **Integridade & Política de Vinculação de Mídias (`msgstore.db` vs. `Media/`)**:
  - O banco `msgstore.db` armazena apenas miniaturas (`message_thumbnail` / `media_hash_thumbnail`) e os metadados de localização/hash (`message_media.file_path`, `message_media.file_hash`). Áudios, vídeos, documentos e fotos em alta resolução residem separadamente na árvore `Media/` extraída do dispositivo.
  - Quando o `msgstore.db` está dentro da raiz `/evidence:ro` (ou descriptografado em `/workspace/decrypted`), o motor correlaciona automaticamente `Media/` na mesma árvore; quando um banco avulso é enviado via `/workspace/uploads` ("Enviar do PC"), a autodetecção de `/evidence/Media` é **desativada intencionalmente** para impedir mistura entre casos distintos.
  - Calcula o `SHA-256` em Base64 do arquivo físico encontrado e compara diretamente com `message_media.file_hash`.
  - Possíveis classificações transparentes: `SHA-256 OK`, `HASH DIVERGENTE` (arquivo presente, mas alterado/corrompido em relação ao banco), `PRESENTE` (sem hash no banco) ou `AUSENTE EM DISCO`.
- **Política de Imagens nos Extratos A4 (`PDF` / `HTML`)**:
  - Imagens/stickers presentes em `Media/` são abertos em memória RAM (Pillow), normalizados pela orientação EXIF, convertidos para JPEG e redimensionados proporcionalmente (até `960px` no HTML A4 e até `95mm × 105mm` no PDF A4) **exclusivamente para renderização no relatório**. Na ausência do arquivo em disco, utiliza-se a miniatura armazenada no banco (`message_thumbnail` / `media_hash_thumbnail`) identificando claramente a origem na legenda da imagem.

---

## 5. Integridade, Autenticidade e Não-Repúdio por Mensagem, Conversa e Mídia (`SHA-256`)

Para assegurar que nenhuma mensagem individual ou arquivo de mídia seja adulterado, omitido ou reordenado após a extração, o sistema calcula hashes `SHA-256` em três níveis:

1. **Hash Canônico por Mensagem (`messageSha256Hex`, algoritmo `SHA-256(canonical-utf8-json-v1)`)**:
   - Calculado deterministicamente sobre o JSON compacto ordenado (`sort_keys=True, separators=(',', ':')`, UTF-8) contendo exclusivamente os campos brutos imutáveis do SQLite (`v:1`, `chatKey`, `rowId`, `keyId`, `fromMe`, `timestampUtc`, `rawMessageType`, `senderJid`, `senderLid`, `rawText`, `rawCaption`, `mediaPath`, `mediaSha256DbBase64`, `quotedKeyId`).
   - Independe do idioma da interface ou da presença da pasta `Media/`.
2. **Hash de Cadeia da Conversa (`conversationSha256Hex`) & Hash Global**:
   - `SHA-256` em ASCII/UTF-8 sobre todos os `messageSha256Hex` da conversa em ordem cronológica (`timestamp ASC, _id ASC`), separados por `\n`.
   - O **Laudo Forense Global ISO** registra tanto o hash de cadeia de cada conversa quanto o `globalMessagesSha256Hex`, coincidindo bit a bit com o `conversationSha256Hex` emitido nas exportações individuais (`PDF A4`, `HTML A4`, `JSON`, `TXT`).
3. **Hashes Criptográficos de Mídias (Hex 64 chars + Base64)**:
   - Imagens, áudios, vídeos, stickers e documentos exibem na UI e nos relatórios tanto o `SHA-256` registrado no banco (`mediaFileHashSha256Hex` / `Base64`) quanto o `SHA-256` recalculado sobre o arquivo físico em disco (`mediaDiskSha256Hex`), além de compor o **Manifesto Criptográfico de Mídias** do Laudo ISO.

---

## 6. Transcrição Forense de Áudio 100% Offline (SWGDE / ISO 27042)

- **Execução Local / Offline**: utiliza `faster-whisper` (`CTranslate2`) em **CPU `int8`** com modelos baixados para `/workspace/models/`, **sem qualquer transmissão externa** de áudio ou texto para APIs em nuvem.
- **Parâmetros Determinísticos**:
  - `temperature = 0.0` (decodificação gananciosa/beam determinística, sem amostragem aleatória);
  - `beam_size = 5`;
  - `vad_filter = True` (Silero VAD, `min_silence_duration_ms = 500`) para suprimir alucinações em silêncios;
  - `condition_on_previous_text = False` (evita propagação de erros em cascata).
- **Vínculo Criptográfico & Revisão Humana (*Human-in-the-Loop*)**:
  - Cada transcrição é indexada pelo `SHA-256` hexadecimal integral do arquivo `.opus`/`.m4a` original em `/workspace/transcriptions/index.json`.
  - O texto gerado pela IA é rotulado como **`IA Local (<modelo> • nao revisada)`** com métricas objetivas (`avgLogprob`, `confidenceLevel`) e timestamps por segmento.
  - Quando o perito valida ou corrige após audição direta, a interface registra `REVIEWED_BY_EXAMINER` com identificação e timestamp UTC, **mantendo `rawAiText` imutável para auditoria**.

---

## 7. Roteiro de Reprodutibilidade Independente (Contraprova)

Qualquer segundo perito pode auditar os resultados produzidos pela ferramenta executando comandos padrão independentes diretamente sobre os arquivos originais:

```bash
# 1. Conferir SHA-256 do banco principal (deve igualar SHA-256 Inicial e Pos-Exportacao)
sha256sum msgstore.db

# 2. Abrir o banco em modo imutavel e confirmar contagem total de mensagens
sqlite3 -readonly "file:msgstore.db?mode=ro&immutable=1" "SELECT COUNT(*) FROM message;"

# 3. Conferir hash SHA-256 (Base64) de qualquer midia contra message_media.file_hash
openssl sha256 -binary "Media/WhatsApp Images/IMG-exemplo.jpg" | openssl base64

# 4. Conferir chave derivada HKDF-SHA256 e transcricoes em /workspace/transcriptions/index.json
sha256sum "Media/WhatsApp Voice Notes/202601/PTT-exemplo.opus"
```

*(No Windows, `certutil -hashfile msgstore.db SHA256` produz o mesmo digest hexadecimal).*

---

## 8. Limitações Conhecidas Documentadas

- Extrações Android lógicas/não-rooteadas em Android 11–15+ frequentemente não incluem `/data/data/com.whatsapp/files/Avatars/` nem `wa.db` populado; nesses cenários, a ferramenta exibe explicitamente `Fotos de Perfil em Disco: 0` e rotula telefones formatados como derivação visual do JID.
- Acurácia da transcrição automática varia conforme ruído ambiente, distância do microfone, gírias e sobreposição de falas; trechos utilizados como prova material exigem revisão auditiva pelo perito responsável.
