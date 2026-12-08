# Política de Segurança (`SECURITY.md`)

## Princípios de Integridade Forense
O **HorusLex** (*Forensic WhatsApp Analyzer*) foi projetado para manipular evidências digitais potencialmente sensíveis sob premissas estritas:
- **Somente Leitura a Nível de Kernel & SQLite**: no container Docker, a pasta de evidências é montada com `:ro` e os bancos SQLite são abertos via URI `file:...?mode=ro&immutable=1` + `PRAGMA query_only = ON`.
- **Operação Offline**: após o build/download local opcional do modelo Whisper para `/workspace/models`, a ferramenta não realiza telemetria nem envia conversas, áudios, imagens ou chaves para servidores externos.
- **Proteção contra Path Traversal e XSS**: toda navegação em `/api/evidence/*` é confinada a `/evidence` e `/workspace`, e todo conteúdo textual proveniente do banco de mensagens é escapado (`&`, `<`, `>`, `"`) nas exportações HTML/PDF/Laudos ISO.

## Reportando Vulnerabilidades
Caso identifique uma vulnerabilidade de segurança (ex.: falha no parser `.crypt15`, injeção em exportadores HTML/PDF/JSON, escape de path-jail ou risco de escrita acidental em pasta de evidência):
1. **Não** abra uma Issue pública com payload explorável ou dados reais de terceiros.
2. Utilize *GitHub Security Advisories* (`Security -> Advisories -> Report a vulnerability`) descrevendo o módulo afetado, passos de reprodução com dados sintéticos e impacto estimado.
3. Evidências ou bancos reais jamais devem ser anexados a relatórios de bug; utilize sempre scripts sintéticos derivados de `tests/fixtures/generate_fixtures.py`.
