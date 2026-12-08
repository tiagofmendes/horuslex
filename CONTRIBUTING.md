# Guia de Contribuição (`CONTRIBUTING.md`)

Obrigado pelo interesse em contribuir com o **HorusLex** (*Forensic WhatsApp Analyzer*)!

## Regras Obrigatórias do Projeto

1. **Zero Dados Reais no Git**: nunca envie bancos `msgstore.db` / `wa.db` reais, backups `.crypt*`, chaves de recuperação, números de telefone reais, nomes pessoais de casos ou caminhos locais privados. Todo teste deve utilizar exclusivamente fixtures sintéticos gerados por `tests/fixtures/generate_fixtures.py` ou `examples/generate_demo_case.py`.
2. **Não-Contaminação da Evidência**: qualquer código que leia bancos SQLite ou pastas `Media/` deve operar estritamente em modo somente-leitura (`file:...?mode=ro&immutable=1` + `PRAGMA query_only = ON`), sem gravar arquivos na pasta de evidências.
3. **Execução Offline (ASR & Exportadores)**: recursos de transcrição e geração de PDF/HTML/Laudos não podem enviar dados ou mídias para APIs externas na nuvem.

---

## Fluxo Local de Desenvolvimento & Testes

### Backend Forense (`backend/` + `tests/backend/`)
```bash
python -m venv backend/.venv
# Windows: backend\.venv\Scripts\activate  |  Linux/macOS: source backend/.venv/bin/activate
pip install -r backend/requirements.txt

# Gerar fixtures sintéticos e executar a suíte de testes
python tests/fixtures/generate_fixtures.py
pytest tests/backend/test_backend.py -v
```

### Frontend Web (`web/`)
```bash
npm --prefix web install
npm --prefix web run dev     # Desenvolvimento local com dataset demonstrativo
npm --prefix web run build   # Build de produção em web/dist/
```

### Validação do Container Docker
```bash
docker compose build
```
