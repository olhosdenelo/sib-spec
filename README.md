# SIB Spec — Contrato Executável e Cliente Único

Pacote portátil (Python 3 padrão, zero dependências externas) que define o contrato oficial de acesso à API do SIB (`sib.inas.gov.mz`) para scripts e agentes de IA.

## Ficheiros

- `sib-spec.json` — contrato único: perfis (`auditor`, `operator`, `supervisor`), rotas permitidas e proibidas, 12 operações canónicas, máquinas de estados (ciclo e beneficiário), regras de domínio (`R0`–`R4`, `C0`), `rate_limit` e regras de diário (`L-002`/`L-004`).
- `validador_sib_spec.py` — motor de validação (`SibSpecGate`) que bloqueia pedidos fora do contrato.
- `sib_client.py` — cliente HTTP único (`SibClient`) que valida o perfil real no login, impõe 1 perfil por processo, gere o diário idempotente nas escritas e faz retry controlado em HTTP 429 apenas para leituras.
- `test_sib_client.py` — suite de testes offline (Windows, Linux e macOS).
- `.env.example` — modelo de configuração local (sem credenciais).

## Como configurar em qualquer computador

1. Copiar `.env.example` para `.env` e preencher com a conta do utilizador (o ficheiro `.env` nunca entra no Git).
2. Confirmar que o ambiente funciona sem tocar no SIB real:

```bash
python -m unittest discover -s . -p "test_*.py" -v
```

3. Ver resumo do contrato carregado:

```bash
python validador_sib_spec.py --summary
```

## Exemplo de uso em Python

```python
from sib_client import SibClient

client = SibClient.from_env(env_file=".env")
ciclo = client.auditar_ciclo(193)
```

## Regras para agentes e novas funcionalidades

1. Nenhum script novo deve chamar `sib.inas.gov.mz` directamente fora de `sib_client.py`.
2. Cada processo corre com um único perfil (`auditor`, `operator` ou `supervisor`). Quando uma tarefa precisar de operador e supervisor, corre em dois comandos separados.
3. Escritas exigem `confirmed=True` e `SIB_JOURNAL_DIR` numa pasta persistente (nunca em `tmp` ou `temp`).
4. Para adicionar uma funcionalidade nova do SIB (por exemplo, um novo filtro de relatório):
   - actualizar primeiro `sib-spec.json`
   - adicionar o método em `sib_client.py`
   - adicionar pelo menos um teste em `test_sib_client.py`
