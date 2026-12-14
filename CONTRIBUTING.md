# Contributing to AppShield

Thank you for your interest in contributing to AppShield.

## Development Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Core Engineering Rules

1. **Offline-First & Zero Telemetry**: Never add automatic network calls, telemetry, or hidden dependency downloads.
2. **No Secrets in Repository**: Never commit `.jks`, `.keystore`, private ECDSA `.b64`/`.pem` keys, `.env` files, or production credentials.
3. **Preserve Fixtures**: Treat `tests/fixtures/` as read-only unless explicitly adding a new isolated test fixture.
4. **Honest Verification Semantics**: Never downgrade or bypass failing security checks, and never claim runtime verification from static DEX/ELF checks alone.

## Quality Gates

All changes must pass before review:

```bash
ruff format --check appshield tests
ruff check .
mypy appshield tests
bandit -c pyproject.toml -r appshield
pytest --cov=appshield -q
```
