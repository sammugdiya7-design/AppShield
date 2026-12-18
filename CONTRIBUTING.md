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

## Test Tiers

Tests are categorized using pytest markers in `pyproject.toml`:

- `unit`: Pure Python unit tests (no JDK, Gradle, or Android SDK required): `pytest -m unit`
- `jvm`: JVM-dependent integration tests (require OpenJDK 17+ `java`/`javac`): `pytest -m jvm`
- `android_build`: Android Gradle/AGP build integration tests (require `ANDROID_HOME` and cached dependencies): `pytest -m android_build`
- `android_runtime`: Emulator/device runtime tests (require booted AVD/`adb`): `pytest -m android_runtime`

## Quality Gates

All changes must pass before review:

```bash
ruff format --check appshield tests
ruff check .
mypy appshield tests
bandit -c pyproject.toml -r appshield
pytest --cov=appshield -q
```
