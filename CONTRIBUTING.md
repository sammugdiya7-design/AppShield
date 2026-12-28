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

- `unit`: Pure Python unit tests (no JDK, Gradle, or Android SDK required): `uv run pytest -m unit -q`
- `jvm`: JVM-dependent integration tests (require OpenJDK 17+ `java`/`javac`): `uv run pytest -m jvm -q`
- `unit or jvm`: Standard CI suite (no Android SDK/emulator required): `uv run pytest -m "unit or jvm" -q`
- `android_build`: Android Gradle/AGP build integration tests (require `ANDROID_HOME` and cached dependencies): `uv run pytest -m android_build -q`
- `android_runtime`: Emulator/device runtime tests (require booted AVD/`adb`): `uv run pytest -m android_runtime -q`

Note: Currently `pytest` collects `528` `unit` and `44` `jvm` tests; live Android build and emulator/device runtime validation is executed through dedicated CI scripts (`scripts/ci_*`, `scripts/ci_benchmark_runner.py`, and `.github/workflows/`).

## Quality Gates

All changes must pass before review:

```bash
ruff format --check appshield tests
ruff check .
mypy appshield tests
bandit -c pyproject.toml -r appshield
pytest --cov=appshield -q
```
