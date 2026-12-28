## Summary
Describe what this PR changes and why.

## Related Issue / Finding
Reference any issue or finding ID.

## Contribution Checklist
- [ ] Offline-first & zero-telemetry invariants preserved (no hidden network calls).
- [ ] No secrets, keystores, private keys, or `.env` files added.
- [ ] `tests/fixtures/` preserved (or new isolated fixture added).
- [ ] Verification semantics remain honest (no weakened checks or fake runtime claims).
- [ ] Tests classified with `@pytest.mark.unit`, `jvm`, `android_build`, or `android_runtime`.
- [ ] All local quality gates pass:
  - `uv run ruff format --check appshield tests`
  - `uv run ruff check .`
  - `uv run mypy appshield tests`
  - `uv run bandit -c pyproject.toml -r appshield`
  - `uv run pytest --cov=appshield -q`
