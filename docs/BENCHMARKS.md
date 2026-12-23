# AppShield Benchmarks

`appshield.benchmarks` and `scripts/run_benchmarks.py` provide reproducible host-side microbenchmark measurement and JSON/Markdown reporting.

## Running Local Microbenchmarks

```bash
uv run python scripts/run_benchmarks.py --iterations 25 --out dist/benchmarks.json
```

## Host-Side Microbenchmarks (Measured in v0.5.0)

| Benchmark | Count | Min | Median | Max | Unit | Status |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `key_registry_integrity_check` | 25 | 0.0080 | 0.0114 | 0.0168 | ms | MEASURED |
| `play_integrity_payload_eval` | 25 | 0.0419 | 0.0660 | 0.0914 | ms | MEASURED |
| `sqlite_auth_challenge_roundtrip` | 25 | 7.3305 | 7.8701 | 10.3108 | ms | MEASURED |

## Measured vs. Unmeasured Metrics

| Metric | Status | Notes |
| --- | --- | --- |
| `sqlite_auth_challenge_roundtrip` | Measured by `scripts/run_benchmarks.py` | Local SQLite WAL `store_challenge` + `consume_challenge` roundtrip in ms. |
| `play_integrity_payload_eval` | Measured by `scripts/run_benchmarks.py` | Pure-Python policy evaluation of a synthetic `tokenPayloadExternal` payload. |
| `key_registry_integrity_check` | Measured by `scripts/run_benchmarks.py` | Registry structural, lineage, and public-only hygiene validation. |
| Protected Android APK/AAB build overhead | `NOT_MEASURED` in v0.5.0 | Requires repeatable baseline vs. protected Gradle build runs on a clean host. |
| On-device cold start / memory overhead | `NOT_MEASURED` in v0.5.0 | Requires a physical ARM64 device or booted KVM emulator running baseline and protected APKs. |

AppShield does not fabricate device or Gradle build benchmark numbers.
