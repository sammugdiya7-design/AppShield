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

## Verified 16 KB Emulator Runtime Metrics (`Native16KCI`, Run `51397024877`)

| Metric | Value | Notes |
| --- | --- | --- |
| Protected APK size | `137 KB` | `zipalign -c -P 16 -v 4` **OK** (`arm64-v8a`: `16384`, `x86_64`: `81920`) |
| Protected AAB size | `117 KB` | Validated by `bundletool 1.17.2` |
| AAB-derived `universal.apk` size | `121 KB` | Legacy AGP `8.2.2` AAB: `x86_64` `65536` (`OK`), `arm64-v8a` `8192` (`BAD`) |
| Cold-start `TotalTime` (APK) | `2000 ms` | `emu64xa16k` API 35 (`PAGE_SIZE=16384`), `WaitTime: 2006 ms` |
| Restart `TotalTime` (APK) | `1543 ms` | After `am force-stop`, `WaitTime: 1598 ms` |
| `TOTAL PSS` / `TOTAL RSS` (APK) | `18856 KB` / `141728 KB` | Measured via `dumpsys meminfo com.appshield.nativefixture` |

## Comparative CI Benchmarks

`.github/workflows/benchmarks.yml` executes 3-iteration original-vs-protected release build comparisons (APK size, cached build duration, `appshield protect` duration, `appshield verify` duration) for `sample_android_gradle_project` (Java) and `native_jni_sample` (Native JNI) on `ubuntu-latest`.

## Measured vs. Unmeasured Metrics

| Metric | Status | Notes |
| --- | --- | --- |
| `sqlite_auth_challenge_roundtrip` | Measured by `scripts/run_benchmarks.py` | Local SQLite WAL `store_challenge` + `consume_challenge` roundtrip in ms. |
| `play_integrity_payload_eval` | Measured by `scripts/run_benchmarks.py` | Pure-Python policy evaluation of a synthetic `tokenPayloadExternal` payload. |
| `key_registry_integrity_check` | Measured by `scripts/run_benchmarks.py` | Registry structural, lineage, and public-only hygiene validation. |
| Protected Android APK/AAB build overhead | `NOT_MEASURED` in v0.5.0 | Requires repeatable baseline vs. protected Gradle build runs on a clean host. |
| On-device cold start / memory overhead | `NOT_MEASURED` in v0.5.0 | Requires a physical ARM64 device or booted KVM emulator running baseline and protected APKs. |

AppShield does not fabricate device or Gradle build benchmark numbers.
