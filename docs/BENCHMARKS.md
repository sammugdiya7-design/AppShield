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

## Comparative CI Benchmarks (Measured, Run `51502892009`, `ubuntu-latest`, 3 runs)

| Fixture | Orig APK (B) | Prot APK (B) | Delta | Orig Cached Build Median (ms) | Protect Median (ms) | Verify Median (ms) | Verify Exit Codes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `java_sample` | `3,119` | `12,792` | `+9,673 B` (`+310.13%`) | `6,578.33` | `18,531.18` | `280.99` | `[0, 0, 0]` |
| `native_jni` | `322,998` | `139,943` | `-183,055 B` (`-56.67%`) | `7,078.73` | `20,102.37` | `302.02` | `[1, 1, 1]` |

Raw runs:
- `java_sample`: `orig_cached_build_ms=[9171.97, 6578.33, 6549.95]`, `appshield_protect_ms=[18587.46, 18531.18, 17513.35]`, `appshield_verify_ms=[282.59, 280.99, 275.85]`
- `native_jni`: `orig_cached_build_ms=[9156.87, 7078.73, 6811.65]`, `appshield_protect_ms=[20102.37, 19740.29, 20572.05]`, `appshield_verify_ms=[302.02, 296.14, 306.21]`

Note: `java_sample` grows because the System B AES-256-GCM String Vault runtime adds ~9.7 KB to a minimal 3.1 KB fixture. `native_jni` shrinks by 56.67% because native protection applies symbol stripping, `-fvisibility=hidden`, and `-Wl,--exclude-libs,ALL`.

## Measured vs. Unmeasured Metrics

| Metric | Status | Notes |
| --- | --- | --- |
| `sqlite_auth_challenge_roundtrip` | Measured by `scripts/run_benchmarks.py` | Local SQLite WAL `store_challenge` + `consume_challenge` roundtrip in ms. |
| `play_integrity_payload_eval` | Measured by `scripts/run_benchmarks.py` | Pure-Python policy evaluation of a synthetic `tokenPayloadExternal` payload. |
| `key_registry_integrity_check` | Measured by `scripts/run_benchmarks.py` | Registry structural, lineage, and public-only hygiene validation. |
| Protected Android APK/AAB build overhead | `NOT_MEASURED` in v0.5.0 | Requires repeatable baseline vs. protected Gradle build runs on a clean host. |
| On-device cold start / memory overhead | `NOT_MEASURED` in v0.5.0 | Requires a physical ARM64 device or booted KVM emulator running baseline and protected APKs. |

AppShield does not fabricate device or Gradle build benchmark numbers.
