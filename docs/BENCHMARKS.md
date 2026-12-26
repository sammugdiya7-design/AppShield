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

## Comparative CI Benchmarks (Measured, Run `51940548489`, `ubuntu-latest`, 3 runs)

| Fixture | Orig APK (B) | Prot APK (B) | Orig AAB (B) | Prot AAB (B) | Orig Cached Build Median (ms) | Protect APK Median (ms) | Verify APK Median (ms) | Orig Cold Start Median (ms) | Prot Cold Start Median (ms) | Orig PSS Median (KB) | Prot PSS Median (KB) | Verify Exit Codes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `java_sample` | `12,792` | `12,792` | `4,515` | `9,424` | `9,464.07` | `25,416.30` | `550.57` | `908.0` | `707.0` | `18,784` | `18,942` | `[0,0,0,0,0,0]` |
| `kotlin_sample` | `21,657` | `25,753` | `16,120` | `21,803` | `10,350.11` | `31,694.17` | `543.87` | `821.0` | `736.0` | `19,212` | `19,417` | `[0,0,0,0,0,0]` |
| `native_jni_agp87` | `344,828` | `140,028` | `254,547` | `120,020` | `10,133.17` | `28,427.36` | `608.99` | `872.0` | `816.0` | `19,454` | `19,522` | `[0,0,0,0,0,0]` |
| `flutter_344` | `43,968,249` | `43,968,245` | `NOT_CAPTURED` | `44,271,384` | `14,462.78` | `75,171.15` | `1,015.25` | `1,847.0` | `1,723.0` | `58,067` | `61,737` | `[0,0,0,0,0,0]` |

Clean build durations (single post-warmup run): `java_sample` `14,690.32 ms`, `kotlin_sample` `22,612.25 ms`, `native_jni_agp87` `18,062.74 ms`, `flutter_344` `48,346.79 ms`.
Note: In run `51940548489`, `Benchmarks — React Native Android` completed Step 7 (build/verify measurements) in ~38 minutes and hit the 40-minute job timeout during Step 8; `timeout-minutes` has been raised to `60`. Small cold-start differences across 3 emulator runs reflect emulator scheduling variance, not a general runtime speedup claim.

## Measured vs. Unmeasured Metrics

| Metric | Status | Notes |
| --- | --- | --- |
| `sqlite_auth_challenge_roundtrip` | Measured by `scripts/run_benchmarks.py` | Local SQLite WAL `store_challenge` + `consume_challenge` roundtrip in ms. |
| `play_integrity_payload_eval` | Measured by `scripts/run_benchmarks.py` | Pure-Python policy evaluation of a synthetic `tokenPayloadExternal` payload. |
| `key_registry_integrity_check` | Measured by `scripts/run_benchmarks.py` | Registry structural, lineage, and public-only hygiene validation. |
| Protected Android APK/AAB build overhead | `NOT_MEASURED` in v0.5.0 | Requires repeatable baseline vs. protected Gradle build runs on a clean host. |
| On-device cold start / memory overhead | `NOT_MEASURED` in v0.5.0 | Requires a physical ARM64 device or booted KVM emulator running baseline and protected APKs. |

AppShield does not fabricate device or Gradle build benchmark numbers.
