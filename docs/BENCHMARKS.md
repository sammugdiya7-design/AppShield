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

## Comparative CI Benchmarks (Measured, Run `51971440306` on `d94b463`, `ubuntu-latest`, 3 runs)

| Fixture | Orig APK (B) | Prot APK (B) | Orig AAB (B) | Prot AAB (B) | Orig Clean Build (ms) | Orig Cached Build Median (ms) | Protect APK Median (ms) | Verify APK Median (ms) | Orig Cold Start Median (ms) | Prot Cold Start Median (ms) | Orig PSS Median (KB) | Prot PSS Median (KB) | Verify Exit Codes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `java_sample` | `12,792` | `12,792` | `4,515` | `9,420` | `11,678.45` | `7,025.96` | `19,084.16` | `432.54` | `689.0` | `602.0` | `18,919` | `19,028` | `[0,0,0,0,0,0]` |
| `kotlin_sample` | `21,657` | `25,753` | `16,120` | `21,804` | `17,745.78` | `7,966.73` | `25,142.55` | `448.09` | `634.0` | `617.0` | `19,206` | `19,496` | `[0,0,0,0,0,0]` |
| `native_jni_agp87` | `344,828` | `140,028` | `254,547` | `120,020` | `13,768.22` | `7,620.16` | `22,314.85` | `470.12` | `625.0` | `611.0` | `19,618` | `19,685` | `[0,0,0,0,0,0]` |
| `flutter_344` | `43,968,249` | `43,968,245` | `44,261,767` | `44,271,384` | `28,631.38` | `8,380.83` | `43,941.68` | `590.31` | `1,153.0` | `1,076.0` | `57,968` | `61,455` | `[0,0,0,0,0,0]` |
| `react_native_089` | `51,646,805` | `51,646,805` | `37,408,852` | `37,453,205` | `104,849.12` | `12,690.84` | `144,602.44` | `1,007.71` | `692.0` | `530.0` | `43,601` | `45,685` | `[0,0,0,0,0,0]` |

Artifact SHA-256 verification (distinct hashes confirm zero reuse across all 5 apps):
- `java_sample`: orig APK `71b2c816...c2c7` vs prot APK `2e3414b4...0e15` (APK Signature Scheme v2/v3 4 KB block alignment absorbs the small DEX delta that appears in `.aab` `4,515 -> 9,420 B`).
- `kotlin_sample`: orig APK `0d323b04...4025` vs prot APK `01398524...fb32`.
- `native_jni_agp87`: orig APK `c9522e89...b39b` vs prot APK `f7bdca83...f70a`.
- `flutter_344`: orig APK `7fbaeedd...b0c8` vs prot APK `f15a19dc...70ce` (4-byte compressed host entry shift under `zipalign`/R8 while `libapp.so` + `flutter_assets/` are preserved); orig AAB `6efefbb3...2edb` vs prot AAB `5e23562d...bf53`.
- `react_native_089`: orig APK `edb0b92b...366f` vs prot APK `41beb425...06cd` (4 KB APK signing block padding absorbs host metadata delta); orig AAB `201b7030...94e4` vs prot AAB `91ac3efa...7541`.

## Measured vs. Unmeasured Metrics

| Metric | Status | Notes |
| --- | --- | --- |
| `sqlite_auth_challenge_roundtrip` | Measured by `scripts/run_benchmarks.py` | Local SQLite WAL `store_challenge` + `consume_challenge` roundtrip in ms. |
| `play_integrity_payload_eval` | Measured by `scripts/run_benchmarks.py` | Pure-Python policy evaluation of a synthetic `tokenPayloadExternal` payload. |
| `key_registry_integrity_check` | Measured by `scripts/run_benchmarks.py` | Registry structural, lineage, and public-only hygiene validation. |
| Protected Android APK/AAB build overhead | Measured in CI (`Run 51971440306`) | 3-run comparative Gradle/protect/verify timings across 5 apps on `ubuntu-latest`. |
| On-device cold start / memory overhead | Measured on `x86_64` API 34 & 16 KB API 35 emulators | `emu64xa16k` & API 34 KVM `TotalTime` and `TOTAL PSS`/`RSS`; physical ARM64 hardware remains unmeasured. |

AppShield does not fabricate device or Gradle build benchmark numbers.
