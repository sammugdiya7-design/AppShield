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

## Comparative CI Benchmarks (Measured, Run `52219793221` on `8731742`, `ubuntu-latest`, 3 runs)

| Fixture | Orig APK (B) | Prot APK (B) | Orig AAB (B) | Prot AAB (B) | Orig Clean Build Median (ms) | Orig Cached Build Median (ms) | Protect APK Median (ms) | Verify APK Median (ms) | Orig Cold Start Median (ms) | Prot Cold Start Median (ms) | Orig PSS Median (KB) | Prot PSS Median (KB) | Verify Exit Codes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `java_sample` | `12,792` | `12,792` | `4,515` | `9,428` | `12,868.58` | `7,729.03` | `20,839.44` | `472.67` | `702.0` | `611.0` | `18,840` | `18,959` | `[0,0,0,0,0,0]` |
| `kotlin_sample` | `21,657` | `25,753` | `16,120` | `21,801` | `19,272.32` | `8,544.86` | `26,411.62` | `458.11` | `598.0` | `733.0` | `19,209` | `19,413` | `[0,0,0,0,0,0]` |
| `native_jni_agp87` | `344,828` | `140,028` | `254,547` | `120,025` | `14,395.26` | `7,927.59` | `23,273.87` | `530.07` | `612.0` | `635.0` | `19,481` | `19,594` | `[0,0,0,0,0,0]` |
| `flutter_344` | `43,968,249` | `43,968,245` | `44,261,769` | `44,271,390` | `46,921.96` | `13,835.49` | `71,065.98` | `994.37` | `1,639.0` | `1,736.0` | `58,063` | `60,355` | `[0,0,0,0,0,0]` |
| `react_native_089` | `51,646,805` | `51,646,805` | `37,408,855` | `37,453,200` | `151,772.24` | `18,321.89` | `224,569.48` | `1,485.80` | `775.0` | `600.0` | `43,435` | `45,656` | `[0,0,0,0,0,0]` |

Artifact SHA-256 verification (distinct hashes confirm zero reuse across all 5 apps):
- `java_sample`: orig APK `695d8f5e...7420` vs prot APK `2e3b7d1c...7dbd` (APK Signature Scheme v2/v3 4 KB block alignment absorbs the small DEX delta that appears in `.aab` `4,515 -> 9,428 B`).
- `kotlin_sample`: orig APK `dbd07d06...d3de` vs prot APK `efcb14fd...64aa`.
- `native_jni_agp87`: orig APK `54d6cc36...1329` vs prot APK `e89abae6...92cf`.
- `flutter_344`: orig APK `5d762def...eca7` vs prot APK `0adfe2ac...0e7` (4-byte compressed host entry shift under `zipalign`/R8 while `libapp.so` + `flutter_assets/` are preserved); orig AAB `64ac9b81...78c9` vs prot AAB `158a4321...8746`.
- `react_native_089`: orig APK `4aa60456...0cd1` vs prot APK `75b54755...3e0a` (4 KB APK signing block padding absorbs host metadata delta); orig AAB `13951921...0a5c` vs prot AAB `a7175f25...e5c6`.

## Measured vs. Unmeasured Metrics

| Metric | Status | Notes |
| --- | --- | --- |
| `sqlite_auth_challenge_roundtrip` | Measured by `scripts/run_benchmarks.py` | Local SQLite WAL `store_challenge` + `consume_challenge` roundtrip in ms. |
| `play_integrity_payload_eval` | Measured by `scripts/run_benchmarks.py` | Pure-Python policy evaluation of a synthetic `tokenPayloadExternal` payload. |
| `key_registry_integrity_check` | Measured by `scripts/run_benchmarks.py` | Registry structural, lineage, and public-only hygiene validation. |
| Protected Android APK/AAB build overhead | Measured in CI (`Run 51971440306`) | 3-run comparative Gradle/protect/verify timings across 5 apps on `ubuntu-latest`. |
| On-device cold start / memory overhead | Measured on `x86_64` API 34 & 16 KB API 35 emulators | `emu64xa16k` & API 34 KVM `TotalTime` and `TOTAL PSS`/`RSS`; physical ARM64 hardware remains unmeasured. |

AppShield does not fabricate device or Gradle build benchmark numbers.
