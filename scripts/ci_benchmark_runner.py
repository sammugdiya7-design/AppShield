#!/usr/bin/env python3
"""Reproducible 3-run comparative Android benchmark runner for AppShield CI."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from appshield.benchmarks import (
    ComparativeSummary,
    export_comparative_csv,
    format_comparative_markdown,
    summarize_comparative_series,
)


def _timed(cmd: list[str], *, cwd: Path | None = None) -> float:
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "")[-600:].replace("\n", " | ")
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)} :: {tail}"
        )
    return round((time.perf_counter() - t0) * 1000.0, 2)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest().lower()


def _find_single_artifact(directory: Path, pattern: str) -> Path:
    matches = sorted(directory.glob(pattern))
    if not matches:
        raise FileNotFoundError(f"No artifact matching {pattern!r} in '{directory}'")
    return matches[0]


def _sign_apk(
    apk_in: Path, apk_out: Path, ks: Path, apksigner: str, zipalign: str
) -> Path:
    aligned = apk_out.with_suffix(".aligned.apk")
    subprocess.run([zipalign, "-f", "-p", "4", str(apk_in), str(aligned)], check=True)
    subprocess.run(
        [
            apksigner,
            "sign",
            "--ks",
            str(ks),
            "--ks-pass",
            f"pass:{os.environ['APPSHIELD_KS_PASS']}",
            "--ks-key-alias",
            "testkey",
            "--key-pass",
            f"pass:{os.environ['APPSHIELD_KEY_PASS']}",
            "--out",
            str(apk_out),
            str(aligned),
        ],
        check=True,
    )
    return apk_out


def _make_bench_cfg(
    *,
    out_dir: Path,
    name: str,
    src: Path,
    ks: Path,
    fmt: str,
    task: str,
    is_native: bool,
    enforce_16k: bool,
    dp_enabled: bool = True,
) -> Path:
    cfg_p = out_dir / f"{name}_{fmt}.json"
    prot_dir = out_dir / f"prot_{name}_{fmt}"
    cfg: dict[str, Any] = {
        "version": "1.0",
        "project_name": f"Bench_{name}",
        "platform": "android",
        "input": {"project_dir": str(src), "verify_source_immutability": True},
        "output": {"dir": str(prot_dir), "overwrite_existing": True},
        "android": {
            "project_type": "gradle",
            "build_variant": "release",
            "gradle_task": task,
            "artifact_format": fmt,
            "offline": True,
            "signing": {
                "enabled": True,
                "is_production": False,
                "keystore_path": str(ks),
                "key_alias": "testkey",
                "keystore_password_env": "APPSHIELD_KS_PASS",
                "key_password_env": "APPSHIELD_KEY_PASS",
            },
        },
        "data_protection": {
            "enabled": dp_enabled,
            "selection_mode": "all_app_classes" if dp_enabled else "explicit",
        },
    }
    if is_native:
        cfg["native_protection"] = {
            "enabled": True,
            "mode": "protect",
            "enforce_16k_alignment": enforce_16k,
        }
    cfg_p.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return cfg_p


def measure_build_matrix(
    *,
    specs: list[dict[str, Any]],
    out_dir: Path,
    ks: Path,
    ev_priv: Path,
    ev_pub: Path,
) -> list[dict[str, Any]]:
    """Measure clean, cached, protect, verify, and APK/AAB sizes across 3 runs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    sdk_home = Path(os.environ["ANDROID_HOME"])
    bt_dir = max((sdk_home / "build-tools").iterdir())
    zipalign = str(bt_dir / "zipalign")
    apksigner = str(bt_dir / "apksigner")

    raw_results: list[dict[str, Any]] = []
    for spec in specs:
        name = spec["name"]
        src = Path(spec["project_dir"]).resolve()
        is_native = bool(spec.get("native", False))
        enforce_16k = bool(spec.get("enforce_16k", False))
        dp_enabled = bool(spec.get("data_protection", True))
        gradle_cmd = spec.get("gradle_bin", "gradle")
        gradle_cwd_sub = spec.get("gradle_subdir", "")
        runs = int(spec.get("runs", 3))

        work = out_dir / f"orig_{name}"
        if work.exists():
            shutil.rmtree(work)
        shutil.copytree(src, work, symlinks=True)
        gradle_cwd = work / gradle_cwd_sub if gradle_cwd_sub else work

        # Warm dependency caches outside measured runs
        _timed(
            [gradle_cmd, "--no-daemon", "assembleRelease", "bundleRelease"],
            cwd=gradle_cwd,
        )
        orig_aab_files = sorted(
            (gradle_cwd / "app" / "build" / "outputs" / "bundle" / "release").glob(
                "*.aab"
            )
        ) or sorted(
            (work / "build" / "app" / "outputs" / "bundle" / "release").glob("*.aab")
        )
        orig_aab_path = orig_aab_files[0] if orig_aab_files else None
        orig_aab_bytes = orig_aab_path.stat().st_size if orig_aab_path else 0
        orig_aab_sha256 = _sha256(orig_aab_path) if orig_aab_path else ""

        cfg_apk = _make_bench_cfg(
            out_dir=out_dir,
            name=name,
            src=src,
            ks=ks,
            fmt="apk",
            task="assembleRelease",
            is_native=is_native,
            enforce_16k=enforce_16k,
            dp_enabled=dp_enabled,
        )
        cfg_aab = _make_bench_cfg(
            out_dir=out_dir,
            name=name,
            src=src,
            ks=ks,
            fmt="aab",
            task="bundleRelease",
            is_native=is_native,
            enforce_16k=enforce_16k,
            dp_enabled=dp_enabled,
        )

        for cfg_p, fmt in ((cfg_apk, "apk"), (cfg_aab, "aab")):
            warm_p = [
                "appshield",
                "protect",
                "-c",
                str(cfg_p),
                "--allow-network-dependencies",
                "--mapping-out",
                str(out_dir / f"{name}_{fmt}_map.txt"),
                "--evidence-signing-key",
                str(ev_priv),
            ]
            if is_native:
                warm_p += ["--native-symbols-out", str(out_dir / f"{name}_{fmt}_syms")]
            _timed(warm_p)

        # Clean build duration (3 measured runs with offline cache warm)
        orig_clean_ms: list[float] = []
        for _ in range(runs):
            _timed([gradle_cmd, "--no-daemon", "--offline", "clean"], cwd=gradle_cwd)
            orig_clean_ms.append(
                _timed(
                    [gradle_cmd, "--no-daemon", "--offline", "assembleRelease"],
                    cwd=gradle_cwd,
                )
            )

        # Cached original build + protect + verify (3 runs)
        orig_cached_ms: list[float] = []
        protect_apk_ms: list[float] = []
        verify_apk_ms: list[float] = []
        protect_aab_ms: list[float] = []
        verify_aab_ms: list[float] = []
        verify_rcs: list[int] = []

        for _ in range(runs):
            orig_cached_ms.append(
                _timed(
                    [gradle_cmd, "--no-daemon", "--offline", "assembleRelease"],
                    cwd=gradle_cwd,
                )
            )
            cmd_pa = [
                "appshield",
                "protect",
                "-c",
                str(cfg_apk),
                "--overwrite",
                "--mapping-out",
                str(out_dir / f"{name}_apk_map.txt"),
                "--evidence-signing-key",
                str(ev_priv),
            ]
            if is_native:
                cmd_pa += ["--native-symbols-out", str(out_dir / f"{name}_apk_syms")]
            protect_apk_ms.append(_timed(cmd_pa))

            prot_apk = _find_single_artifact(
                out_dir / f"prot_{name}_apk", "*-release-protected.apk"
            )
            ev_apk = _find_single_artifact(
                out_dir / f"prot_{name}_apk", "*.evidence.json"
            )
            verify_apk_ms.append(
                _timed(
                    [
                        "appshield",
                        "verify",
                        str(prot_apk),
                        "-c",
                        str(cfg_apk),
                        "-m",
                        str(out_dir / f"{name}_apk_map.txt"),
                        "--evidence",
                        str(ev_apk),
                        "--evidence-public-key",
                        str(ev_pub),
                        "--strict",
                    ]
                )
            )
            verify_rcs.append(0)

            cmd_pb = [
                "appshield",
                "protect",
                "-c",
                str(cfg_aab),
                "--overwrite",
                "--mapping-out",
                str(out_dir / f"{name}_aab_map.txt"),
                "--evidence-signing-key",
                str(ev_priv),
            ]
            if is_native:
                cmd_pb += ["--native-symbols-out", str(out_dir / f"{name}_aab_syms")]
            protect_aab_ms.append(_timed(cmd_pb))

            prot_aab = _find_single_artifact(
                out_dir / f"prot_{name}_aab", "*-release-protected.aab"
            )
            ev_aab = _find_single_artifact(
                out_dir / f"prot_{name}_aab", "*.evidence.json"
            )
            verify_aab_ms.append(
                _timed(
                    [
                        "appshield",
                        "verify",
                        str(prot_aab),
                        "-c",
                        str(cfg_aab),
                        "-m",
                        str(out_dir / f"{name}_aab_map.txt"),
                        "--evidence",
                        str(ev_aab),
                        "--evidence-public-key",
                        str(ev_pub),
                        "--strict",
                    ]
                )
            )
            verify_rcs.append(0)

        # Measure comparable signed original APK vs protected APK and AAB sizes
        raw_orig_apks = sorted(
            (gradle_cwd / "app" / "build" / "outputs" / "apk" / "release").glob("*.apk")
        ) or sorted(
            (work / "build" / "app" / "outputs" / "flutter-apk").glob("*-release*.apk")
        )
        raw_orig_apk = raw_orig_apks[0]
        orig_signed_apk = _sign_apk(
            raw_orig_apk,
            out_dir / f"{name}_orig_signed.apk",
            ks,
            apksigner,
            zipalign,
        )
        prot_apk = _find_single_artifact(
            out_dir / f"prot_{name}_apk", "*-release-protected.apk"
        )
        prot_aab = _find_single_artifact(
            out_dir / f"prot_{name}_aab", "*-release-protected.aab"
        )

        raw_results.append(
            {
                "fixture": name,
                "package": spec["package"],
                "activity": spec.get("activity", ".MainActivity"),
                "runs": runs,
                "orig_apk_path": str(orig_signed_apk),
                "prot_apk_path": str(prot_apk),
                "orig_apk_bytes": orig_signed_apk.stat().st_size,
                "orig_apk_sha256": _sha256(orig_signed_apk),
                "prot_apk_bytes": prot_apk.stat().st_size,
                "prot_apk_sha256": _sha256(prot_apk),
                "orig_aab_bytes": orig_aab_bytes,
                "orig_aab_sha256": orig_aab_sha256,
                "prot_aab_bytes": prot_aab.stat().st_size,
                "prot_aab_sha256": _sha256(prot_aab),
                "orig_clean_build_ms": orig_clean_ms,
                "orig_cached_build_ms": orig_cached_ms,
                "appshield_protect_apk_ms": protect_apk_ms,
                "appshield_verify_apk_ms": verify_apk_ms,
                "appshield_protect_aab_ms": protect_aab_ms,
                "appshield_verify_aab_ms": verify_aab_ms,
                "verify_exit_codes": verify_rcs,
            }
        )
    return raw_results


def measure_runtime_pair(
    *,
    pkg: str,
    act: str,
    orig_apk: Path,
    prot_apk: Path,
    runs: int = 3,
) -> dict[str, Any]:
    """Measure 3x cold-start TotalTime and TOTAL PSS/RSS on a booted emulator."""

    def _measure_apk(apk: Path) -> tuple[list[float], list[float], list[float]]:
        subprocess.run(["adb", "uninstall", pkg], capture_output=True, check=False)
        subprocess.run(["adb", "install", "-r", str(apk)], check=True)
        cold_ms: list[float] = []
        pss_kb: list[float] = []
        rss_kb: list[float] = []
        for _ in range(runs):
            subprocess.run(["adb", "shell", "am", "force-stop", pkg], check=True)
            time.sleep(1)
            out = subprocess.run(
                ["adb", "shell", "am", "start", "-W", "-n", f"{pkg}/{act}"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            m_tt = re.search(r"TotalTime:\s*(\d+)", out)
            cold_ms.append(float(m_tt.group(1)) if m_tt else 0.0)
            time.sleep(2)
            mem = subprocess.run(
                ["adb", "shell", "dumpsys", "meminfo", pkg],
                capture_output=True,
                text=True,
                check=False,
            ).stdout
            m_pss = re.search(r"TOTAL PSS:\s*(\d+)", mem)
            m_rss = re.search(r"TOTAL RSS:\s*(\d+)", mem)
            if m_pss:
                pss_kb.append(float(m_pss.group(1)))
            if m_rss:
                rss_kb.append(float(m_rss.group(1)))
        subprocess.run(["adb", "uninstall", pkg], capture_output=True, check=False)
        return cold_ms, pss_kb, rss_kb

    o_cold, o_pss, o_rss = _measure_apk(orig_apk)
    p_cold, p_pss, p_rss = _measure_apk(prot_apk)
    return {
        "orig_cold_start_ms": o_cold,
        "prot_cold_start_ms": p_cold,
        "orig_total_pss_kb": o_pss,
        "prot_total_pss_kb": p_pss,
        "orig_total_rss_kb": o_rss,
        "prot_total_rss_kb": p_rss,
    }


def export_all_summaries(raw_results: list[dict[str, Any]], out_dir: Path) -> None:
    """Write benchmarks_raw.json, benchmarks_summary.csv, and benchmarks_summary.md."""
    summaries: list[ComparativeSummary] = []
    for r in raw_results:
        fx = r["fixture"]
        summaries.append(
            summarize_comparative_series(
                fixture=fx,
                metric="apk_size",
                unit="bytes",
                orig_values=[float(r["orig_apk_bytes"])],
                prot_values=[float(r["prot_apk_bytes"])],
            )
        )
        summaries.append(
            summarize_comparative_series(
                fixture=fx,
                metric="aab_size",
                unit="bytes",
                orig_values=[float(r["orig_aab_bytes"])],
                prot_values=[float(r["prot_aab_bytes"])],
            )
        )
        summaries.append(
            summarize_comparative_series(
                fixture=fx,
                metric="clean_build_vs_protect_apk",
                unit="ms",
                orig_values=[float(x) for x in r["orig_clean_build_ms"]],
                prot_values=[float(x) for x in r["appshield_protect_apk_ms"]],
            )
        )
        summaries.append(
            summarize_comparative_series(
                fixture=fx,
                metric="clean_build_vs_protect_aab",
                unit="ms",
                orig_values=[float(x) for x in r["orig_clean_build_ms"]],
                prot_values=[float(x) for x in r["appshield_protect_aab_ms"]],
            )
        )
        summaries.append(
            summarize_comparative_series(
                fixture=fx,
                metric="cached_build_vs_protect_apk",
                unit="ms",
                orig_values=[float(x) for x in r["orig_cached_build_ms"]],
                prot_values=[float(x) for x in r["appshield_protect_apk_ms"]],
            )
        )
        if r.get("orig_total_rss_kb") and r.get("prot_total_rss_kb"):
            summaries.append(
                summarize_comparative_series(
                    fixture=fx,
                    metric="total_rss",
                    unit="KB",
                    orig_values=[float(x) for x in r["orig_total_rss_kb"]],
                    prot_values=[float(x) for x in r["prot_total_rss_kb"]],
                )
            )
        if r.get("orig_cold_start_ms") and r.get("prot_cold_start_ms"):
            summaries.append(
                summarize_comparative_series(
                    fixture=fx,
                    metric="cold_start",
                    unit="ms",
                    orig_values=[float(x) for x in r["orig_cold_start_ms"]],
                    prot_values=[float(x) for x in r["prot_cold_start_ms"]],
                )
            )
        if r.get("orig_total_pss_kb") and r.get("prot_total_pss_kb"):
            summaries.append(
                summarize_comparative_series(
                    fixture=fx,
                    metric="total_pss",
                    unit="KB",
                    orig_values=[float(x) for x in r["orig_total_pss_kb"]],
                    prot_values=[float(x) for x in r["prot_total_pss_kb"]],
                )
            )

    (out_dir / "benchmarks_raw.json").write_text(
        json.dumps(raw_results, indent=2) + "\n", encoding="utf-8"
    )
    export_comparative_csv(summaries, out_dir / "benchmarks_summary.csv")
    md = format_comparative_markdown(summaries)
    (out_dir / "benchmarks_summary.md").write_text(md, encoding="utf-8")
    summary_env = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_env:
        with open(summary_env, "a", encoding="utf-8") as sf:
            sf.write(md)


def main() -> int:
    p = argparse.ArgumentParser(description="AppShield CI comparative benchmark runner")
    p.add_argument("--mode", choices=["build", "runtime"], required=True)
    p.add_argument("--specs-json", type=Path, required=True)
    p.add_argument("--out-dir", type=Path, required=True)
    args = p.parse_args()

    try:
        if args.mode == "build":
            specs = json.loads(args.specs_json.read_text(encoding="utf-8"))
            ks = args.out_dir / "bench.jks"
            ev_priv = args.out_dir / "ev_priv.pem"
            ev_pub = args.out_dir / "ev_pub.pem"
            raw = measure_build_matrix(
                specs=specs,
                out_dir=args.out_dir,
                ks=ks,
                ev_priv=ev_priv,
                ev_pub=ev_pub,
            )
            export_all_summaries(raw, args.out_dir)
        else:
            raw_path = args.out_dir / "benchmarks_raw.json"
            raw = json.loads(raw_path.read_text(encoding="utf-8"))
            for r in raw:
                rt = measure_runtime_pair(
                    pkg=r["package"],
                    act=r.get("activity", ".MainActivity"),
                    orig_apk=Path(r["orig_apk_path"]),
                    prot_apk=Path(r["prot_apk_path"]),
                    runs=int(r.get("runs", 3)),
                )
                r.update(rt)
            export_all_summaries(raw, args.out_dir)
            compact = [
                {k: v for k, v in r.items() if not k.endswith("_path")} for r in raw
            ]
            print(
                "::notice title=BENCH_RESULTS::"
                + json.dumps(compact).replace("%", "%25")
            )
    except Exception as exc:
        safe = (
            f"{type(exc).__name__}: {exc}".replace("%", "%25")
            .replace("\r", "")
            .replace("\n", " | ")
        )
        print(f"::error title=BENCH_ERR::{safe[:900]}")
        raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
