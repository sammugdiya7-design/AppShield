#!/usr/bin/env python3
"""Deterministic Android UI Automator functional assertion runner for AppShield CI."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

_BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")


def _adb(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["adb", *args],
        capture_output=True,
        text=True,
        check=check,
    )


def dump_ui_nodes() -> list[dict[str, str]]:
    """Capture UI hierarchy via uiautomator and return node attribute dicts."""
    _adb(["shell", "uiautomator", "dump", "/sdcard/ui_dump.xml"])
    raw = _adb(["shell", "cat", "/sdcard/ui_dump.xml"]).stdout
    start = raw.find("<?xml")
    if start == -1:
        start = raw.find("<hierarchy")
    if start == -1:
        raise RuntimeError(f"Invalid uiautomator XML output: {raw[:200]!r}")
    root = ET.fromstring(raw[start:])
    return [elem.attrib for elem in root.iter("node")]


def find_node(label: str, *, retries: int = 5, delay: float = 1.5) -> dict[str, str]:
    """Wait for a UI node whose text or content-desc contains `label`."""
    last_texts: list[str] = []
    for _ in range(retries):
        try:
            nodes = dump_ui_nodes()
        except (ET.ParseError, RuntimeError):
            time.sleep(delay)
            continue
        last_texts = [
            f"{n.get('text', '')}|{n.get('content-desc', '')}"
            for n in nodes
            if n.get("text") or n.get("content-desc")
        ]
        for n in nodes:
            if label in n.get("text", "") or label in n.get("content-desc", ""):
                return n
        time.sleep(delay)
    raise AssertionError(
        f"UI node containing {label!r} not found. Visible nodes: {last_texts[:25]}"
    )


def tap_node(label: str) -> None:
    """Locate a UI node by label and tap the center of its bounding rectangle."""
    node = find_node(label)
    m = _BOUNDS_RE.search(node.get("bounds", ""))
    if not m:
        raise AssertionError(f"Node {label!r} missing valid bounds: {node}")
    x1, y1, x2, y2 = (int(m.group(i)) for i in range(1, 5))
    cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
    _adb(["shell", "input", "tap", str(cx), str(cy)])
    print(f"TAPPED '{label}' at ({cx}, {cy}) bounds={node.get('bounds')}")


def launch_and_wait(pkg: str, act: str) -> tuple[str, str]:
    """Launch activity and wait for live PID."""
    _adb(["logcat", "-c"], check=False)
    for attempt in range(1, 3):
        out = _adb(["shell", "am", "start", "-W", "-n", f"{pkg}/{act}"]).stdout
        if "Status: ok" not in out:
            raise AssertionError(f"am start failed: {out}")
        time.sleep(3)
        pid = _adb(["shell", "pidof", pkg], check=False).stdout.strip()
        if pid:
            return pid, out
        print(f"WARN: attempt {attempt} had empty pidof; retrying...", flush=True)
        time.sleep(2)
    raise AssertionError(f"Process {pkg} failed to stay running after launch.")


def run_functional_suite(
    *,
    pkg: str,
    act: str,
    label: str,
    home_text: str,
    asset_text: str,
    bridge_text: str,
) -> None:
    """Execute the full deterministic UI, asset, bridge, navigation, and restart suite."""
    print(f"=== [{label}] Launching {pkg}/{act} ===")
    pid1, start_out = launch_and_wait(pkg, act)
    print(f"{label}_PID1={pid1}")

    total_time = next(
        (ln.strip() for ln in start_out.splitlines() if "TotalTime:" in ln),
        "TotalTime: unknown",
    )
    mem_out = _adb(["shell", "dumpsys", "meminfo", pkg], check=False).stdout
    pss_line = next(
        (
            ln.strip()
            for ln in mem_out.splitlines()
            if "TOTAL PSS:" in ln or "TOTAL:" in ln
        ),
        "TOTAL PSS: unknown",
    )
    page_size = _adb(["shell", "getconf", "PAGE_SIZE"], check=False).stdout.strip()
    print(f"{label}_PAGE_SIZE={page_size}")
    print(f"{label}_{total_time}")
    print(f"{label}_MEM={pss_line}")

    # 1. Initial screen, counter=0, bundled asset, and platform bridge assertions
    find_node(home_text)
    find_node("Counter: 0")
    find_node(asset_text)
    find_node(bridge_text)
    print(f"[{label}] Initial state, asset, and bridge assertions PASSED.")

    # 2. Button interaction -> Counter increments 0 -> 1
    tap_node("Increment Counter")
    find_node("Counter: 1")
    print(f"[{label}] Counter increment 0 -> 1 PASSED.")

    # 3. Navigation to second screen and return
    tap_node("Open Details")
    find_node("Second Screen Ready")
    print(f"[{label}] Second screen navigation PASSED.")
    tap_node("Go Back")
    find_node(home_text)
    print(f"[{label}] Return navigation PASSED.")

    # 4. Force-stop and restart -> clean initial state restored
    _adb(["shell", "am", "force-stop", pkg])
    time.sleep(1)
    pid2, _ = launch_and_wait(pkg, act)
    print(f"{label}_RESTART_PID={pid2}")
    find_node(home_text)
    find_node("Counter: 0")
    print(f"[{label}] Force-stop and restart state PASSED.")

    # 5. Check logcat for fatal app exceptions
    logs = _adb(["logcat", "-d"], check=False).stdout
    fatal = [
        ln
        for ln in logs.splitlines()
        if ("FATAL EXCEPTION" in ln or f"Process: {pkg}" in ln)
        and ("FATAL EXCEPTION" in ln or "AndroidRuntime" in ln)
    ]
    if any("FATAL EXCEPTION" in ln for ln in fatal):
        raise AssertionError("FATAL EXCEPTION detected:\n" + "\n".join(fatal[:15]))
    print(f"[{label}] ALL FUNCTIONAL ASSERTIONS PASSED.")


def main() -> int:
    p = argparse.ArgumentParser(description="Run deterministic UI Automator checks.")
    p.add_argument("--pkg", required=True)
    p.add_argument("--act", required=True)
    p.add_argument("--label", required=True)
    p.add_argument("--home-text", required=True)
    p.add_argument("--asset-text", required=True)
    p.add_argument("--bridge-text", required=True)
    args = p.parse_args()

    try:
        run_functional_suite(
            pkg=args.pkg,
            act=args.act,
            label=args.label,
            home_text=args.home_text,
            asset_text=args.asset_text,
            bridge_text=args.bridge_text,
        )
    except AssertionError as exc:
        safe = str(exc).replace("%", "%25").replace("\r", "").replace("\n", " | ")
        print(f"::error title=UI_ASSERT_ERR::{safe[:900]}")
        print(f"ASSERTION FAILED [{args.label}]: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
