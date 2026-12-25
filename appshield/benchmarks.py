"""Reproducible benchmark aggregation and microbenchmark helpers for AppShield."""

from __future__ import annotations

import csv
import json
import statistics
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from appshield.auth_store import SQLiteAuthStore
from appshield.key_lifecycle import (
    KeyMetadata,
    KeyRegistry,
    validate_key_registry_integrity,
)
from appshield.play_integrity import evaluate_play_integrity_payload


@dataclass(frozen=True)
class BenchmarkSample:
    """Single timing measurement."""

    name: str
    value: float
    unit: str = "ms"


@dataclass(frozen=True)
class BenchmarkSummary:
    """Aggregated statistics across repeated benchmark runs."""

    name: str
    unit: str
    count: int
    min_value: float
    median_value: float
    max_value: float
    status: str = "MEASURED"


def aggregate_benchmark_runs(samples: list[BenchmarkSample]) -> list[BenchmarkSummary]:
    """Group samples by (name, unit) and compute min/median/max deterministically."""
    grouped: dict[tuple[str, str], list[float]] = {}
    for s in samples:
        grouped.setdefault((s.name, s.unit), []).append(float(s.value))

    summaries: list[BenchmarkSummary] = []
    for (name, unit), values in sorted(grouped.items()):
        summaries.append(
            BenchmarkSummary(
                name=name,
                unit=unit,
                count=len(values),
                min_value=round(min(values), 4),
                median_value=round(statistics.median(values), 4),
                max_value=round(max(values), 4),
                status="MEASURED",
            )
        )
    return summaries


def run_local_microbenchmarks(iterations: int = 25) -> list[BenchmarkSummary]:
    """Run honest local host-side microbenchmarks without fabricating device metrics."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1")

    samples: list[BenchmarkSample] = []
    now = datetime.now(timezone.utc)
    now_ms = int(now.timestamp() * 1000)
    cert_hex = "a" * 64
    sample_payload = {
        "requestDetails": {
            "requestPackageName": "com.example.bench",
            "nonce": "nonce-bench-1",
            "timestampMillis": str(now_ms),
        },
        "appIntegrity": {
            "appRecognitionVerdict": "PLAY_RECOGNIZED",
            "packageName": "com.example.bench",
            "certificateSha256Digest": [cert_hex],
        },
        "deviceIntegrity": {
            "deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"],
        },
        "accountDetails": {"appLicensingVerdict": "LICENSED"},
    }

    registry = KeyRegistry(
        keys={
            "kid-1": KeyMetadata(
                key_id="kid-1",
                role="license_signing",
                owner="bench-owner",
                status="active",
                created_at_utc="2026-01-01T00:00:00Z",
                public_key_path="synthetic://keys/pub.pem",
            )
        }
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "bench_auth.sqlite3"
        store = SQLiteAuthStore(db_path)
        try:
            for i in range(iterations):
                expires_iso = datetime.fromtimestamp(
                    now.timestamp() + 60, tz=timezone.utc
                ).isoformat()
                t0 = time.perf_counter()
                store.store_challenge(
                    nonce=f"n-{i}",
                    package_name="com.example.bench",
                    expires_at_utc=expires_iso,
                )
                store.consume_challenge(
                    nonce=f"n-{i}",
                    package_name="com.example.bench",
                )
                samples.append(
                    BenchmarkSample(
                        name="sqlite_auth_challenge_roundtrip",
                        value=(time.perf_counter() - t0) * 1000.0,
                        unit="ms",
                    )
                )

                t1 = time.perf_counter()
                evaluate_play_integrity_payload(
                    sample_payload,
                    expected_package_name="com.example.bench",
                    expected_cert_sha256=cert_hex,
                    expected_nonce="nonce-bench-1",
                    now_utc=now,
                    is_live_google_verified=False,
                )
                samples.append(
                    BenchmarkSample(
                        name="play_integrity_payload_eval",
                        value=(time.perf_counter() - t1) * 1000.0,
                        unit="ms",
                    )
                )

                t2 = time.perf_counter()
                validate_key_registry_integrity(registry)
                samples.append(
                    BenchmarkSample(
                        name="key_registry_integrity_check",
                        value=(time.perf_counter() - t2) * 1000.0,
                        unit="ms",
                    )
                )
        finally:
            store.close()

    return aggregate_benchmark_runs(samples)


def export_benchmark_json(
    summaries: list[BenchmarkSummary],
    output_path: Path,
    *,
    metadata: dict[str, Any] | None = None,
) -> Path:
    """Write benchmark summaries and metadata to a deterministic JSON file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "metadata": metadata or {},
        "summaries": [asdict(s) for s in summaries],
    }
    output_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return output_path


def format_benchmark_markdown(summaries: list[BenchmarkSummary]) -> str:
    """Format benchmark summaries as a Markdown table."""
    lines = [
        "| Benchmark | Count | Min | Median | Max | Unit | Status |",
        "| --- | ---: | ---: | ---: | ---: | --- | --- |",
    ]
    for s in summaries:
        lines.append(
            f"| `{s.name}` | {s.count} | {s.min_value:.4f} | "
            f"{s.median_value:.4f} | {s.max_value:.4f} | {s.unit} | {s.status} |"
        )
    return "\n".join(lines) + "\n"


@dataclass(frozen=True)
class ComparativeSummary:
    """Comparative original-vs-protected benchmark statistics for an Android fixture."""

    fixture: str
    metric: str
    unit: str
    count: int
    orig_min: float
    orig_median: float
    orig_max: float
    prot_min: float
    prot_median: float
    prot_max: float
    delta_abs: float
    delta_pct: float
    status: str = "MEASURED"


def summarize_comparative_series(
    *,
    fixture: str,
    metric: str,
    unit: str,
    orig_values: list[float],
    prot_values: list[float],
) -> ComparativeSummary:
    """Compute min/median/max and median-based delta between original and protected runs."""
    if not orig_values or not prot_values:
        raise ValueError("orig_values and prot_values must both be non-empty.")
    o_med = float(statistics.median(orig_values))
    p_med = float(statistics.median(prot_values))
    delta_abs = round(p_med - o_med, 4)
    delta_pct = round(((p_med - o_med) / o_med) * 100.0, 2) if o_med != 0.0 else 0.0
    return ComparativeSummary(
        fixture=fixture,
        metric=metric,
        unit=unit,
        count=min(len(orig_values), len(prot_values)),
        orig_min=round(float(min(orig_values)), 4),
        orig_median=round(o_med, 4),
        orig_max=round(float(max(orig_values)), 4),
        prot_min=round(float(min(prot_values)), 4),
        prot_median=round(p_med, 4),
        prot_max=round(float(max(prot_values)), 4),
        delta_abs=delta_abs,
        delta_pct=delta_pct,
        status="MEASURED",
    )


def export_comparative_csv(
    summaries: list[ComparativeSummary], output_path: Path
) -> Path:
    """Export comparative benchmark summaries to deterministic CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "fixture",
        "metric",
        "unit",
        "count",
        "orig_min",
        "orig_median",
        "orig_max",
        "prot_min",
        "prot_median",
        "prot_max",
        "delta_abs",
        "delta_pct",
        "status",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(cf, fieldnames=fieldnames)
        writer.writeheader()
        for s in summaries:
            writer.writerow(asdict(s))
    return output_path


def format_comparative_markdown(summaries: list[ComparativeSummary]) -> str:
    """Format comparative summaries into a readable Markdown table."""
    lines = [
        "| Fixture | Metric | Unit | N | Orig Median | Prot Median | Delta | Delta (%) | Status |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for s in summaries:
        lines.append(
            f"| `{s.fixture}` | `{s.metric}` | {s.unit} | {s.count} | "
            f"{s.orig_median} | {s.prot_median} | {s.delta_abs:+} | {s.delta_pct:+.2f}% | {s.status} |"
        )
    return "\n".join(lines) + "\n"
