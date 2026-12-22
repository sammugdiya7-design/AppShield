#!/usr/bin/env python3
"""Run AppShield v0.5.0 local host-side microbenchmarks."""

from __future__ import annotations

import argparse
import platform
from pathlib import Path

from appshield.benchmarks import (
    export_benchmark_json,
    format_benchmark_markdown,
    run_local_microbenchmarks,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AppShield local microbenchmarks.")
    parser.add_argument(
        "--iterations",
        type=int,
        default=25,
        help="Number of iterations per benchmark (default: 25).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional path to write JSON benchmark results.",
    )
    args = parser.parse_args()

    summaries = run_local_microbenchmarks(iterations=args.iterations)
    print(format_benchmark_markdown(summaries), end="")

    if args.out is not None:
        export_benchmark_json(
            summaries,
            args.out,
            metadata={
                "platform": f"{platform.system()} {platform.release()}",
                "python": platform.python_version(),
                "iterations": args.iterations,
            },
        )
        print(f"\nWrote JSON results to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
