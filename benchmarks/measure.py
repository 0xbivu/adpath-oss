#!/usr/bin/env python3
"""Measure one Linux process, preserving its stdout separately from metrics."""

import argparse
import json
from pathlib import Path
import resource
import subprocess
import sys
import time


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stdout", type=Path, required=True, help="new file for command output")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("specify a command after --")
    if sys.platform != "linux":
        parser.error("this runner reports Linux peak RSS in KiB")

    with args.stdout.open("xb") as output:
        start = time.monotonic()
        result = subprocess.run(command, stdout=output, check=False)
        elapsed = time.monotonic() - start
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    print(json.dumps({
        "exit_code": result.returncode,
        "wall_seconds": elapsed,
        "user_cpu_seconds": usage.ru_utime,
        "system_cpu_seconds": usage.ru_stime,
        "peak_rss_kib": usage.ru_maxrss,
    }, sort_keys=True))
    return result.returncode if result.returncode >= 0 else 128 - result.returncode


if __name__ == "__main__":
    sys.exit(main())
