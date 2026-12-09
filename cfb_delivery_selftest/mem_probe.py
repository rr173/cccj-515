#!/usr/bin/env python3
"""Measure peak RSS increment for delivering the ~256 MiB fixture.

Two measurements are reported:

1. in-process station API (the review station is a long-lived Python
   process): a background thread samples VmRSS while ``deliver()`` runs;
   the reported increment is peak sampled RSS minus the RSS just before the
   request (mirrors the task's accounting rule).
2. the CLI as a fresh subprocess, polling the process tree's combined
   resident memory (so any future helper subprocess is counted too).

The acceptance cap is 96 MiB of peak RSS increment.
"""

from __future__ import annotations

import os
import resource
import subprocess
import sys
import threading
import time

sys.path.insert(0, "/workspace")

from cfb_delivery import deliver  # noqa: E402

BIG = "/tmp/cfb_selftest/big256.cfb"
OUT_INPROC = "/tmp/cfb_selftest/big_inproc.cfb"
OUT_CLI = "/tmp/cfb_selftest/big_cli.cfb"
PATHS = [
    ["Calib", "cal1.bin"],
    ["Calib", "cal2.json"],
    ["Calib", "cal3.dat"],
    ["wave256.raw"],
]
CLI_PATHS = ["Calib/cal1.bin", "Calib/cal2.json", "Calib/cal3.dat",
             "wave256.raw"]
CAP_MIB = 96.0


def read_vmrss_kb(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except (FileNotFoundError, ProcessLookupError):
        return 0
    return 0


def descendant_pids(root: int):
    """Return {pid: ppid} for all live processes under *root*."""
    parents = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "r", encoding="ascii") as fh:
                stat = fh.read()
            # comm is parenthesized and may contain spaces; split after ')'.
            rest = stat[stat.rfind(")") + 2:].split()
            ppid = int(rest[1])
            parents[int(name)] = ppid
        except (OSError, ValueError, IndexError):
            continue
    tree = set()
    stack = [root]
    while stack:
        cur = stack.pop()
        for pid, ppid in parents.items():
            if ppid == cur and pid not in tree:
                tree.add(pid)
                stack.append(pid)
    return tree


def tree_rss_kb(root: int) -> int:
    pids = {root} | descendant_pids(root)
    return sum(read_vmrss_kb(p) for p in pids)


class RssSampler(threading.Thread):
    def __init__(self, pid: int, interval: float = 0.002) -> None:
        super().__init__(daemon=True)
        self.pid = pid
        self.interval = interval
        self.peak_kb = read_vmrss_kb(pid)
        self._stop_ev = threading.Event()

    def run(self) -> None:
        while not self._stop_ev.is_set():
            rss = read_vmrss_kb(self.pid)
            if rss > self.peak_kb:
                self.peak_kb = rss
            self._stop_ev.wait(self.interval)

    def stop(self) -> None:
        self._stop_ev.set()
        self.join(timeout=2)


def measure_inproc() -> dict:
    baseline_kb = read_vmrss_kb(os.getpid())
    sampler = RssSampler(os.getpid())
    sampler.start()
    t0 = time.monotonic()
    report = deliver(BIG, PATHS, OUT_INPROC)
    elapsed = time.monotonic() - t0
    sampler.stop()
    peak_kb = sampler.peak_kb
    delta_mib = (peak_kb - baseline_kb) / 1024.0
    hwm_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return {
        "baseline_mib": baseline_kb / 1024.0,
        "peak_sampled_mib": peak_kb / 1024.0,
        "delta_mib": delta_mib,
        "ru_maxrss_mib": hwm_kb / 1024.0,
        "elapsed_s": elapsed,
        "output_size": report.output_size,
        "verified": report.verified,
        "payload": report.payload_bytes,
    }


def measure_cli() -> dict:
    cmd = [sys.executable, "-I", "/workspace/cfb_delivery/__main__.py",
           "-i", BIG, "-o", OUT_CLI]
    for p in CLI_PATHS:
        cmd += ["-a", p]
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True)
    peak_kb = 0
    while proc.poll() is None:
        rss = tree_rss_kb(proc.pid)
        if rss > peak_kb:
            peak_kb = rss
        time.sleep(0.005)
    out, err = proc.communicate()
    elapsed = time.monotonic() - t0
    child_rusage = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return {
        "returncode": proc.returncode,
        "peak_tree_rss_mib": peak_kb / 1024.0,
        "child_ru_maxrss_mib": child_rusage / 1024.0,
        "elapsed_s": elapsed,
        "stderr_tail": err[-400:],
        "output_exists": os.path.exists(OUT_CLI),
    }


def main() -> int:
    if not os.path.exists(BIG):
        print(f"missing {BIG}; generate with cfb_factory.py big {BIG} 256")
        return 2
    print("Measuring in-process API delivery ...", flush=True)
    inp = measure_inproc()
    print("INPROC " + repr(inp), flush=True)
    print("Measuring CLI subprocess delivery ...", flush=True)
    cli = measure_cli()
    print("CLI    " + repr(cli), flush=True)

    ok = True
    print(f"\nCAP={CAP_MIB} MiB")
    print(f"in-process peak RSS increment: {inp['delta_mib']:.1f} MiB "
          f"(baseline {inp['baseline_mib']:.1f}, peak {inp['peak_sampled_mib']:.1f}, "
          f"ru_maxrss {inp['ru_maxrss_mib']:.1f})")
    if inp["delta_mib"] >= CAP_MIB:
        print(f"FAIL: in-process delta {inp['delta_mib']:.1f} >= {CAP_MIB}")
        ok = False
    else:
        print(f"PASS: in-process delta {inp['delta_mib']:.1f} < {CAP_MIB} MiB")
    expected_payload = 256 * 1024 * 1024 + 2048 + 760 + 1024  # big + 3 mini
    if not inp["verified"] or inp["payload"] != expected_payload:
        print(f"FAIL: verification/payload unexpected: {inp['verified']} "
              f"{inp['payload']} != {expected_payload}")
        ok = False
    if cli["returncode"] != 0 or not cli["output_exists"]:
        print(f"FAIL: CLI run failed rc={cli['returncode']} {cli['stderr_tail']}")
        ok = False
    else:
        print(f"CLI subprocess peak combined RSS: {cli['peak_tree_rss_mib']:.1f} MiB "
              f"(child ru_maxrss {cli['child_ru_maxrss_mib']:.1f}); "
              f"elapsed {cli['elapsed_s']:.1f}s")
    print("MEM_RESULT " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
