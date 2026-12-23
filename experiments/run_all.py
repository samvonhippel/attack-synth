"""experiments/run_all.py -- run every experiment in the paper in one pass, in the order the paper
presents them. See experiments/README.md for what each part reproduces and why the naive-LLM-audit
step is deliberately not here.

Run as `python3 experiments/run_all.py` from anywhere (it fixes up sys.path itself).

The ropbot reproduction (real angr/angrop, not vendored in this repo -- see
papers/bailluet_extra/ropbot_reproduction.py for why and how to install it) is attempted last and
skipped, not fatal, if angr/angrop aren't installed in this environment.
"""
from __future__ import annotations

import importlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def section(title: str) -> None:
    print(f"\n{'#' * 70}\n# {title}\n{'#' * 70}")


def run_module(dotted: str) -> None:
    importlib.import_module(dotted).main()


def main() -> None:
    section("Case studies 1-4: papers/run_all.py (von Hippel, Oakley, Bailluet, Wardega)")
    for n in ["vonhippel", "oakley", "bailluet", "wardega"]:
        print(f"\n--- papers.{n} ---")
        run_module(f"papers.{n}")

    section("Oakley multi-row extension (papers/oakley_extra)")
    importlib.import_module("papers.oakley_extra.multi_row_attack")  # flat script, runs on import

    section("New domain: Raft + adversarial classifier (examples/run_all.py)")
    for n in ["adversarial_ml", "raft_election_safety"]:
        print(f"\n--- examples.{n} ---")
        run_module(f"examples.{n}")

    section("New domain: nine real vulnerability reports (vulnerability_findings/run_all.py)")
    subprocess.run([sys.executable, "-m", "vulnerability_findings.run_all"], cwd=ROOT, check=True)

    section("Blind autoformalization agent's own scripts (vulnerability_findings/autoformalize)")
    for n in ["limits_sliding_window", "tenacity_shared_stats", "pybreaker_double_trial_call",
              "aiolimiter_priority_starvation", "diskcache_throttle_reset",
              "readerwriterlock_fair_starvation"]:
        print(f"\n--- vulnerability_findings.autoformalize.{n} ---")
        run_module(f"vulnerability_findings.autoformalize.{n}")

    section("Tool generality across nine verification paradigms (tools/run_all.py)")
    subprocess.run([sys.executable, "-m", "tools.run_all"], cwd=ROOT, check=True)

    section("Duality result (demos.py)")
    run_module("demos")

    section("ropbot reproduction (papers/bailluet_extra) -- real external tool, not vendored")
    try:
        import angr  # noqa: F401
        import angrop  # noqa: F401
    except ImportError:
        print("angr/angrop not installed here -- skipping. See "
              "papers/bailluet_extra/ropbot_reproduction.py's docstring for exact install steps "
              "(it pins a specific angr/angrop generation; the latest PyPI angr will NOT work).")
        return
    extra = ROOT / "papers" / "bailluet_extra"
    subprocess.run(
        ["as", "--64", "-o", "gadgets_target.o", "gadgets_target.s"], cwd=extra, check=True)
    subprocess.run(
        ["ld", "-o", "gadgets_target", "gadgets_target.o", "-no-pie"], cwd=extra, check=True)
    subprocess.run(
        [sys.executable, "ropbot_reproduction.py", "gadgets_target"], cwd=extra, check=True)


if __name__ == "__main__":
    main()
