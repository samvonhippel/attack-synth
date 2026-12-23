# experiments/ -- every result in the paper's Experiments section, rerunnable from this repo

This folder does not contain new code. It is a map from each claim in the paper's Experiments
section (`sections/experiments.tex` and `sections/experiments-extra.tex` in the
`meta-attacker-synthesis` repo) to the exact, already-existing script in *this* repo
(`attack-synth`) that produces it, plus `run_all.py`, which runs all of them in one pass.

Deliberately excluded: `vulnerability_findings/naive_audit/`. That is a transcript of a language
model auditing code directly with no formalism or tooling -- "asking AI directly to just find
vulnerabilities" -- not a deterministic, rerunnable experiment. Its raw transcript is at
`vulnerability_findings/naive_audit/raw_report.md` if you want to read it, but there is nothing to
re-execute.

Also deliberately excluded, for the same reason: `blind_formalized_audit/`. This is the transcript
of the *other* blind-audit experiment (`experiments-extra.tex`'s "Besides the naive-source-audit
comparison...": three fresh model instances reasoning from a plain-English problem statement, no
tools). It replaced an earlier, unverifiable version of this same claim that had no saved
transcript anywhere in this repo or its history -- see `blind_formalized_audit/README.md` for the
full methodology, scoring, and caveats.

## Case study 1 -- von Hippel et al. (`sec:case-studies`, paragraph 1)
    python3 papers/run_all.py vonhippel
Reproduces the daisy-process/interface-equivalence attack and its one documented encoding
difference from the paper (bounded-response safety monitor in place of full LTL model checking).

## Case study 2 -- Oakley et al. (`sec:case-studies`, paragraph 2)
    python3 papers/run_all.py oakley
Reproduces the SS-vs-structure-preserving robustness split (Pr=0.9197 vs Pr=0.9997).

    python3 papers/oakley_extra/multi_row_attack.py
The multi-row extension beyond the paper's own single-row search (Pr=0.8733, delta=0.1264).

## Case study 3 -- ROP / Bailluet et al. and ropbot (`sec:case-studies`, paragraph 3)
    python3 papers/run_all.py bailluet
Reproduces the robust 4-gadget chain (Def. 1, robust n-gadget satisfiability).

    cd papers/bailluet_extra
    as --64 -o gadgets_target.o gadgets_target.s && ld -o gadgets_target gadgets_target.o -no-pie
    python3 ropbot_reproduction.py gadgets_target
Independently runs the *real* ropbot tool (not attack_synth) end to end, with its own gadget
finder and chain-synthesis search, concretely verified by execution. See that script's own
docstring for why a head-to-head against ARCANIST itself could not be run here (a private,
unreachable git dependency and a commercial license requirement, not a question of effort), and
for the exact pinned dependency versions this needs (angr/angrop are not vendored in this repo --
they are a large, separate third-party research toolchain, not something to bundle here).

## New domain -- Raft and the adversarial classifier (`sec:new-domain`, paragraph 1)
    python3 examples/run_all.py

## New domain -- real-package vulnerability hunt (`sec:new-domain`, paragraphs 2-4)
    python3 vulnerability_findings/run_all.py
Runs all nine confirmed reports (see `vulnerability_findings/README.md` for the full accounting,
including which were found blind). Each report now runs in its own fresh subprocess rather than
being imported one after another in one long-lived process: `pybreaker_half_open_trial_flood`
deliberately exercises a real thread-scheduling race against the real wall clock (no virtual
clock -- scheduling/concurrency is the capability under test), and running it in-process right
after another report could let that report's residual CPU/thread load perturb the race and
produce a spurious "no attack found." Subprocess isolation removed that failure mode; every
report, including this one, is now reliably reproducible both standalone and as part of the full
batch.

    python3 vulnerability_findings/autoformalize/limits_sliding_window.py
    python3 vulnerability_findings/autoformalize/tenacity_shared_stats.py
    python3 vulnerability_findings/autoformalize/pybreaker_double_trial_call.py
    python3 vulnerability_findings/autoformalize/aiolimiter_priority_starvation.py
    python3 vulnerability_findings/autoformalize/diskcache_throttle_reset.py
    python3 vulnerability_findings/autoformalize/readerwriterlock_fair_starvation.py
The blind autoformalization agent's own scripts, one per package, as it wrote them (including the
new, not-yet-disclosed pybreaker `call_async` double-invocation finding). `run_all_output.txt` is
the transcript from the original run.

## Naive-LLM-audit comparison (`sec:naive-audit`)
Not included here -- see the exclusion note above. Transcript only, at
`vulnerability_findings/naive_audit/raw_report.md`.

## Generality across verification paradigms (`experiments-extra.tex`, Table IV)
    python3 tools/run_all.py
All nine tool instances (Tamarin, SPIN, ProVerif, nuXmv, PRISM, HyTech, Alloy, UPPAAL, Margrave).

## Duality result (`experiments-extra.tex`, Table~\ref{tab:duals})
    python3 demos.py
A single run already prints a `dual(table)` vs `dual(fixed)` column for every logic it
instantiates; the table in the paper is exactly these five rows: LTL, DEL, and STL show
`agrees`, CTL shows `DIFFERS (0 vs 4)` (a false negative), and PCTL shows `DIFFERS (21 vs 4)`
(a false positive).

## Run everything in one pass
    python3 experiments/run_all.py
