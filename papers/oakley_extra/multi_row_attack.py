"""
Extended search for a new attack beyond Oakley et al.'s own single-row-epsilon-ball split:
the paper's own adversary definition allows EVERY row of P' to move within an epsilon-ball of
the corresponding row of P, but papers/oakley.py's worst_case_attack() only perturbs ONE row
per candidate (max_steps=1). This chains multiple single-row edits via attack_synth's own
multi-step search (max_steps>1) to see whether a genuinely worse (multi-row) attack exists
within the same per-row epsilon budget that the single-row search cannot see.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from attack_synth import ModelType, make_attack_synth
from papers.oakley import backoff_chain, PCTLBound, prob_of, pctl_sat, epsilon_ball

M = backoff_chain()
phi = PCTLBound("F", "delivered", 20, ">=", 0.95)
base = prob_of(M, phi)
print(f"base Pr(F<=20 delivered) = {base:.4f}")

import random
for variant in ("SS", "SPSS"):
    for max_steps in (1, 2, 3, 4):
        rng = random.Random(0)
        mt = ModelType("DTMC (Oakley, multi-row)",
                        neighbors=lambda m: epsilon_ball(m, 0.1, variant, frozenset(), rng, 60),
                        key=lambda m: m.P)
        mu = lambda m: prob_of(m, phi)
        synth = make_attack_synth(pctl_sat, mt, measure=mu, max_steps=max_steps)
        r = synth(M, phi, budget=4000)
        if r.found:
            worst = min(prob_of(a.model, phi) for a in r.attacks)
            print(f"[{variant:4}] max_steps={max_steps}: FOUND, worst Pr={worst:.4f}, "
                  f"delta={base-worst:.4f}, explored={r.explored}")
        else:
            print(f"[{variant:4}] max_steps={max_steps}: no violation found, explored={r.explored}")
