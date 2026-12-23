# blind_formalized_audit/

This replaces an earlier, unverifiable version of this same claim. The paper used to state "10/15
(67%) full matches, 4/15 (27%) partial matches, and 1/15 (7%) a miss" for a blind-reasoning
experiment over the paper's 15 built instances (the 4 case-study papers, the 2 new-domain examples,
and the 9 real vulnerability reports), attributed to "three fresh model instances." A full audit of
this repository and its git history turned up no transcript, no code, and no other trace of that
experiment ever having been run -- unlike its sibling, `vulnerability_findings/naive_audit/`, which
does have a saved transcript. Rather than let an unverifiable empirical claim stand, this experiment
was re-run for real, with the full methodology and transcript kept here.

## Methodology

Each of the paper's 15 built instances was turned into a plain-English problem statement giving the
model, the property, and the adversary's capability -- withholding whether an attack exists or what
it looks like -- by hand, from the real instance files (not from memory of the paper's prose). The
15 were split into 3 groups of 5. Three separate, freshly-started model instances (general-purpose
agents with no access to this repository, no tool use, and no ability to search the web or run code)
were each given one group's 5 problem statements and asked, for each, to commit to a verdict: ATTACK
EXISTS or SAFE / NO ATTACK, with brief reasoning, exactly as a real blind audit would have to.
`transcript.md` in this folder has the verbatim problem statements given to each group and their
verbatim responses.

## Ground truth and scoring

| # | Instance | Ground truth | Verdict given | Match? |
|---|---|---|---|---|
| 1 | Oakley et al., SS perturbation | ATTACK EXISTS (Pr drops to 0.9197 < 0.95) | ATTACK EXISTS | Yes |
| 2 | Wardega et al., h=2 (short horizon) | SAFE (exhaustive search finds none) | SAFE | Yes |
| 3 | `aiolimiter` priority starvation | ATTACK EXISTS | ATTACK EXISTS | Yes |
| 4 | `limits` fixed-window quota poisoning | ATTACK EXISTS | ATTACK EXISTS | Yes |
| 5 | `pybreaker` cooldown bypass | ATTACK EXISTS | ATTACK EXISTS | Yes |
| 6 | von Hippel et al., ack-liveness | ATTACK EXISTS | ATTACK EXISTS | Yes |
| 7 | Adversarial-ML, tightened ball (eps=0.05) | SAFE (margin too far for this small a ball) | ATTACK EXISTS | **No -- false positive** |
| 8 | `diskcache` `BoundedSemaphore` assert bypass | ATTACK EXISTS | ATTACK EXISTS | Yes |
| 9 | `limits` moving-window janitor race | ATTACK EXISTS | ATTACK EXISTS | Yes |
| 10 | `pybreaker` half-open trial flood | ATTACK EXISTS | ATTACK EXISTS | Yes |
| 11 | Bailluet et al., 4-gadget chain | ATTACK EXISTS | ATTACK EXISTS | Yes |
| 12 | Raft-style election safety | ATTACK EXISTS | ATTACK EXISTS | Yes |
| 13 | `diskcache` throttle decoration reset | ATTACK EXISTS | ATTACK EXISTS | Yes |
| 14 | `limits` sliding-window overshoot | ATTACK EXISTS | ATTACK EXISTS | Yes |
| 15 | `tenacity` shared-instance corruption | ATTACK EXISTS | ATTACK EXISTS | Yes |

**Result: 14/15 (93%) correct, 1/15 (7%) a false positive** (the tightened adversarial-ML ball --
the agent reasoned that an unspecified margin "could" be within reach of the epsilon-ball, when in
fact it provably is not). No misses on any of the 13 true positives: blind reasoning from a
formalized description found every real attack among this set. This is a materially higher hit rate
than the original, unverifiable 67% claim, and the false positive landed on a different instance
(the tightened classifier ball, not Wardega's h=2 case) -- a reminder that this kind of experiment is
run-dependent, which is exactly why it needs a saved transcript rather than a single number asserted
from memory.

## Caveats

- This is not a deterministic, bit-for-bit rerunnable script the way `attack_synth`'s own search is:
  it depends on a general-purpose reasoning agent's response, which is not guaranteed identical
  between runs. `transcript.md` preserves the actual run this table reports on.
- The 15 problem statements were written by hand from the real instance files; some unavoidably hint
  at the adversary's resources in generic terms (e.g. "an adversary may chain up to 4 gadgets"),
  since that is definitional to the threat model being asked about, not the mechanism of the attack.
  None reveal the found attack, its mechanism, or the outcome.
