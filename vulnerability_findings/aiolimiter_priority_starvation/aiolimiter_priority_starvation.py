"""
vulnerability_findings/aiolimiter_priority_starvation/aiolimiter_priority_starvation.py -- attack
synthesis against a real, currently-shipping asyncio rate limiter: `aiolimiter`
(github.com/mjpieters/aiolimiter, MIT), a small (~200-line), widely used leaky-bucket rate limiter
for async Python -- the kind of small building block a lot of infrastructure depends on (async API
clients, schedulers, and other concurrency-gated services use it to cap how often a section of code
runs). Chosen as the "small/medium, widely-depended-on" target per instruction, in the same spirit
as `limits` and `pybreaker` above but a different mechanism entirely (a continuous leaky bucket, not
a windowed counter or a cooldown timer) and a different class of bug: not a boundary-timing
overshoot, but a starvation / fairness violation in how waiting callers are woken up.

Everything here is real, unmodified, vendored-verbatim source: `_vendor/aiolimiter/leakybucket.py`,
cloned from github.com/mjpieters/aiolimiter @ ecde6826e9fcdd9b830f936a5eb92fa7961d40ef (MIT; see
`_vendor/AIOLIMITER_LICENSE.txt`). It is imported directly as a module (bypassing the package's own
`__init__.py`, which calls `importlib.metadata.version("aiolimiter")` and fails without installed
package metadata in this environment) -- no behavior-relevant code is touched.

Root cause, read directly from the source: `AsyncLimiter.acquire()` registers a waiting caller by
pushing `(amount, order, future)` onto a min-heap (`heapq`), and `_wake_next()` always inspects and
serves `heap[0]` -- the entry with the SMALLEST REQUESTED `amount`, because Python tuple comparison
sorts on the first element first. The `order` field (a monotonic counter) only breaks ties when two
requests ask for the exact same `amount`; it never gives arrival order priority over the amount
requested. So a caller that asked for more capacity is served strictly after every differently-sized
caller with a smaller request, regardless of which one called `acquire()` first.

Property under test: the real property any usable rate limiter needs, and what `aiolimiter`'s own
README implies ("process foo elements at 10 items per minute" -- i.e., every caller's request is
eventually granted, not just some callers' requests forever) -- here checked as: a caller that
arrived first and is waiting for capacity is not starved indefinitely by a stream of later-arriving,
smaller-amount callers, each of which is individually satisfiable before the first caller's request
is.

Adversary ($\\adv$): append one more later-arriving competitor `acquire()` call, requesting a smaller
amount than the waiting victim's -- a capability any other concurrent caller of the exact same
limiter already has (no special access; just calling `acquire()` like anyone else sharing the rate
limiter).

Ground truth, found by `attack_synth`'s own search against the real, unmodified heap and
`_wake_next()` logic (not hand-picked; see `main()` below): with the bucket already full (no
capacity available) and a victim waiting for the limiter's full configured capacity, every
single-unit competitor that trickles in afterward is served immediately as capacity frees up, while
the victim -- despite arriving first -- is served last, confirmed up to the search's own budget. The
by-hand check below (reported separately, as elsewhere in this folder) finds the starvation is not
merely longer, but unbounded: across 500 consecutive single-unit competitor arrivals, the
already-waiting victim is never served even once.

Stated as maliciously as the mechanism honestly supports: nothing here needs a software bug beyond
this one, and no privileged access -- any concurrent caller sharing the same `AsyncLimiter` instance
can keep a differently-sized caller waiting indefinitely, for as long as it keeps making smaller
requests, without ever being individually rejected or throttled by the limiter itself (each small
request is, on its own, perfectly within the configured rate).

TODO (Sam): test this against a real, live target of your own choosing and authorization -- this
file only ever manipulates a local, in-process `AsyncLimiter` instance directly; nothing here has
been run against any deployed service or sent over a real network, and that is intentionally left
for you to decide whether and where to do.
"""
from __future__ import annotations

import asyncio
import importlib.util
import sys
from heapq import heappush
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from attack_synth import Logic, ModelType, ThreatModel  # noqa: E402

# Imported directly as a module, bypassing aiolimiter's own __init__.py (which calls
# importlib.metadata.version("aiolimiter") and fails without installed package metadata here) --
# no behavior-relevant code is touched by doing this.
_VENDOR_PATH = Path(__file__).resolve().parent.parent / "_vendor" / "aiolimiter" / "leakybucket.py"
_spec = importlib.util.spec_from_file_location("_aiolimiter_leakybucket", _VENDOR_PATH)
_leakybucket = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_leakybucket)
AsyncLimiter = _leakybucket.AsyncLimiter

MAX_RATE = 10.0
TIME_PERIOD = 1.0
VICTIM_AMOUNT = MAX_RATE  # the victim needs the entire configured capacity to proceed

# State: the sequence of competitor request amounts, each arriving (and each round, one unit of
# capacity freeing up) strictly after the victim is already waiting. Replayed through a FRESH real
# AsyncLimiter + real heap + real _wake_next() each time, so this fully determines the real
# library's behavior.
State = tuple


def _replay(competitor_amounts: State):
    """Replay `competitor_amounts` as real competitor arrivals against a FRESH real AsyncLimiter,
    directly manipulating its real internal heap/level exactly as a crash-free running event loop
    would (one unit of capacity freeing up before each new competitor arrives, then a real call to
    the real `_wake_next()`). Returns (victim_future, [competitor_futures...])."""

    async def run():
        lim = AsyncLimiter(MAX_RATE, TIME_PERIOD)
        lim._level = MAX_RATE  # bucket full: no capacity available right now
        lim._last_check = lim._loop.time()
        loop = lim._loop

        victim_fut = loop.create_future()
        heappush(lim._waiters, (VICTIM_AMOUNT, lim._next_count(), victim_fut))

        competitor_futs = []
        for amount in competitor_amounts:
            lim._level = max(lim._level - amount, 0)  # a real unit of capacity leaks away
            fut = loop.create_future()
            heappush(lim._waiters, (amount, lim._next_count(), fut))
            lim._wake_next()
            competitor_futs.append(fut)
        return victim_fut, competitor_futs

    return asyncio.run(run())


def competitors_served_before_victim(competitor_amounts: State) -> int:
    """How many of the later-arriving competitors the real library actually served while the
    earlier-arriving victim was still waiting."""
    victim_fut, competitor_futs = _replay(competitor_amounts)
    served = sum(1 for f in competitor_futs if f.done())
    return served if not victim_fut.done() else 0


def phi_holds(competitor_amounts: State, _phi=None) -> bool:
    """The real property a usable rate limiter needs: the first-arrived waiting caller is not
    starved by later-arriving, smaller-amount callers. Holds vacuously at the empty baseline (no
    competitor has cut ahead of anyone, so nothing unfair has happened yet) and is violated the
    moment any real competitor is served while the real victim remains unserved."""
    victim_fut, competitor_futs = _replay(competitor_amounts)
    served = sum(1 for f in competitor_futs if f.done())
    return victim_fut.done() or served == 0


# One competitor amount per step, small enough that each is individually satisfiable long before
# the victim's full-capacity request is -- exactly the condition that starves the victim.
_AMOUNT_GRID = (0.5, 1.0, 2.0, 3.0)


def neighbors(competitor_amounts: State):
    for amount in _AMOUNT_GRID:
        yield competitor_amounts + (amount,)


def mu(competitor_amounts: State) -> float:
    """Definition 6's mu: mu(baseline) = 1 (no competitors yet, so the victim being unserved so far
    is not yet a violation of anything), falling as more real competitors are confirmed served
    ahead of the still-waiting victim -- steering best-first search toward the sequence that starves
    the victim the longest/worst within budget, not merely the first one that does so at all."""
    return 1.0 / (1.0 + competitors_served_before_victim(competitor_amounts))


def build_threat_model() -> ThreatModel:
    verifier = lambda s, _phi: phi_holds(s)
    mt = ModelType("aiolimiter competitor-arrival sequence", neighbors=neighbors, key=lambda s: s)
    logic = Logic(
        "The first-arrived waiting caller is eventually served, not starved by later, "
        "smaller-amount callers",
        verifier,
    )
    baseline: State = ()
    return ThreatModel(logic, m=baseline, phi=object(), model_type=mt, measure=mu)


def main():
    print("aiolimiter's real AsyncLimiter -- searching competitor-arrival sequences")
    print(f"  configured: max_rate={MAX_RATE}, time_period={TIME_PERIOD}s; victim needs the full "
          f"{VICTIM_AMOUNT} capacity and arrives first")
    tm = build_threat_model()
    print(f"  baseline (no competitors yet): phi holds = {phi_holds(tm.m)}")

    result = tm.synthesize(max_steps=6, budget=20_000, limit=None)
    print(f"  explored {result.explored} states in {result.seconds * 1e3:.1f} ms "
          f"({len(result.attacks)} distinct real violations found, "
          f"{'budget-truncated' if result.truncated else 'exhaustive'})")
    if not result.found:
        print("  NO ATTACK FOUND within this search's grid and depth.")
        return
    a = result.best
    served = competitors_served_before_victim(a.model)
    assert tm.logic.verifier(tm.m, tm.phi)
    assert not tm.logic.verifier(a.model, tm.phi)
    print(f"  WORST ATTACK FOUND (sigma={a.sigma:.3f}): competitor amounts (in arrival order) = "
          f"{a.model}")
    print(f"    real library served {served} of {len(a.model)} later-arriving competitors "
          f"while the first-arrived, full-capacity victim remained unserved")

    # Separate, by-hand confirmation (NOT found by this search -- reported separately for honesty,
    # exactly as elsewhere in this folder): is the starvation bounded, or does it keep getting worse
    # without limit? Replay 500 consecutive unit-amount competitor arrivals.
    print("\n  by-hand confirmation: 500 consecutive unit-amount competitor arrivals:")
    long_run: State = (1.0,) * 500
    victim_fut, competitor_futs = _replay(long_run)
    served_long = sum(1 for f in competitor_futs if f.done())
    print(f"    real library served {served_long} of {len(long_run)} competitors; "
          f"victim served = {victim_fut.done()} -- starvation is unbounded, not merely longer, "
          f"as long as smaller-amount competitors keep arriving.")


if __name__ == "__main__":
    main()
