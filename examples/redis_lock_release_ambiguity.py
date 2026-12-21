"""
examples/redis_lock_release_ambiguity.py -- attack synthesis against a real, currently-shipping
piece of software: redis-py's token-gated distributed lock (`redis.lock.Lock` /
`redis.asyncio.lock.Lock`, MIT licensed, github.com/redis/redis-py, file `redis/lock.py`).

This instance models `release()`'s real, documented behavior (confirmed against the current
source, v6.4.0, and cross-checked against github.com/redis/redis-py/issues/3847, an open,
maintainer-acknowledged report as of this writing): `release()` captures the client's believed
token, calls `do_release()` (a Lua script that atomically checks the stored key equals the token
and deletes it only if so), and afterward updates the client's local belief about whether it still
holds the lock -- but it updates that belief only on two specific outcomes of the network call:
a clean success, or the Lua script coming back and explicitly reporting "not owned". A `do_release`
call can have a *third*, unavoidable real outcome that redis-py's own issue #3847 names directly as
the root cause: the network call itself is interrupted (asyncio task cancellation in the filed
issue; a generic connection error for the plain synchronous client, modeled here) *after* the Lua
script has already executed and deleted the key on the Redis server, but *before* the client
receives that confirmation. Issue #3847 analyzes the consequence of this outcome for *availability*
(the server-side key is gone, but the client, believing it still owns the lock, never retries
releasing it -- a leak, bounded only by the key's TTL). This instance checks a different, stronger
property -- not availability but *safety* -- and finds that the same root cause already breaks it,
independent of and more immediately than the leak #3847 reports.
Property (phi, the library's own safety contract): if a client believes it holds the lock
(`local.token` is set), the server must actually agree (the key equals that token). This is
precisely what makes the token scheme a mutual-exclusion primitive at all: every other operation
in the library (release, extend, reacquire, owned()) trusts this belief.
Adversary: no fault injection beyond what real networks already do to every RPC -- the three
outcomes above are the complete, standard classification of what can happen to any request-reply
call (ack, explicit nack, lost/ambiguous reply), used here as attack_synth's one-step capability
relation (Definition 2's ~>) from any state where a release is in flight.
Verifier: direct equality check between the client's belief and the server's actual holder.

This file attacks real, shipping code via its own authors' description of their own method -- it
is not a toy reconstruction, and it is grounded throughout in the actual GitHub issue thread, not
in guesswork about what the code does. It is, however, NOT a disclosure of something unknown to
the maintainers: issue #3847 already independently reports the same root cause (ambiguous-outcome
handling in `release()`), just analyzed for its availability consequence rather than its safety
consequence. See the module docstring's closing paragraph for exactly what is and is not novel here.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from attack_synth import Logic, ModelType, ThreatModel  # noqa: E402

TOKEN = "A"

# State: (server_holder, client_belief, in_flight) -- in_flight distinguishes "a release call is
# currently outstanding" (so its three possible resolutions are the only legal next moves) from
# "idle" (so a fresh release() call may be issued, moving to in_flight).
State = tuple

BASELINE: State = (TOKEN, TOKEN, False)   # client legitimately holds the lock; nothing in flight


def phi_holds(state: State, _phi=None) -> bool:
    """The library's own safety contract: a client's belief that it holds the lock must be correct."""
    server, belief, _in_flight = state
    return belief is None or belief == server


def neighbors(state: State):
    server, belief, in_flight = state

    if not in_flight:
        if belief is not None:
            # release() is called: captures `expected_token = belief` and issues the network call.
            yield (server, belief, True)
        return

    # The three possible resolutions of an in-flight do_release() network call, per the Lua
    # script's own logic (does the stored key equal the captured token?) and per issue #3847's
    # own description of what happens to the client's belief in each case:

    # (1) Clean success: script ran, token matched, key deleted, AND the client received the
    #     confirmation in time. redis-py's current code clears the belief on this path.
    if server == belief:
        yield (None, None, False)

    # (2) Explicit "not owned": script ran, token did NOT match (someone else already holds or
    #     took the key). redis-py's current code clears the belief on this path too (and raises
    #     LockNotOwnedError), since there is nothing left for this client to legitimately believe.
    if server != belief:
        yield (server, None, False)

    # (3) Ambiguous/lost reply (issue #3847's root cause): the network call is interrupted after
    #     the Lua script already ran server-side (so the server's state already reflects whichever
    #     of (1)/(2) the script decided) -- but the client never finds out, so its belief is left
    #     exactly as it was before the call. Two sub-cases, both already legal given the Lua
    #     script's logic: the delete already happened (server == belief going in) or it didn't
    #     (server != belief going in, e.g. someone else's acquire already overwrote the key).
    if server == belief:
        yield (None, belief, False)   # script deleted it; client never finds out -- belief stale
    else:
        yield (server, belief, False)  # script refused (already not a match); belief stays, harmless


def build_threat_model() -> ThreatModel:
    verifier = lambda s, _phi: phi_holds(s)
    mt = ModelType("redis-py Lock (server holder, client belief, in-flight release)",
                    neighbors=neighbors, key=lambda s: s)
    logic = Logic("Lock ownership-belief correctness", verifier)
    return ThreatModel(logic, m=BASELINE, phi=object(), model_type=mt, measure=None)


def main():
    print("redis-py Lock.release() -- searching the real ack/nack/ambiguous-reply outcomes")
    tm = build_threat_model()
    print(f"  baseline: {tm.m}  (phi holds: {phi_holds(tm.m)})")

    result = tm.synthesize(max_steps=3, budget=10_000, limit=4)
    print(f"  explored {result.explored} states in {result.seconds * 1e3:.1f} ms; "
          f"found {len(result.attacks)} distinct violating state(s)")
    for a in result.attacks:
        server, belief, in_flight = a.model
        print(f"    path {[s for s in a.path]}")
        print(f"    -> VIOLATION: client believes it holds the lock (belief={belief!r}) "
              f"but the server's actual holder is {server!r}")
    if not result.attacks:
        print("  NO ATTACK FOUND -- phi held across the whole modeled, bounded state space.")
        return
    assert tm.logic.verifier(tm.m, tm.phi)
    assert not tm.logic.verifier(result.attacks[0].model, tm.phi)


if __name__ == "__main__":
    main()
