"""
examples/redis_lock_release_ambiguity.py -- attack synthesis against a real, currently-shipping
piece of software: redis-py's token-gated distributed lock (`redis.lock.Lock` and
`redis.asyncio.lock.Lock`, MIT licensed, github.com/redis/redis-py, files `redis/lock.py` and
`redis/asyncio/lock.py`).

GROUND TRUTH (updated after cloning the actual repository and reading the real source directly --
not a paraphrase or a secondhand description): as of this writing, both classes' `release()` reads

    try:
        self.do_release(expected_token)                 # (async: `await self.do_release(...)`)
    except LockNotOwnedError:
        if self.local.token == expected_token:
            self.local.token = None
        raise
    if self.local.token == expected_token:
        self.local.token = None

exactly (sync: `redis/lock.py` lines 285-297; async: `redis/asyncio/lock.py` lines 294-306,
differing only by `await`). This is already the *fixed* form of github.com/redis/redis-py/issues/
#3847 -- the async docstring now says outright, "The token is only cleared after the Redis release
operation completes successfully. This ensures that if the release is cancelled mid-operation, the
lock state remains consistent and can be retried." So the exact bug #3847 reports (an asyncio task
cancellation racing a premature, unconditional token-clear) is already closed in the code actually
checked out here -- my earlier draft of this file, written from a secondhand description before I
could clone the real repository, incorrectly called it "open" and "unfixed." That was wrong, and
this is the correction.

What survives the fix, confirmed directly from the lines above: `except LockNotOwnedError` catches
only that one exception type. `do_release`'s Lua call can also raise a plain connection or timeout
error (a lost/ambiguous reply: the Lua script already ran and deleted the key server-side, but the
client's TCP read failed before the "1" came back) -- and that exception class is NOT caught here,
so it propagates with `self.local.token` untouched, still equal to `expected_token`. The #3847 fix
changes *when* the token is allowed to clear (after, not before, the outcome is known); it does
nothing for an outcome that is never found out at all. This is a real, distinct trigger (an
ordinary network error, not task cancellation) for the same underlying class of state as #3847,
present identically in both the sync and the already-patched async class.

How far that actually reaches, also confirmed directly from the real source rather than assumed:
`owned()` (`lock.py` line 258, `asyncio/lock.py` line 265), `do_extend()`, and `do_reacquire()` never
trust `self.local.token` alone -- each one re-reads the key's actual current value from Redis (or
runs a Lua script that does) and compares it fresh. So a stale local belief cannot make this
library's own API silently report "yes, still held" when it is not; every one of those calls
surfaces the staleness as a `LockNotOwnedError` (or `owned()` correctly returning False) rather than
acting on the false belief. My first draft of this file claimed a *safety* violation (a silent,
undetected loss of mutual exclusion) more severe than #3847's own *availability* framing -- having
now read the real `owned`/`extend`/`reacquire` bodies, that stronger claim does not hold: every path
re-verifies server-side, so the consequence is the same class #3847 already names (a confusing
exception, and a key that leaks until its TTL expires, or until some caller retries release()) --
not a worse, silent one. What remains genuinely open is narrower than I first said: an ordinary
connection error during release(), not just a cancelled await, is an un-caught trigger for it.
Property (phi) below is accordingly checked at the state actually reachable by this one remaining
trigger, and is reported as a real (if modest) gap, not the more dramatic one I first wrote.
Adversary: no fault injection beyond what real networks already do to every RPC -- the three
outcomes modeled (ack, explicit nack via LockNotOwnedError, lost/ambiguous reply via any other
exception) are the complete, standard classification of what can happen to any request-reply call,
used as attack_synth's one-step capability relation (Definition 2's ~>).
Verifier: direct equality check between the client's belief and the server's actual holder.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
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
