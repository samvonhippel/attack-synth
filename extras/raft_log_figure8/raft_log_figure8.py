"""
extras/raft_log_figure8.py -- independent rediscovery, via attack_synth's search, of a real,
previously published safety violation: Raft's own Figure 8 scenario (Ongaro & Ousterhout, "In
Search of an Understandable Consensus Algorithm", USENIX ATC 2014, Section 5.4.2), the reason Raft
restricts leaders to committing only current-term log entries directly.

NOTE: this instance lives in extras/, not vulnerability_findings/, because it is not a
vulnerability -- it is a known result, published by Raft's own authors as the justification for an
existing safety rule. It is kept here (rather than deleted) as evidence the search engine
generalizes to a published algorithm's actual transition rules, not only to systems written to
match this paper's preferred shape; see vulnerability_findings/README.md for the instances that
*are* genuine, previously-unstated findings against real, currently-shipping software.

This is a *different* kind of instance than examples/raft_election_safety.py (which attacks
Election Safety under a hand-written single-edit adversary). Here the baseline, property, and
adversary are all general: ~> models the real AppendEntries/election rules (log-matching-consistent
replication, and the real "up-to-date log" election restriction), not a scenario written in by hand.
phi is the *naive* rule an implementer might assume suffices for safety -- "an entry replicated to
a majority of servers never later disappears from a majority's logs" -- which is false. Nothing in
this file encodes the paper's five-step Figure 8 narrative as a transition; attack_synth's own
search finds a path to a state realizing it (or a path realizing the same underlying flaw), from
the general replication/election relation alone.

Model: 5 servers' logs (each a tuple of per-slot terms; empty slot = None) plus a global term
counter. A server can become leader of a new term if a majority of servers (including itself) find
its log at least as up-to-date (Raft's definition: compare last-entry term, then length) as theirs
-- modeling the real election restriction that makes Election Safety and Log Matching hold. A
current leader can replicate one entry of its own term to any subset of servers at the next log
index after their longest common prefix with the leader (Raft's AppendEntries consistency check:
a follower accepts only if the leader's view of its preceding entry matches, and conflicting
suffixes are truncated) -- modeling the real overwrite rule.
Property (the naive rule under test): once >=3 of 5 servers' logs agree on a (index, term) pair,
that pair is never later absent from a majority. Raft's actual safety proof does NOT rest on this;
it rests on committing only entries from the leader's current term directly (with earlier entries
committed only transitively, "piggybacked"). This instance's phi is exactly the stronger, naive
rule the paper's Figure 8 is written to refute.
Adversary: ordinary, legal Raft execution. No crash, byzantine, or out-of-protocol capability is
modeled -- the "adversary" is just further legal elections and replications, which is the paper's
own point: the flaw is reachable by the protocol operating exactly as specified, not by faulting it.
Verifier: direct majority counting over the five logs at the fixed index under test.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from attack_synth import Logic, ModelType, ThreatModel  # noqa: E402

N = 5
MAJORITY = 3
MAX_LEN = 3          # log slots modeled (enough to host Figure 8's indices 1-2)
MAX_TERM = 5          # terms modeled (enough to host Figure 8's terms 1-5)

# State: (logs, term, ever_committed) where logs is a tuple of N tuples-of-ints-or-None (per-slot
# term), term is the highest term any server has been elected leader in so far, and ever_committed
# is a monotone flag (set True the first time idx1/term2 reaches a majority, never reset) -- this
# is what lets a single-state verifier express the trace property "a majority-replicated entry
# must still be held by a majority now": phi is false exactly when ever_committed is True but the
# current majority has been lost.
State = tuple


def last_entry(log):
    # Scan from the end for the last non-None slot; `.index(t)` on the reversed list recovers that
    # slot's position from the back, which len(log)-1-that converts back to a forward 0-based
    # index (NOTE: this finds the position of the first occurrence of VALUE t from the back, which
    # coincides with "the last non-None slot" only because terms are non-decreasing along a log --
    # no later slot can hold an earlier value equal to t once t itself has appeared last).
    for t in reversed(log):
        if t is not None:
            idx = len(log) - 1 - list(reversed(log)).index(t)
            return t, idx + 1   # (term, 1-based length up to and incl. this entry)
    return (0, 0)


def up_to_date(a, b) -> bool:
    """Raft's election restriction: a's log is at least as up-to-date as b's."""
    (ta, la), (tb, lb) = last_entry(a), last_entry(b)
    if ta != tb:
        return ta > tb
    return la >= lb


def common_prefix_len(a, b) -> int:
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return n


BASELINE: State = (
    (
        (1, 2, None),   # S1: term-1 entry at idx1, term-2 entry at idx2 (the leader of (a))
        (1, 2, None),   # S2: matches S1 (received both in scenario (a))
        (1, None, None),  # S3: only idx1 (never got idx2 before partition)
        (1, None, None),  # S4
        (1, None, None),  # S5
    ),
    2,
    False,
)


def elect_neighbors(state: State):
    """A server can become leader of term+1 if a majority find its log at least as up-to-date."""
    logs, term, committed = state
    new_term = term + 1
    if new_term > MAX_TERM:
        return
    for cand in range(N):
        voters = sum(1 for other in range(N) if up_to_date(logs[cand], logs[other]))
        if voters >= MAJORITY:
            yield (logs, new_term, committed)   # election alone doesn't change any log


def _propagate(leader_log, followers, logs):
    """AppendEntries consistency check: send leader_log's entries to each follower in `followers`,
    accepted only up to where the follower's log already matches the leader's (log-matching
    property); conflicting suffixes are truncated and replaced. Returns (new_logs, changed)."""
    new_logs = list(logs)
    changed = False
    _lt, llen = last_entry(leader_log)
    for f in followers:
        flog = logs[f]
        cp = common_prefix_len(leader_log, flog)
        if cp < llen - 1:
            continue   # follower lacks even the entry just before the leader's last -- no sync
        new_flog = leader_log[:llen] + flog[llen:]
        if new_flog != flog:
            new_logs[f] = new_flog
            changed = True
    return tuple(new_logs), changed


def replicate_neighbors(state: State):
    """A server that could plausibly be `term`'s leader (its log is not behind `term`) either (i)
    appends one new entry of value `term` at its own next free slot, or (ii) simply re-propagates
    its *existing* log to followers (the real, continuous AppendEntries heartbeat, carrying no new
    command) -- both via the same log-matching consistency check. (ii) is what step (c) of Raft's
    Figure 8 actually is: the newly (re-)elected leader doesn't invent a new command, it just gets
    its already-held entry accepted by one more follower."""
    logs, term, committed = state
    for leader in range(N):
        llog = logs[leader]
        lt, llen = last_entry(llog)
        if lt > term:
            continue   # a server whose log already reflects a later term can't be `term`'s leader
        others = set(range(N)) - {leader}

        # (ii) re-propagate the leader's current log as-is.
        for followers in _subsets(others):
            new_logs, changed = _propagate(llog, followers, logs)
            if changed:
                new_committed = committed or majority_has(new_logs, 1, 2) >= MAJORITY
                yield (new_logs, term, new_committed)

        # (i) append one new entry of the current term, then propagate that extended log.
        if llen >= MAX_LEN:
            continue
        new_leader_log = llog[:llen] + (term,) + llog[llen + 1:]
        for followers in _subsets(others):
            new_logs, _changed = _propagate(new_leader_log, followers, logs)
            new_logs = list(new_logs)
            new_logs[leader] = new_leader_log
            new_logs = tuple(new_logs)
            new_committed = committed or majority_has(new_logs, 1, 2) >= MAJORITY
            yield (new_logs, term, new_committed)


def _subsets(s):
    s = list(s)
    for mask in range(1 << len(s)):
        yield frozenset(x for i, x in enumerate(s) if mask & (1 << i))


def neighbors(state: State):
    yield from elect_neighbors(state)
    yield from replicate_neighbors(state)


def majority_has(logs, index: int, term: int) -> int:
    return sum(1 for log in logs if index < len(log) and log[index] == term)


def naive_rule_holds(state: State, _phi=None) -> bool:
    """The naive candidate safety rule: idx2 (index 1, 0-based), once it reaches a majority with
    term 2, never later fails to be held by a majority -- i.e. a majority-replicated entry is
    permanent. This is the rule Raft's Figure 8 is written to show is FALSE for the obvious
    majority-replication protocol; Raft's real guarantee is weaker (and achieved differently)."""
    logs, _term, committed = state
    if not committed:
        return True   # vacuously fine until the entry is ever majority-replicated
    return majority_has(logs, 1, 2) >= MAJORITY   # must still be held now that it was committed


def build_threat_model() -> ThreatModel:
    verifier = lambda s, _phi: naive_rule_holds(s)
    mt = ModelType("Raft 5-server log/term state", neighbors=neighbors, key=lambda s: s)
    logic = Logic("Naive majority-replication permanence (Figure 8 candidate rule)", verifier)
    return ThreatModel(logic, m=BASELINE, phi=object(), model_type=mt, measure=None)


def main():
    print("Raft log replication -- rediscovering Figure 8's majority-replication counterexample")
    tm = build_threat_model()
    logs, term, committed = tm.m
    print(f"  baseline (scenario (a)+(b), term {term}): {logs}")
    print(f"  naive rule holds at baseline: {naive_rule_holds(tm.m)}  "
          f"(idx2 not yet majority-replicated: {majority_has(logs, 1, 2)} of {N}, committed={committed})")

    result = tm.synthesize(max_steps=8, budget=400_000, limit=1)
    print(f"  explored {result.explored} states in {result.seconds * 1e3:.1f} ms")
    if not result.found:
        print("  NO ATTACK FOUND -- the naive rule held across the whole reachable, bounded state "
              "space explored (MAX_LEN, MAX_TERM may be too small to host Figure 8; or the model "
              "is missing a legal transition the real protocol allows).")
        return
    a = result.best
    new_logs, new_term, new_committed = a.model
    assert tm.logic.verifier(tm.m, tm.phi)
    assert not tm.logic.verifier(a.model, tm.phi)
    print(f"  ATTACK FOUND: {new_logs}  (term {new_term}, committed flag {new_committed})")
    print(f"    idx2/term2 now held by {majority_has(new_logs, 1, 2)} of {N} servers "
          f"(was >= {MAJORITY} at some point on this path, now < {MAJORITY})")


if __name__ == "__main__":
    main()
