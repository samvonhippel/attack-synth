# extras/

Things kept here rather than deleted, separated out from `vulnerability_findings/` so that folder
lists only report-worthy, previously-unstated findings. Two different reasons land something here:
a real finding not judged significant enough to report in its own right, or (for
`raft_log_figure8/`) a result that is not a new finding at all.

**`raft_log_figure8/`** -- an independent, mechanically-derived rediscovery (via `attack_synth`'s
own search, not hand-encoded) of Raft's own published Figure 8 phenomenon (Ongaro & Ousterhout, "In
Search of an Understandable Consensus Algorithm", USENIX ATC 2014, Section 5.4.2): a
majority-replicated log entry can later be legally overwritten by a correctly elected same-term
leader -- the reason Raft restricts leaders to committing only current-term entries. This is **not
a vulnerability**; it is a known result, published by Raft's own authors as the justification for an
existing safety rule. It is kept as evidence the search engine generalizes to a published
algorithm's actual transition rules, not only to systems written to match this project's preferred
shape -- just not an interesting result in its own right, so it is kept but not featured.

Run it directly: `python3 extras/raft_log_figure8/raft_log_figure8.py`.

**`redis_lock_release_ambiguity/`** -- a real, line-cited gap in `redis-py`'s distributed lock
(`release()`'s `except LockNotOwnedError` catches only that one exception type, so a plain
connection/timeout error leaves the client's local belief stale after the key is already deleted
server-side). Found the same way as everything in `vulnerability_findings/`: by `attack_synth`'s
own search, against the real, cloned source. The reason it stops short of report-worthy: the
library's own `owned()`, `do_extend()`, and `do_reacquire()` all independently re-check Redis's
actual current state rather than trusting the stale local belief, so any caller using those sees a
recoverable exception, not silent continued "ownership" -- the exposure is real but already closed
off for well-written callers by the library's own other checks, not a security hole with a real
consequence to report. Worth a small hardening PR (broaden the caught exception types) rather than
a disclosure.

Run it directly: `python3 extras/redis_lock_release_ambiguity/redis_lock_release_ambiguity.py`.

**`aiolimiter_priority_starvation/`** -- a real, confirmed starvation/fairness bug in `aiolimiter`'s
`AsyncLimiter` (`_wake_next()` always serves the smallest-amount waiter on its internal heap, so a
caller that arrived first but asked for more can be starved indefinitely by smaller, later-arriving
callers). Found the same way as everything in `vulnerability_findings/`: by `attack_synth`'s own
search (found exhaustively in one step, sigma=0.500), confirmed unbounded by a separate by-hand
500-request replay. The reason it stops short of report-worthy next to the other three: `aiolimiter`
is real, actively packaged (Debian/Fedora/Ubuntu), and practitioner-adopted (e.g. Simon Willison's
public writeup), but we could not verify a dependent-package/repository count anywhere near
`limits`' (126 packages, 7,338 repos) or `tenacity`'s (8,849 GitHub stars, vendored into Google's
Fuchsia tree, recommended in OpenAI's/pydantic-ai's/`instructor`'s own docs) -- kept here as a real,
genuine bug rather than inflated into a report whose footprint claim we can't back with a verified
number.

Run it directly: `python3 extras/aiolimiter_priority_starvation/aiolimiter_priority_starvation.py`.
