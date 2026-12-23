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

(`aiolimiter_priority_starvation/` previously lived here pending footprint verification; it has
since been confirmed as real, actively packaged (Debian/Fedora/Ubuntu) and is now a full report in
`vulnerability_findings/aiolimiter_priority_starvation/`.)

**`demos_run_output_sample.txt`** -- a saved transcript from one past run of `demos.py` (the
duality table over LTL/CTL/DEL/STL/PCTL). Moved here from the repo root, where it was stale,
unreferenced clutter: `demos.py` is re-run fresh by `experiments/run_all.py` and its README, so
nothing in the paper depends on this file; it is kept only as a human-readable sample of what that
output looks like.

**`tools_run_output_sample.txt`** -- the same kind of thing, for `tools/run_all.py` (the nine
tool-generality instances). Moved here from `tools/`, for the same reason: it was stale and
unreferenced, since `tools/run_all.py` is re-run fresh by `experiments/run_all.py`.
