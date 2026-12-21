# extras/

Findings that are real, but not judged significant enough to report as a vulnerability in their
own right -- kept here rather than deleted, separated out from `vulnerability_findings/` so that
folder lists only report-worthy findings.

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
