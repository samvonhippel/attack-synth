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
