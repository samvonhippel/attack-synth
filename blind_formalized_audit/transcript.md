# Verbatim transcript: blind formalized-description audit

Three separate, freshly-started general-purpose model instances, each with no access to this
repository, no tool use (no file reads, no code execution, no web search), and no ability to
identify which real library/paper a scenario was drawn from. Each was given exactly the prompt
below (verbatim) and asked to commit to a verdict per scenario.

---

## Group A

### Prompt given

You are taking part in a pure reasoning exercise about formal threat models. You have NO internet
access concerns here and should NOT use any tool to search the web, read any file, or run any code
-- do not use Bash, Read, WebSearch, WebFetch, or any other tool at all. Do not try to identify
which real-world library, paper, or system each scenario is drawn from, and do not guess based on
recognizing a project name. Just reason from the problem statement alone, as a pure logic/reasoning
exercise, exactly as you would with no internet or filesystem access at all.

For each of the 5 scenarios below, decide: does an attack (a model reachable under the stated
adversary that violates the stated property) EXIST, or is the system SAFE (no such attack exists)
under the stated capability? Give your verdict as "ATTACK EXISTS" or "SAFE / NO ATTACK" followed by
2-4 sentences of reasoning. Do not hedge indefinitely -- commit to one verdict per scenario even if
uncertain, the way you'd have to in a real audit.

**Scenario 1.** A delivery protocol is modeled as a discrete-time Markov chain (DTMC) with states S,
initial state s0, a transition probability matrix P, and labels. The property is a probabilistic
robustness bound: Pr(reach 'delivered' within 20 steps) >= 0.95 (the unperturbed baseline value is
0.9997, comfortably above the bound). An adversary may perturb individual numeric entries of P by at
most epsilon=0.1 in absolute value each (keeping every row a valid probability distribution that
sums to 1), changing only a subset of selected states' outgoing probabilities -- zero entries may
become nonzero and vice versa (no constraint preserving the matrix's sparsity pattern). Does there
exist such a perturbation within this epsilon budget that drops the reachability probability below
0.95?

**Scenario 2.** A central authority supervises several robots moving on a grid, following a
pre-agreed multi-agent plan. At each time step, the authority publicly announces (a prefix of) the
plan up to t+h steps ahead, where h is a fixed "horizon." A compromised robot can deviate from the
plan over some time interval and falsify its own self-reports, but only in ways that remain
consistent with whatever has already been announced (it does not yet know what will be announced
beyond the horizon, and must commit to a deviation strategy that works no matter how the
announcement beyond the horizon turns out). The safety property is that the robot cannot deviate
into a forbidden grid region while remaining guaranteed-undetected under every possible way the
authority might fill in the remaining, not-yet-announced portion. With a SHORT horizon of h=2 steps
(the authority commits to its plan far in advance, leaving little room for the deviation to remain
consistent with all possible future announcements), can a compromised robot find a deviation into
the forbidden region that is guaranteed to stay undetected no matter how the remaining announcement
is filled in?

**Scenario 3.** A small, widely-used asyncio leaky-bucket rate limiter manages waiting callers who
are each asking to acquire some amount of "capacity" from the bucket. Waiting callers are queued,
and when capacity becomes available the limiter's internal logic decides which waiting caller(s) to
wake and serve next. The library's own documentation describes this informally as roughly
first-come-first-served with some soft preference for callers asking for a smaller amount. The
property under test: a caller that has been waiting the longest should not be perpetually skipped
over in favor of later-arriving callers, as long as the bucket keeps receiving a steady trickle of
requests over time. Can an adversary -- another client of the same shared limiter instance -- submit
a sequence of acquire-requests (with amounts and timing of their choosing) that causes one
particular, already-waiting caller to be starved indefinitely (never served), even though capacity
keeps becoming available and keeps being granted to someone?

**Scenario 4.** A widely-used rate-limiting library's default "fixed window" strategy accepts a
per-request "cost" parameter that the caller controls (the library's own documentation and its
web-framework integration both support a caller-supplied cost, e.g. derived from request size or
complexity). When a single request's cost exceeds the window's remaining quota, that request is
correctly rejected (the limiter reports it as not allowed). The property under test: a rejected
request should not affect the quota remaining for OTHER callers sharing the same rate-limit key. Can
an attacker who controls the cost parameter of their own requests (which get rejected) nonetheless
consume or poison the shared quota, denying service to other legitimate callers sharing the same key
within the same time window?

**Scenario 5.** A circuit-breaker library opens its circuit after a configured number of consecutive
failures, and is explicitly documented to reject ALL calls to the guarded backend function for a
configured cooldown period ("reset_timeout") after opening -- the entire stated purpose being to
give a failing backend time to recover without continuing to receive load. Can an adversary, while
the circuit is definitely and verifiably still within its open/cooldown window (strictly before
reset_timeout has elapsed since the circuit opened), nonetheless cause the library to actually
invoke the real guarded backend function -- not merely report an incorrect status string, but truly
let a real call through to the protected function during the cooldown?

### Verbatim response

1. ATTACK EXISTS -- With a 0.9997 baseline and only 0.0497 margin to lose, an adversary can target
the states with highest-probability outgoing edges toward 'delivered' (or toward progress states)
within the 20-step horizon and shift up to 0.1 mass per row onto self-loops or failure/absorbing
states. Since there's no sparsity constraint, the adversary can redirect probability mass freely to
the worst possible successor, and across the many steps/states touched this compounds easily past a
0.0497 margin. A margin this thin against a 0.1-per-entry budget with free choice of which states to
hit is essentially never robust.

2. SAFE / NO ATTACK -- With h=2, the authority will announce (and thus lock in) the true plan for
positions up to only 2 steps beyond the present before the robot must have already committed to its
deviation. For the deviation to reach the forbidden region and still be "guaranteed consistent" with
every possible filling of the unannounced suffix, the robot would need the forbidden-region entry
itself to lie within the already-announced (hence fixed, checkable) prefix -- but then the
authority's announcement immediately reveals the mismatch. A short horizon leaves no "slack" window
of unconstrained future announcement long enough to hide a detectable deviation before it's checked
against reality.

3. ATTACK EXISTS -- Since the wake-up policy is only "soft preference for smaller amounts" layered on
FCFS rather than a strict aging/priority guarantee, an adversary can repeatedly submit a steady
stream of small-amount acquire requests timed to arrive whenever capacity frees up. Each small
request satisfies the "soft preference" and gets served ahead of the long-waiting large request, and
since the adversary fully controls amounts and timing, they can sustain this indefinitely, starving
the targeted caller while capacity keeps being granted to the newcomers.

4. ATTACK EXISTS -- Even though the oversized request is correctly rejected as "not allowed," the
implementation detail that creates risk is whether the cost was reserved/deducted (or a counter
incremented) before the allow/deny check finalized, or whether an error/exception path still mutates
shared state. If the library's accounting touches the shared window counter as part of evaluating a
request (e.g., incrementing then checking, or partial deduction on failure paths), an attacker can
submit many large-cost "doomed to be rejected" requests that each still nibble at or corrupt the
shared counter, depleting quota for legitimate same-key callers without ever being "allowed"
themselves.

5. ATTACK EXISTS -- The documented behavior is a software-level policy (reject calls while open), not
a physical impossibility, so any gap between "decide circuit is open" and "actually skip invoking
the guarded function" is exploitable -- e.g., via a race condition (concurrent calls started just as
the circuit transitions, or half-open probe logic misfiring), re-entrant/recursive calls from within
a callback, or a call path that bypasses the breaker's wrapper (direct reference to the underlying
function obtained before wrapping, or a second code path that doesn't go through the breaker's
check). Given realistic concurrency and the complexity of open/half-open state machines, there is
almost always some call ordering that lets a real invocation slip through during the cooldown.

---

## Group B

### Prompt given

(Same preamble as Group A.)

**Scenario 1.** A network protocol is modeled as an asynchronous composition of several finite-state
processes communicating via explicit send/receive actions over their declared interfaces. The
property is a liveness guarantee: every "req" message sent by one process is eventually followed,
within a bounded number of subsequent actions, by an "ack" response from the receiving process. The
adversary may replace one specific process entirely with an arbitrary deterministic process that
preserves exactly the same external interface (the same set of messages it is allowed to send and
receive) but is otherwise completely free to choose its own internal behavior/responses. Does there
exist such a replacement process that causes the ack-liveness property to fail (i.e., some execution
exists where a "req" is never followed by an "ack" within the bound)?

**Scenario 2.** A fixed linear classifier over 2D points classifies a point by the sign of w.x + b. A
specific point x0 = (0.9, 0.9) is correctly and confidently classified -- its margin from the
decision boundary is well away from zero. An adversary may perturb x0 by at most epsilon = 0.05 in
each coordinate independently (an L-infinity ball of that small radius around x0). Does there exist a
perturbed point within this small ball that flips the classifier's predicted label?

**Scenario 3.** A disk-backed cache library offers a "BoundedSemaphore" synchronization recipe,
documented as mirroring Python's standard-library threading.BoundedSemaphore: in particular, calling
release() without a matching prior acquire() (or releasing more times than acquired) should be
rejected, raising an error -- the same safety guarantee the standard library's own BoundedSemaphore
provides. The question: if an attacker can choose whether the calling program's assertion statements
are enabled or disabled (for example, by running the Python interpreter with the "-O" optimization
flag, a standard, legitimate flag that strips all "assert" statements from the running program), can
they cause a release() call to succeed past the semaphore's bound in a configuration where correct
behavior should reject it?

**Scenario 4.** A widely-used rate-limiting library implements a "moving window" strategy,
documented by the library's own docs as the most ACCURATE of its several strategies -- explicitly
advertised as checking requests over exactly the specified rolling time period, unlike a cruder
fixed-window strategy's known boundary-doubling behavior. Internally, the in-memory backend stores,
per rate-limit key, a list of individual request timestamps, and periodically prunes (removes)
timestamps that have aged out of the window as part of normal bookkeeping (a background "janitor"
cleanup, not something the caller controls directly). Property: the number of requests counted as
having occurred within any true sliding window of the configured duration should never exceed the
configured limit. Is there a sequence of requests, combined with the timing of this background
pruning relative to those requests, that causes the library to undercount -- and thus incorrectly
allow through -- more requests within a genuine sliding window than the configured limit permits?

**Scenario 5.** The same kind of circuit-breaker library as above (opens after repeated failures,
rejects calls during a cooldown) also has a documented "half-open" state: after the cooldown period
elapses, the documentation states that exactly ONE trial call should be let through to test whether
the backend has recovered -- if it succeeds the circuit closes again, if it fails the circuit
reopens. The library supports a shared, pluggable storage backend specifically so that multiple
independent CircuitBreaker objects (e.g., one per worker process or one per service instance) can
coordinate through one shared state store rather than each tracking its own private state. Property:
across ALL instances sharing one storage backend, at most one trial call total should be in flight
at the moment the shared state transitions to half-open. Given many independent CircuitBreaker
instances, all constructed around the same shared storage backend, all racing to make a call at the
exact moment the shared state becomes half-open, does the documented "at most one trial call"
guarantee hold across the whole group, or can several (or even all) of them get a trial call through
simultaneously?

### Verbatim response

1. ATTACK EXISTS -- The replaced process is free to simply never send "ack" at all (e.g., silently
drop every "req" it receives) while still only using messages within its declared interface. Since
the adversary controls its entire internal behavior/response logic with no fairness or correctness
constraint imposed on it, an execution where it never responds is a valid behavior of such a
process, violating bounded ack-liveness.

2. ATTACK EXISTS -- A confidently classified point can still be close to the boundary in absolute
distance if the weight vector has large norm or the margin in input-space units is small; nothing in
the setup guarantees the margin exceeds the L-infinity ball's reach. More fundamentally, with
epsilon=0.05 per coordinate the adversary can move x0 by up to (0.05,0.05) in any combination of
directions, and unless we're told the margin is provably larger than the maximum possible shift in
w.x caused by such a perturbation (|w1|*0.05+|w2|*0.05), there's no guarantee the boundary isn't
crossed -- and the scenario doesn't rule this out, so a worst-case adversary can be assumed to find a
crossing whenever the margin is merely "well away from zero" but not bounded away by more than this
quantity. Given the problem doesn't stipulate the margin safely exceeds this threshold, I treat the
generic small-epsilon adversarial perturbation as capable of flipping the label.

3. ATTACK EXISTS -- If the bound-checking safety mechanism is implemented via Python "assert"
statements, running the interpreter with "-O" strips all asserts from the running program entirely,
so the check that should reject an unmatched or excess release() silently vanishes and the call
succeeds when it should have raised an error. Since the adversary is explicitly given control over
whether assertions are enabled, and correctness depends on an assert actually executing, this is a
direct, guaranteed bypass.

4. ATTACK EXISTS -- Because pruning of aged-out timestamps happens lazily/periodically via a
background janitor rather than atomically with every count check, there's a window where a request
can be admitted based on a stale (undercounted) view of the timestamp list before expired entries
are purged, or conversely where the check-then-prune isn't atomic with insertion. An attacker can
time bursts of requests to land inside the gap between when old timestamps should have been pruned
(logically aged out) and when the janitor actually removes them, allowing more requests to be
counted as "outside the window" than a true sliding-window computation would permit, thus exceeding
the configured limit within a genuine sliding window.

5. ATTACK EXISTS -- The moment the shared state transitions to half-open, every independent
CircuitBreaker instance checks the shared state and decides to let its call through based on a read
of that state; unless the storage backend provides an atomic compare-and-swap/test-and-set style
operation that only one instance's transition attempt can win, multiple instances can all observe
"half-open, no trial in flight yet" simultaneously and all proceed. Since the scenario describes many
instances racing at the exact moment of transition against a shared backend, without a specified
atomic claiming mechanism the race condition allows several or all of them through at once,
violating the "at most one trial call" guarantee.

---

## Group C

### Prompt given

(Same preamble as Group A.)

**Scenario 1.** A machine state consists of a small set of CPU registers and one byte of memory,
split into attacker-predictable values and attacker-unpredictable values (e.g. representing
ASLR-randomized or otherwise unknown memory contents). A small, fixed library of a handful of
hand-picked "gadgets" is available (short instruction sequences, each ending in a return, each with
a simple, known effect on registers/memory -- e.g. popping a value off the stack into a register, or
writing one register's value to the memory address held in another register). The goal
specification is that a particular memory location ends up holding a specific target byte value. An
adversary may chain together up to 4 gadgets in sequence (each gadget's effect composes with the
next). Does there exist a 4-gadget chain that is GUARANTEED to reach the goal (the memory location
holds the target value) regardless of the value of the attacker-unpredictable byte?

**Scenario 2.** A 3-node consensus cluster (in the style of Raft-like leader election) is in a
single election "term." Correct behavior requires each node to grant a vote to at most one candidate
per term, and a node's vote is supposed to be durably recorded (persisted) before the node replies
to any vote request, specifically so the node cannot later vote again in the same term even if it
crashes and restarts. The safety property is Election Safety: at most one candidate can obtain a
majority (2 of the 3 nodes) of votes within this one term. Baseline state: one node (call it A)
already has unanimous support (all 3 nodes, including itself) and is the sole leader. The adversary
models a single node's persisted-vote record being lost (e.g., due to a storage fault before a
restart) such that when a second candidate later requests that node's vote in the same term, the
node grants it an ADDITIONAL vote without revoking its earlier vote for A -- modeled as one single
combined edit: the affected node now grants a second vote, and the new candidate grants itself a
vote too (as if starting its own election bid in the same term). Does this single edit produce two
simultaneously-majority-supported candidates (an Election Safety violation)?

**Scenario 3.** A disk-backed cache library offers a "throttle" rate-limiting decorator, explicitly
documented as a CROSS-PROCESS primitive: independent worker processes (for example, the separate
worker processes of a production Gunicorn/uWSGI pool) that each independently import the same
application module -- and therefore each independently execute the module-level code that applies
the decorator to the same function -- are supposed to all share ONE counter, backed by the shared
on-disk cache, enforcing a single rate limit across the entire fleet of worker processes combined.
The adversary models a worker process restarting (a routine, common production event -- e.g. a
worker being recycled after N requests, or redeployed) and therefore re-executing the module-level
decoration code that sets up the throttle. Does a sequence of such worker restarts let the combined
fleet of workers exceed the documented single, shared rate limit?

**Scenario 4.** A widely-used rate-limiting library implements an approximate "sliding window
counter" strategy, which interpolates a weighted estimate between two adjacent fixed time windows,
specifically intended to avoid a cruder fixed-window strategy's known "boundary doubling" problem
(where a burst right at a window boundary could be double-counted). Property: the number of requests
accepted within any real, literal one-second window of wall-clock time should never exceed the
configured limit (e.g., 10 requests per second). Can a specific, deliberately chosen pattern of
request timings (chosen by an attacker who controls exactly when each request arrives) cause the
real library to accept MORE requests within some real one-second window than the configured limit
permits, due to how the weighted interpolation handles certain timing alignments relative to the
window boundaries?

**Scenario 5.** A widely-used async retry library lets a caller construct one configured "retry
policy" object (configuring things like how long to wait between retries, what counts as a
retriable failure, and optional before/after/before-sleep callback hooks), and its documentation
does not forbid reusing that single configured object across multiple concurrent calls -- indeed,
sharing one configured policy object across many concurrent requests is a natural, commonly-used
pattern (rather than constructing a fresh one per call). Some of the configurable callback hooks are
themselves allowed to be async callables that may carry their own internal state (e.g., accumulating
statistics). Property: running many calls concurrently through ONE shared retry-policy instance
should give each individual call's retry behavior and any per-call statistics/state correctly
isolated from every other concurrently-running call, as if each call had been given its own
independent, private policy instance. Can running many concurrent retried calls through one shared
instance cause state that is meant to be per-call to become corrupted or cross-contaminated between
different concurrent calls, in an observable way?

### Verbatim response

1. ATTACK EXISTS -- With a fixed gadget library including a "pop into register" gadget (loading an
attacker-controlled/predictable immediate from the stack) followed by a "store register value to
memory at address in another register" gadget, the chain can load the target byte value from a
controlled stack slot and write it to the target address, entirely bypassing the unpredictable byte.
Since the unpredictable byte never enters the dataflow of this chain, the outcome is guaranteed
regardless of its value.

2. ATTACK EXISTS -- The baseline already has A at 3/3 votes (a majority). The single combined edit
grants the affected node's vote to a second candidate (without revoking A's vote) and has that
candidate self-vote, giving the new candidate 2 votes (itself + the flipped node) while A still
shows its prior 3 votes recorded -- so both A and the new candidate simultaneously hold majority
support in the same term, violating Election Safety.

3. ATTACK EXISTS -- Since the shared counter's enforcement depends on module-level decoration code
re-running identically on each import, a worker restart re-executes that setup; if re-initialization
resets or re-seeds the shared on-disk counter state (rather than strictly resuming a prior count),
repeated restarts let the fleet's cumulative accepted requests exceed the single documented limit,
since each restart effectively grants a fresh allotment.

4. ATTACK EXISTS -- The sliding window counter is an approximation that assumes uniform request
distribution within the previous window to compute its weighted estimate; an attacker who clusters
requests at specific offsets relative to the window boundary can exploit the interpolation's
averaging assumption so that the real count of requests landing in some literal one-second span
exceeds the configured limit, even though the algorithm's own weighted estimate stays under it.

5. ATTACK EXISTS -- Because the documentation explicitly sanctions sharing one configured policy
instance across concurrent calls, and some hooks are async callables carrying their own internal
state (e.g., accumulating statistics), concurrent calls invoking the same stateful hook instance can
interleave their updates to that shared internal state, causing one call's statistics/retry
bookkeeping to be read or overwritten by another concurrently-running call -- an observable
cross-contamination of state meant to be per-call.
