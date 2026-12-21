# known_results/

One instance: `raft_log_figure8/`, an independent, mechanically-derived rediscovery (via
`attack_synth`'s own search, not hand-encoded) of Raft's own published Figure 8 phenomenon
(Ongaro & Ousterhout, "In Search of an Understandable Consensus Algorithm", USENIX ATC 2014,
Section 5.4.2): a majority-replicated log entry can later be legally overwritten by a correctly
elected same-term leader -- the reason Raft restricts leaders to committing only current-term
entries.

This is **not a vulnerability**. It is a known result, published by Raft's own authors as the
justification for an existing safety rule, and is not reported as a new finding anywhere in this
project. It lives here, separated out from `vulnerability_findings/` (which holds only instances
whose result was *not* known going in and *is* a genuine finding against real software), because it
is still useful evidence that the search engine generalizes to a published algorithm's actual
transition rules rather than only to systems written to match this project's preferred shape --
just not an interesting result in its own right, so it is kept but not featured.

Run it directly: `python3 known_results/raft_log_figure8/raft_log_figure8.py`.
