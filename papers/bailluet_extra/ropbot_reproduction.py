"""
papers/bailluet_extra/ropbot_reproduction.py -- independently running the *real* ropbot tool
(K. Zeng et al., "ropbot: Reimaging Code Reuse Attack Synthesis", NDSS 2026), as cited in the ROP
case study (Section III-A, case study 3) and its TODO about not having run ropbot ourselves.

This is NOT a reimplementation: it drives the actual public ropbot source.

## What this reproduces
We do not reproduce ropbot's or ARCANIST's official paper-scale benchmark numbers (the 20.2%
false-positive / 79.7% mmap-timeout figures cited for ARCANIST, or ropbot's own reported
improvement over it) -- that requires the official benchmark dataset, which is hosted on Zenodo
and not reachable from this environment's network allowlist. What we *do* reproduce is ropbot's
basic capability on a real, local synthesis task of the same shape as its "facefeed"/"mmap"
benchmark family (call a target function with N attacker-controlled register arguments), run with
ropbot's own real gadget-finder and chain-synthesis search, not attack_synth's.

We attempted the same for ARCANIST (Bailluet et al.'s own tool) to get a genuine head-to-head, but
could not get it running here: its synthesizer (`arcanist-synthesizer`) and its binary-lifting
frontend (`arcanist-binaryninja-translator`) both depend on a custom `pysmt` fork hosted only at
`gitlab.inria.fr` (unreachable from this network), and the binary-lifting frontend additionally
requires a commercial Binary Ninja license we do not have. ARCANIST also ships a ropper-based
extractor (`arcanist-ropper-extractor`) that avoids the Binary Ninja dependency, but the top-level
`arcanist_tools` package still requires all four of its sub-packages (including the Binary Ninja
one) to install, and the pysmt dependency blocks the core synthesizer regardless. So only each
paper's own reported figures are cited in the main paper text for the ARCANIST comparison; this
script settles only the "did we run ropbot ourselves" half of the TODO.

## Reproducing this yourself
    git clone https://github.com/sefcom/ropbot.git
    cd ropbot/ropbot    # ropbot's own package is (still) named `angrop` -- it's the NDSS'26
                         # successor of the public angr/angrop project, developed by the same team
    # ropbot pins a specific angr/archinfo/claripy generation (9.2.139) and patches angr's Block
    # class with a `capstone2` property this exact script relies on; current PyPI angr (10.x) does
    # NOT have this patch, so you must install the exact vendored angr, not latest angr:
    #   - the vendored, patched angr/archinfo tarballs are at ../artifact/ropbot/angr.tar.gz and
    #     archinfo.tar.gz in the ropbot repo itself
    #   - pip install --no-deps --no-build-isolation -e <extracted angr.tar.gz>
    #   - pip install --no-deps --no-build-isolation -e <extracted archinfo.tar.gz>
    #   - pip install "cle==9.2.139" "pyvex==9.2.139" "claripy==9.2.139" "ailment==9.2.139" \
    #         "angr-data~=0.1.0" "capstone==5.0.3" "lmdb==2.1.1" "pycparser==2.21" \
    #         "unicorn==2.0.1.post1" CppHeaderParser pyformlang unique_log_filter \
    #         itanium_demangler pwntools
    #   - pip install --no-deps -e .        # installs ropbot's own `angrop` package
    # Then: as --64 -o gadgets_target.o gadgets_target.s && ld -o gadgets_target gadgets_target.o -no-pie
    #       python3 ropbot_reproduction.py gadgets_target
"""
from __future__ import annotations

import sys
import time


def main(binary_path: str = "gadgets_target") -> None:
    import angr
    import angrop  # noqa: F401  (registers proj.analyses.ROP)

    angr.loggers.disable_root_logger()
    import logging
    logging.getLogger("angr").setLevel("ERROR")
    logging.getLogger("angrop").setLevel("ERROR")

    t0 = time.time()
    proj = angr.Project(binary_path, load_options={"auto_load_libs": False})
    rop = proj.analyses.ROP(fast_mode=True, max_sym_mem_access=1)
    rop.find_gadgets(show_progress=False)
    print(f"[{time.time()-t0:.1f}s] ropbot's real gadget_finder found {len(rop.rop_gadgets)} gadgets in {binary_path}")

    sym = proj.loader.find_symbol("target_func")
    if sym is None:
        print("no `target_func` symbol found -- build gadgets_target.s first")
        sys.exit(1)
    target_addr = sym.rebased_addr
    print("target_func at", hex(target_addr))

    t1 = time.time()
    # needs_return=False: we only care that target_func is reached with the right arguments in
    # registers (System V AMD64 rdi/rsi/rdx), not that control returns cleanly afterward.
    chain = rop.func_call(target_addr, [0xDEADBEEF, 0x40, 0x7B], needs_return=False)
    print(f"[{time.time()-t1:.1f}s] ropbot's real chain-synthesis search (func_call) found a chain")
    chain.print_payload_code()

    state = chain.concrete_exec_til_addr(target_addr)
    ok = (
        state.solver.eval(state.regs.rdi) == 0xDEADBEEF
        and state.solver.eval(state.regs.rsi) == 0x40
        and state.solver.eval(state.regs.rdx) == 0x7B
    )
    print("concretely executed chain reaches target_func with PC =", state.ip)
    print("RDI =", state.regs.rdi, " RSI =", state.regs.rsi, " RDX =", state.regs.rdx)
    print("VERIFIED CORRECT ARGS:", ok)
    assert ok, "synthesized chain did not deliver the intended register state"


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "gadgets_target")
