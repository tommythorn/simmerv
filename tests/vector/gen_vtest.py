#!/usr/bin/env python3
"""Generate a bare-metal RVV 1.0 differential test.

The emitted assembly runs a long list of vector instructions, dumping the whole
vector register file, a scratch memory area and the vector CSRs after each one.
The same binary runs on simmerv and on QEMU's virt machine (identical memory
map: NS16550A at 0x10000000, syscon at 0x100000, RAM at 0x80000000), so the two
transcripts can simply be diffed.

Usage: gen_vtest.py > vtest.S
"""

import sys

# ── the tests ────────────────────────────────────────────────────────────────
#
# Each entry is (sew, lmul, avl, vxrm, prep, insn).  `prep` runs after the
# vsetvli and before the instruction under test; it is used to build safe index
# vectors and to set up scalar operands.
#
# Register conventions inside a test:
#   a0  = scratch (4 KiB, writable, pre-filled with pseudo-random bytes)
#   a1  = a second scratch pointer, 64 bytes in
#   a2  = a small scalar operand
#   ft0 = a floating-point scalar operand
# v0 holds pseudo-random bits, so it is a mixed mask; v1..v31 likewise.

TESTS = []


def t(insn, sew=32, lmul="m1", avl=7, vxrm=0, prep=()):
    TESTS.append((sew, lmul, avl, vxrm, list(prep), insn))


def widths(insn_fmt, **kw):
    """Emit one test per SEW."""
    for sew in (8, 16, 32, 64):
        t(insn_fmt, sew=sew, **kw)


# ── configuration ────────────────────────────────────────────────────────────
for sew in (8, 16, 32, 64):
    for lmul in ("mf8", "mf4", "mf2", "m1", "m2", "m4", "m8"):
        t(f"vsetvli t1, t0, e{sew}, {lmul}, ta, ma", sew=sew, avl=13)
        t(f"vsetvli t1, t0, e{sew}, {lmul}, tu, mu", sew=sew, avl=1)
t("vsetivli t1, 5, e32, m2, ta, ma")
t("vsetivli t1, 31, e8, m1, tu, ma")
t("li t2, 0xd1\n\tvsetvl t1, t0, t2")
t("li t2, 0\n\tvsetvl t1, t0, t2")
# rs1=x0, rd!=x0 asks for VLMAX; both x0 keeps vl.
t("vsetvli t1, x0, e16, m2, ta, ma")
t("vsetvli x0, x0, e16, m2, ta, ma")
# An unsupported SEW/LMUL ratio must set vill.
t("vsetvli t1, t0, e64, mf8, ta, ma")

# ── OPIVV / OPIVX / OPIVI ────────────────────────────────────────────────────
for op in ("vadd", "vsub", "vand", "vor", "vxor", "vminu", "vmin", "vmaxu", "vmax",
           "vsaddu", "vsadd", "vssubu", "vssub", "vsll", "vsrl", "vsra", "vsmul",
           "vssrl", "vssra", "vmseq", "vmsne", "vmsltu", "vmslt", "vmsleu", "vmsle"):
    widths(f"{op}.vv v1, v2, v3")
    widths(f"{op}.vx v1, v2, a2")
# The .vi immediate is sign-extended for most operations but zero-extended
# for the shifts, whose assembler syntax only accepts 0..31.
for op in ("vadd", "vand", "vor", "vxor", "vsaddu", "vsadd", "vmseq", "vmsne",
           "vmsleu", "vmsle", "vmsgtu", "vmsgt", "vrsub"):
    widths(f"{op}.vi v1, v2, 5")
    widths(f"{op}.vi v1, v2, -3")
for op in ("vsll", "vsrl", "vsra", "vssrl", "vssra"):
    widths(f"{op}.vi v1, v2, 3")
    widths(f"{op}.vi v1, v2, 29")
widths("vrsub.vx v1, v2, a2")
widths("vmsgtu.vx v1, v2, a2")
widths("vmsgt.vx v1, v2, a2")
# fixed-point rounding modes
for rm in range(4):
    t("vssrl.vi v1, v2, 3", vxrm=rm)
    t("vssra.vi v1, v2, 3", vxrm=rm)
    t("vsmul.vv v1, v2, v3", vxrm=rm)
    t("vnclip.wi v1, v2, 3", vxrm=rm)
    t("vnclipu.wi v1, v2, 3", vxrm=rm)
    t("vaadd.vv v1, v2, v3", vxrm=rm)
    t("vaaddu.vv v1, v2, v3", vxrm=rm)
    t("vasub.vv v1, v2, v3", vxrm=rm)
    t("vasubu.vv v1, v2, v3", vxrm=rm)
# masked forms
for op in ("vadd.vv v1, v2, v3", "vsub.vx v1, v2, a2", "vand.vi v1, v2, 7",
           "vmseq.vv v1, v2, v3", "vmul.vv v1, v2, v3", "vmacc.vv v1, v2, v3"):
    widths(f"{op}, v0.t")
# carry / borrow
for op in ("vadc.vvm v1, v2, v3, v0", "vadc.vxm v1, v2, a2, v0",
           "vadc.vim v1, v2, 5, v0", "vsbc.vvm v1, v2, v3, v0",
           "vsbc.vxm v1, v2, a2, v0"):
    widths(op)
for op in ("vmadc.vvm v1, v2, v3, v0", "vmadc.vv v1, v2, v3",
           "vmadc.vim v1, v2, 5, v0", "vmsbc.vvm v1, v2, v3, v0",
           "vmsbc.vv v1, v2, v3", "vmsbc.vxm v1, v2, a2, v0"):
    widths(op)
# merge and move
for op in ("vmerge.vvm v1, v2, v3, v0", "vmerge.vxm v1, v2, a2, v0",
           "vmerge.vim v1, v2, -5, v0", "vmv.v.v v1, v3", "vmv.v.x v1, a2",
           "vmv.v.i v1, -7"):
    widths(op)
# narrowing shifts and clips
# vs1 must not overlap the double-width vs2 group (which is {v2,v3} here).
for op in ("vnsrl.wv", "vnsra.wv", "vnclipu.wv", "vnclip.wv"):
    for sew in (8, 16, 32):
        t(f"{op} v1, v2, v4", sew=sew)
for op in ("vnsrl.wi", "vnsra.wi", "vnclipu.wi", "vnclip.wi"):
    for sew in (8, 16, 32):
        t(f"{op} v1, v2, 6", sew=sew)
for op in ("vnsrl.wx", "vnsra.wx", "vnclipu.wx", "vnclip.wx"):
    for sew in (8, 16, 32):
        t(f"{op} v1, v2, a2", sew=sew)
# gather, slides and compress
widths("vrgather.vv v1, v2, v3")
widths("vrgather.vx v1, v2, a2")
widths("vrgather.vi v1, v2, 3")
for sew in (8, 16, 32, 64):
    t("vrgatherei16.vv v1, v4, v8", sew=sew)
widths("vslideup.vx v1, v2, a2")
widths("vslideup.vi v1, v2, 2")
widths("vslidedown.vx v1, v2, a2")
widths("vslidedown.vi v1, v2, 2")
widths("vslide1up.vx v1, v2, a2")
widths("vslide1down.vx v1, v2, a2")
widths("vcompress.vm v1, v2, v3")
# whole-register move
for nr in (1, 2, 4, 8):
    t(f"vmv{nr}r.v v8, v16")
# widening reductions
for sew in (8, 16, 32):
    t(f"vwredsum.vs v1, v2, v3", sew=sew)
    t(f"vwredsumu.vs v1, v2, v3", sew=sew)

# ── OPMVV / OPMVX ────────────────────────────────────────────────────────────
for op in ("vredsum", "vredand", "vredor", "vredxor", "vredminu", "vredmin",
           "vredmaxu", "vredmax"):
    widths(f"{op}.vs v1, v2, v3")
for op in ("vdivu", "vdiv", "vremu", "vrem", "vmulhu", "vmul", "vmulhsu", "vmulh"):
    widths(f"{op}.vv v1, v2, v3")
    widths(f"{op}.vx v1, v2, a2")
for op in ("vmadd", "vnmsub", "vmacc", "vnmsac"):
    widths(f"{op}.vv v1, v2, v3")
    widths(f"{op}.vx v1, a2, v3")
for op in ("vaaddu", "vaadd", "vasubu", "vasub"):
    widths(f"{op}.vv v1, v2, v3")
    widths(f"{op}.vx v1, v2, a2")
widths("vslide1up.vx v1, v2, a2")
widths("vslide1down.vx v1, v2, a2")
t("vmv.x.s t1, v2")
for sew in (8, 16, 32, 64):
    t("vmv.x.s t1, v2", sew=sew)
    t("vmv.s.x v1, a2", sew=sew)
    t("vcpop.m t1, v2", sew=sew)
    t("vfirst.m t1, v2", sew=sew)
    t("vcpop.m t1, v2, v0.t", sew=sew)
    t("vfirst.m t1, v2, v0.t", sew=sew)
for f in (2, 4, 8):
    for sew in (8, 16, 32, 64):
        if sew // f >= 8:
            t(f"vzext.vf{f} v1, v2", sew=sew)
            t(f"vsext.vf{f} v1, v2", sew=sew)
for op in ("vmsbf.m", "vmsof.m", "vmsif.m"):
    widths(f"{op} v1, v2")
    widths(f"{op} v1, v2, v0.t")
widths("viota.m v1, v2")
widths("vid.v v1")
widths("vid.v v1, v0.t")
for op in ("vmand", "vmnand", "vmandn", "vmxor", "vmor", "vmnor", "vmorn", "vmxnor"):
    t(f"{op}.mm v1, v2, v3")
# widening integer
for op in ("vwaddu", "vwadd", "vwsubu", "vwsub"):
    for sew in (8, 16, 32):
        t(f"{op}.vv v4, v2, v3", sew=sew)
        t(f"{op}.vx v4, v2, a2", sew=sew)
        t(f"{op}.wv v4, v6, v3", sew=sew)
        t(f"{op}.wx v4, v6, a2", sew=sew)
for op in ("vwmulu", "vwmulsu", "vwmul"):
    for sew in (8, 16, 32):
        t(f"{op}.vv v4, v2, v3", sew=sew)
        t(f"{op}.vx v4, v2, a2", sew=sew)
for op in ("vwmaccu", "vwmacc", "vwmaccsu"):
    for sew in (8, 16, 32):
        t(f"{op}.vv v4, v2, v3", sew=sew)
        t(f"{op}.vx v4, a2, v3", sew=sew)
for sew in (8, 16, 32):
    t(f"vwmaccus.vx v4, a2, v3", sew=sew)

# ── OPFVV / OPFVF ────────────────────────────────────────────────────────────
FSEW = (16, 32, 64)
for op in ("vfadd", "vfsub", "vfmul", "vfdiv", "vfmin", "vfmax",
           "vfsgnj", "vfsgnjn", "vfsgnjx"):
    for sew in FSEW:
        t(f"{op}.vv v1, v2, v3", sew=sew)
        t(f"{op}.vf v1, v2, ft0", sew=sew)
for sew in FSEW:
    t(f"vfrdiv.vf v1, v2, ft0", sew=sew)
    t(f"vfrsub.vf v1, v2, ft0", sew=sew)
for op in ("vfmadd", "vfnmadd", "vfmsub", "vfnmsub",
           "vfmacc", "vfnmacc", "vfmsac", "vfnmsac"):
    for sew in FSEW:
        t(f"{op}.vv v1, v2, v3", sew=sew)
        t(f"{op}.vf v1, ft0, v3", sew=sew)
for op in ("vmfeq", "vmfle", "vmflt", "vmfne"):
    for sew in FSEW:
        t(f"{op}.vv v1, v2, v3", sew=sew)
        t(f"{op}.vf v1, v2, ft0", sew=sew)
for op in ("vmfgt", "vmfge"):
    for sew in FSEW:
        t(f"{op}.vf v1, v2, ft0", sew=sew)
for sew in FSEW:
    t(f"vfsqrt.v v1, v2", sew=sew)
    t(f"vfrsqrt7.v v1, v2", sew=sew)
    t(f"vfrec7.v v1, v2", sew=sew)
    t(f"vfclass.v v1, v2", sew=sew)
    t(f"vfmv.f.s ft1, v2", sew=sew)
    t(f"vfmv.s.f v1, ft0", sew=sew)
    t(f"vfmv.v.f v1, ft0", sew=sew)
    t(f"vfmerge.vfm v1, v2, ft0, v0", sew=sew)
    t(f"vfredusum.vs v1, v2, v3", sew=sew)
    t(f"vfredosum.vs v1, v2, v3", sew=sew)
    t(f"vfredmin.vs v1, v2, v3", sew=sew)
    t(f"vfredmax.vs v1, v2, v3", sew=sew)
    t(f"vfslide1up.vf v1, v2, ft0", sew=sew)
    t(f"vfslide1down.vf v1, v2, ft0", sew=sew)
# conversions
for sew in FSEW:
    for op in ("vfcvt.xu.f.v", "vfcvt.x.f.v", "vfcvt.f.xu.v", "vfcvt.f.x.v",
               "vfcvt.rtz.xu.f.v", "vfcvt.rtz.x.f.v"):
        t(f"{op} v1, v2", sew=sew)
for sew in (16, 32):
    for op in ("vfwcvt.xu.f.v", "vfwcvt.x.f.v", "vfwcvt.f.xu.v", "vfwcvt.f.x.v",
               "vfwcvt.f.f.v", "vfwcvt.rtz.xu.f.v", "vfwcvt.rtz.x.f.v"):
        t(f"{op} v4, v2", sew=sew)
    for op in ("vfncvt.xu.f.w", "vfncvt.x.f.w", "vfncvt.f.xu.w", "vfncvt.f.x.w",
               "vfncvt.f.f.w", "vfncvt.rod.f.f.w", "vfncvt.rtz.xu.f.w",
               "vfncvt.rtz.x.f.w"):
        t(f"{op} v1, v4", sew=sew)
# widening float
for sew in (16, 32):
    for op in ("vfwadd", "vfwsub"):
        t(f"{op}.vv v4, v2, v3", sew=sew)
        t(f"{op}.vf v4, v2, ft0", sew=sew)
        t(f"{op}.wv v4, v6, v3", sew=sew)
        t(f"{op}.wf v4, v6, ft0", sew=sew)
    t(f"vfwmul.vv v4, v2, v3", sew=sew)
    t(f"vfwmul.vf v4, v2, ft0", sew=sew)
    for op in ("vfwmacc", "vfwnmacc", "vfwmsac", "vfwnmsac"):
        t(f"{op}.vv v4, v2, v3", sew=sew)
        t(f"{op}.vf v4, ft0, v3", sew=sew)
    t(f"vfwredusum.vs v4, v2, v3", sew=sew)
    t(f"vfwredosum.vs v4, v2, v3", sew=sew)
# the four rounding modes, on operations that round
for frm in range(5):
    for sew in (32, 64):
        t(f"vfadd.vv v1, v2, v3", sew=sew, prep=[f"csrwi frm, {frm}"])
        t(f"vfdiv.vv v1, v2, v3", sew=sew, prep=[f"csrwi frm, {frm}"])
        t(f"vfcvt.x.f.v v1, v2", sew=sew, prep=[f"csrwi frm, {frm}"])
    t(f"vfncvt.f.f.w v1, v4", sew=32, prep=[f"csrwi frm, {frm}"])

# ── loads and stores ─────────────────────────────────────────────────────────
# EMUL of the index group = (index EEW / SEW) * LMUL; for the SEW=32, LMUL=1
# tests below that is a quarter, a half, one and two respectively.
IDX_EMUL = {8: "mf4", 16: "mf2", 32: "m1", 64: "m2"}


def idx_prep(ieew, sew=32, lmul="m1"):
    """Build a small in-range index vector in v24, at the index element width."""
    return [
        f"vsetvli x0, t0, e{ieew}, {IDX_EMUL[ieew]}, ta, ma",
        "vid.v v24",
        "vsll.vi v24, v24, 2",
        "vand.vi v24, v24, 15",
        f"vsetvli t1, t0, e{sew}, {lmul}, ta, ma",
    ]


IDX = idx_prep(32)
for eew in (8, 16, 32, 64):
    t(f"vle{eew}.v v1, (a0)", sew=eew)
    t(f"vle{eew}.v v1, (a0), v0.t", sew=eew)
    t(f"vse{eew}.v v2, (a0)", sew=eew)
    t(f"vse{eew}.v v2, (a0), v0.t", sew=eew)
    t(f"vlse{eew}.v v1, (a0), a2", sew=eew, prep=["li a2, 12"])
    t(f"vsse{eew}.v v2, (a0), a2", sew=eew, prep=["li a2, 12"])
    t(f"vle{eew}ff.v v1, (a0)", sew=eew)
for ieew in (8, 16, 32, 64):
    t(f"vluxei{ieew}.v v1, (a0), v24", prep=idx_prep(ieew))
    t(f"vloxei{ieew}.v v1, (a0), v24", prep=idx_prep(ieew))
    t(f"vsuxei{ieew}.v v2, (a0), v24", prep=idx_prep(ieew))
    t(f"vsoxei{ieew}.v v2, (a0), v24", prep=idx_prep(ieew))
t("vlm.v v1, (a0)")
t("vsm.v v2, (a0)")
for nr in (1, 2, 4, 8):
    for eew in (8, 16, 32, 64):
        t(f"vl{nr}re{eew}.v v8, (a0)")
    t(f"vs{nr}r.v v8, (a0)")
# segments
for nf in range(2, 9):
    for eew in (8, 32):
        t(f"vlseg{nf}e{eew}.v v8, (a0)", sew=eew, avl=3)
        t(f"vsseg{nf}e{eew}.v v8, (a0)", sew=eew, avl=3)
    t(f"vlsseg{nf}e32.v v8, (a0), a2", sew=32, avl=3, prep=["li a2, 40"])
    t(f"vssseg{nf}e32.v v8, (a0), a2", sew=32, avl=3, prep=["li a2, 40"])
    t(f"vluxseg{nf}ei32.v v8, (a0), v24", sew=32, avl=3, prep=IDX)
    t(f"vsuxseg{nf}ei32.v v8, (a0), v24", sew=32, avl=3, prep=IDX)
# non-unit LMUL arithmetic
for lmul in ("mf2", "m2", "m4"):
    for sew in (8, 32):
        t(f"vadd.vv v4, v8, v12", sew=sew, lmul=lmul, avl=20)
        t(f"vmul.vx v4, v8, a2", sew=sew, lmul=lmul, avl=20)
        t(f"vle{sew}.v v4, (a0)", sew=sew, lmul=lmul, avl=20)
        t(f"vse{sew}.v v4, (a0)", sew=sew, lmul=lmul, avl=20)
        t(f"vrgather.vv v4, v8, v12", sew=sew, lmul=lmul, avl=20)
        t(f"vslidedown.vi v4, v8, 3", sew=sew, lmul=lmul, avl=20)
        # The slides were only ever generated at LMUL=m1, which is how an
        # off-by-one in vslide1down at m4 survived: Tenstorrent's arch tests
        # caught it, this generator did not.
        t(f"vslideup.vx v4, v8, a2", sew=sew, lmul=lmul, avl=20)
        t(f"vslide1up.vx v4, v8, a2", sew=sew, lmul=lmul, avl=20)
        t(f"vslide1down.vx v4, v8, a2", sew=sew, lmul=lmul, avl=20)
        t(f"vslidedown.vx v4, v8, a2", sew=sew, lmul=lmul, avl=20)
# Compares and the scalar-index gathers at LMUL above 1, at every SEW, with a
# full group and a tail: a compare writes every source register's elements
# into the one mask register, and a gather's index may name an element in any
# register of the group, the last element, or one at or past VLMAX.
for lmul in ("m2", "m4", "m8"):
    for sew in (8, 16, 32, 64):
        vlmax = (128 // sew) * int(lmul[1])
        for avl in (vlmax, vlmax // 2 + 3):
            kw = dict(sew=sew, lmul=lmul, avl=avl)
            t("vmseq.vv v1, v8, v8", **kw)
            t("vmsne.vv v1, v8, v16", **kw)
            t("vmsltu.vv v1, v8, v16", **kw)
            t("vmsle.vv v1, v8, v16", **kw)
            t("vmsgt.vx v1, v8, a2", **kw)
            t("vmsgtu.vi v1, v8, -3", **kw)
            t("vmin.vv v24, v8, v16", **kw)
            t("vmaxu.vx v24, v8, a2", **kw)
            t("vrsub.vi v24, v8, 5", **kw)
            t("vrgather.vi v24, v8, 31", **kw)
            for ix in (1, vlmax // 2 + 1, vlmax - 1, vlmax, 300):
                t("vrgather.vx v24, v8, a2", prep=[f"li a2, {ix}"], **kw)
# The multiplies at every LMUL and SEW, masked and not: every element position
# of a register, the high halves' signedness, the accumulations, vsmul in each
# rounding mode, and the widening multiplies and accumulations (EMUL = 2 LMUL).
for lmul in ("mf2", "m1", "m2", "m4"):
    for sew in (8, 16, 32, 64):
        if lmul == "mf2" and sew == 64:
            continue
        vlmax = (128 // sew) * int(lmul[1]) if lmul[1] != "f" else 128 // sew // int(lmul[2])
        kw = dict(sew=sew, lmul=lmul, avl=max(vlmax - 1, 1))
        for m in ("", ", v0.t"):
            for op in ("vmul.vv v24, v8, v16", "vmulh.vv v24, v8, v16", "vmulhu.vx v24, v8, a2",
                       "vmulhsu.vv v24, v8, v16", "vmacc.vv v24, v8, v16", "vnmsac.vx v24, a2, v8",
                       "vmadd.vv v24, v8, v16", "vnmsub.vv v24, v8, v16"):
                t(f"{op}{m}", prep=["li a2, -3"], **kw)
            for rm in range(4):
                t(f"vsmul.vv v24, v8, v16{m}", vxrm=rm, **kw)
            if sew < 64:
                for op in ("vwmul.vv v24, v8, v16", "vwmulu.vx v24, v8, a2", "vwmulsu.vv v24, v8, v16",
                           "vwmacc.vv v24, v8, v16", "vwmaccu.vx v24, a2, v8",
                           "vwmaccsu.vv v24, v8, v16", "vwmaccus.vx v24, a2, v8"):
                    t(f"{op}{m}", prep=["li a2, -3"], **kw)
# The shifts at every LMUL and SEW, masked and not: each form's amount (vs1's element, a scalar
# whose low bits exceed SEW's, the largest immediate), the scaling shifts in each rounding mode, and
# the narrowing shifts and clips at a vl that fills both halves of every destination register.
for lmul in ("mf2", "m1", "m2", "m4"):
    for sew in (8, 16, 32, 64):
        if lmul == "mf2" and sew == 64:
            continue
        vlmax = (128 // sew) * int(lmul[1]) if lmul[1] != "f" else 128 // sew // int(lmul[2])
        kw = dict(sew=sew, lmul=lmul, avl=max(vlmax - 1, 1))
        for m in ("", ", v0.t"):
            for op in ("vsll.vv v24, v8, v16", "vsrl.vx v24, v8, a2", "vsra.vv v24, v8, v16",
                       "vsra.vi v24, v8, 31", "vsll.vi v24, v8, 1", "vsrl.vi v24, v8, 0"):
                t(f"{op}{m}", prep=["li a2, -3"], **kw)
            for rm in range(4):
                t(f"vssrl.vv v24, v8, v16{m}", vxrm=rm, **kw)
                t(f"vssra.vx v24, v8, a2{m}", vxrm=rm, prep=["li a2, 5"], **kw)
            if sew < 64:
                for op in ("vnsrl.wv v24, v8, v16", "vnsra.wx v24, v8, a2", "vnsrl.wi v24, v8, 0",
                           "vnsra.wi v24, v8, 9"):
                    t(f"{op}{m}", prep=["li a2, -3"], **kw)
                for rm in range(4):
                    t(f"vnclipu.wv v24, v8, v16{m}", vxrm=rm, **kw)
                    t(f"vnclip.wx v24, v8, a2{m}", vxrm=rm, prep=["li a2, 3"], **kw)
                    t(f"vnclip.wi v24, v8, 0{m}", vxrm=rm, **kw)
# The widening adds and subtracts at every LMUL whose destination group fits
# (EMUL = 2 LMUL), masked and not, in every form: destination register r takes
# the narrow sources' half r mod 2, and a negative scalar extends by signedness.
for lmul in ("mf4", "mf2", "m1", "m2", "m4"):
    for sew in (8, 16, 32):
        if (lmul == "mf4" and sew > 16) or (lmul == "mf2" and sew > 32):
            continue
        vlmax = (128 // sew) * int(lmul[1]) if lmul[1] != "f" else 128 // sew // int(lmul[2])
        kw = dict(sew=sew, lmul=lmul, avl=max(vlmax - 1, 1))
        for m in ("", ", v0.t"):
            for op in ("vwaddu", "vwadd", "vwsubu", "vwsub"):
                t(f"{op}.vv v24, v8, v16{m}", **kw)
                t(f"{op}.vx v24, v8, a2{m}", prep=["li a2, -3"], **kw)
                t(f"{op}.wv v24, v8, v16{m}", **kw)
                t(f"{op}.wx v24, v8, a2{m}", **kw)
# The permutations at every LMUL, masked and not, with offsets inside a
# register, across registers and past the group: a destination register takes
# elements from one or two source registers (any of them for a gather), a
# masked-off element keeps the old destination, and vstart skips the elements
# below it.  The gather indices are vs1's random elements and, kept below 16,
# ones that land inside small groups.
for lmul in ("mf2", "m1", "m2", "m4", "m8"):
    for sew in (8, 16, 32, 64):
        if lmul == "mf2" and sew == 64:
            continue
        vlmax = (128 // sew) * int(lmul[1]) if lmul[0] == "m" and lmul[1] != "f" else 64 // sew
        kw = dict(sew=sew, lmul=lmul, avl=max(vlmax - 1, 1))
        for m in ("", ", v0.t"):
            t(f"vslideup.vi v24, v8, 5{m}", **kw)
            t(f"vslidedown.vi v24, v8, 5{m}", **kw)
            for ix in (1, vlmax // 2 + 1, vlmax + 2):
                t(f"vslideup.vx v24, v8, a2{m}", prep=[f"li a2, {ix}"], **kw)
                t(f"vslidedown.vx v24, v8, a2{m}", prep=[f"li a2, {ix}"], **kw)
            t(f"vslide1up.vx v24, v8, a2{m}", **kw)
            t(f"vslide1down.vx v24, v8, a2{m}", **kw)
            t(f"vrgather.vv v24, v8, v16{m}", **kw)
            t(f"vrgather.vv v24, v8, v16{m}", prep=["vand.vi v16, v16, 15"], **kw)
            t(f"vrgather.vx v24, v8, a2{m}", prep=[f"li a2, {vlmax // 2 + 1}"], **kw)
            t(f"vrgatherei16.vv v24, v8, v16{m}", prep=["vand.vi v16, v16, 15"], **kw)
            if sew >= 32:
                t(f"vfslide1up.vf v24, v8, ft0{m}", **kw)
                t(f"vfslide1down.vf v24, v8, ft0{m}", **kw)
        t("vcompress.vm v24, v8, v16", **kw)
        t("vslideup.vx v24, v8, a2", prep=["li a2, 3", "csrwi vstart, 2"], **kw)
        t("vslidedown.vx v24, v8, a2, v0.t", prep=["li a2, 3", "csrwi vstart, 2"], **kw)
        t("vrgather.vv v24, v8, v16", prep=["vand.vi v16, v16, 15", "csrwi vstart, 2"], **kw)
# vmerge and vid at every LMUL and SEW, with a tail and from vstart: element e of the group is in
# register e / n, a vmerge element v0 leaves clear takes vs2's, a masked vid's keeps the old.
for lmul in ("mf2", "m1", "m2", "m4", "m8"):
    for sew in (8, 16, 32, 64):
        if lmul == "mf2" and sew == 64:
            continue
        vlmax = (128 // sew) * int(lmul[1]) if lmul[1] != "f" else 64 // sew
        kw = dict(sew=sew, lmul=lmul, avl=max(vlmax - 1, 1))
        for op in ("vmerge.vvm v24, v8, v16, v0", "vmerge.vxm v24, v8, a2, v0",
                   "vmerge.vim v24, v8, -5, v0", "vid.v v24", "vid.v v24, v0.t"):
            t(op, prep=["li a2, -3"], **kw)
        t("vmerge.vvm v24, v8, v16, v0", prep=["csrwi vstart, 2"], **kw)
        t("vid.v v24, v0.t", prep=["csrwi vstart, 2"], **kw)
# The unit-stride segments at every nf and EEW, a full and a short vl, from a base a doubleword
# boundary does not align (a doubleword holds parts of two segments), from vstart, fault-only-first,
# at a fractional EMUL and at EMUL 2.
for nf in range(2, 9):
    for eew in (8, 16, 32, 64):
        vlmax = 128 // eew
        for avl, m in ((vlmax, 0), (vlmax - 1, 3), (max(vlmax // 2, 1), 5), (vlmax, 1)):
            pre = [f"addi a0, a0, {m * eew // 8}"] if m else []
            t(f"vlseg{nf}e{eew}.v v8, (a0)", sew=eew, avl=avl, prep=pre)
            t(f"vsseg{nf}e{eew}.v v8, (a0)", sew=eew, avl=avl, prep=pre)
        t(f"vlseg{nf}e{eew}.v v8, (a0)", sew=eew, avl=vlmax, prep=["csrwi vstart, 2"])
        t(f"vsseg{nf}e{eew}.v v8, (a0)", sew=eew, avl=vlmax, prep=[f"addi a0, a0, {3 * eew // 8}", "csrwi vstart, 1"])
        t(f"vlseg{nf}e{eew}ff.v v8, (a0)", sew=eew, avl=vlmax)
    t(f"vlseg{nf}e8.v v8, (a0)", sew=16, avl=8, prep=["addi a0, a0, 1"])
    t(f"vsseg{nf}e8.v v8, (a0)", sew=16, avl=7, prep=["addi a0, a0, 5"])
    t(f"vlseg{nf}e8.v v8, (a0)", sew=8, lmul="mf2", avl=8, prep=["addi a0, a0, 3"])
    if nf <= 4:
        t(f"vlseg{nf}e8.v v8, (a0)", sew=8, lmul="m2", avl=29, prep=["addi a0, a0, 3"])
        t(f"vsseg{nf}e8.v v8, (a0)", sew=8, lmul="m2", avl=29, prep=["addi a0, a0, 3"])
# ...at EMUL 2 and 4 (nf * EMUL up to 8): every EEW, a full vl, a short one ending in each register
# of the group, from a base a doubleword boundary does not align, fault-only-first, and an EMUL
# above LMUL (EEW above SEW).
for nf, lmul in ((2, "m2"), (2, "m4"), (3, "m2"), (4, "m2")):
    for eew in (8, 16, 32, 64):
        vlmax = (128 // eew) * int(lmul[1])
        avls = [(vlmax, 0), (vlmax - 1, 3), (vlmax, 1)] + [(r * vlmax // int(lmul[1]) - 1, 5) for r in range(1, int(lmul[1]))]
        for avl, m in avls:
            pre = [f"addi a0, a0, {m * eew // 8}"] if m else []
            t(f"vlseg{nf}e{eew}.v v8, (a0)", sew=eew, lmul=lmul, avl=avl, prep=pre)
            t(f"vsseg{nf}e{eew}.v v8, (a0)", sew=eew, lmul=lmul, avl=avl, prep=pre)
        t(f"vlseg{nf}e{eew}ff.v v8, (a0)", sew=eew, lmul=lmul, avl=vlmax)
    t(f"vlseg{nf}e16.v v8, (a0)", sew=8, lmul=f"m{int(lmul[1]) // 2}", avl=11, prep=["addi a0, a0, 6"])
    t(f"vsseg{nf}e16.v v8, (a0)", sew=8, lmul=f"m{int(lmul[1]) // 2}", avl=11, prep=["addi a0, a0, 6"])
# Strided and indexed accesses of 13 to 32 elements at e8, masked and not, from vstart past element 16,
# and the ordered and unordered indexed and the strided segments of nf 2 to 4 at 16 elements.
for lmul, avl in (("m1", 16), ("m1", 13), ("m2", 32), ("m2", 21)):
    ix = [f"vsetvli x0, t0, e8, {lmul}, ta, ma", "vid.v v24", "vsll.vi v24, v24, 1", f"vsetvli t1, t0, e8, {lmul}, ta, ma"]
    for m in ("", ", v0.t"):
        t(f"vlse8.v v8, (a0), a2{m}", sew=8, lmul=lmul, avl=avl, prep=["li a2, 3"])
        t(f"vsse8.v v8, (a0), a2{m}", sew=8, lmul=lmul, avl=avl, prep=["li a2, 5"])
        for o in ("u", "o"):
            t(f"vl{o}xei8.v v8, (a0), v24{m}", sew=8, lmul=lmul, avl=avl, prep=ix)
            t(f"vs{o}xei8.v v8, (a0), v24{m}", sew=8, lmul=lmul, avl=avl, prep=ix)
    t("vlse8.v v8, (a0), a2", sew=8, lmul=lmul, avl=avl, prep=["li a2, 3", f"csrwi vstart, {avl - 3}"])
    t("vsuxei8.v v8, (a0), v24", sew=8, lmul=lmul, avl=avl, prep=ix + [f"csrwi vstart, {avl - 2}"])
for nf in (2, 3, 4):
    ix = ["vsetvli x0, t0, e8, m1, ta, ma", "vid.v v24", "vsll.vi v24, v24, 2", "vsetvli t1, t0, e8, m1, ta, ma"]
    for m in ("", ", v0.t"):
        for o in ("u", "o"):
            t(f"vl{o}xseg{nf}ei8.v v8, (a0), v24{m}", sew=8, avl=16, prep=ix)
            t(f"vs{o}xseg{nf}ei8.v v8, (a0), v24{m}", sew=8, avl=16, prep=ix)
        t(f"vlsseg{nf}e8.v v8, (a0), a2{m}", sew=8, avl=16, prep=["li a2, 7"])
        t(f"vssseg{nf}e8.v v8, (a0), a2{m}", sew=8, avl=16, prep=["li a2, 7"])
# vzext and vsext at every factor, SEW and LMUL, masked and not, from vstart: register r of the
# destination takes part r mod f of the source's register r / f.
for f in (2, 4, 8):
    for sew in (16, 32, 64):
        if sew // f < 8:
            continue
        for lmul in ("m1", "m2", "m4", "m8"):
            vlmax = (128 // sew) * int(lmul[1])
            kw = dict(sew=sew, lmul=lmul, avl=max(vlmax - 1, 1))
            t(f"vzext.vf{f} v24, v8", **kw)
            t(f"vsext.vf{f} v24, v8, v0.t", **kw)
        t(f"vsext.vf{f} v24, v8", sew=sew, lmul="m2", avl=(256 // sew) - 1, prep=["csrwi vstart, 2"])
t("vzext.vf2 v24, v8", sew=16, lmul="mf2", avl=4)
# The FP moves at LMUL 1 and 4, their scalar NaN-boxed (flw's) and not (a double's high half).
for sew in (32, 64):
    for lmul in ("m1", "m4"):
        vlmax = (128 // sew) * int(lmul[1])
        kw = dict(sew=sew, lmul=lmul, avl=max(vlmax - 1, 1))
        for pre in ([], ["flw ft0, 4(a0)"]):
            t("vfmv.v.f v24, ft0", prep=pre, **kw)
            t("vfmerge.vfm v24, v8, ft0, v0", prep=pre, **kw)
            t("vfmv.s.f v24, ft0", prep=pre, **kw)
            t("vfmv.f.s ft1, v8", prep=pre, **kw)
    t("vfmv.s.f v24, ft0", sew=sew, avl=3, prep=["csrwi vstart, 3"])
# vl = 0 and vl = vlmax
t("vadd.vv v1, v2, v3", avl=0)
t("vadd.vv v1, v2, v3", avl=64)
t("vredsum.vs v1, v2, v3", avl=0)

# ── RVA23 additions ──────────────────────────────────────────────────────────
# Zvbb is plain vector work, so the dump picks it up for free.  The scalar
# extensions below land their result in the scratch area (which is dumped) and
# are covered for their fflags too, so they ride in the same harness.

for sew in (8, 16, 32, 64):
    t("vandn.vv v4, v8, v12", sew=sew)
    t("vandn.vx v4, v8, a2", sew=sew)
    t("vandn.vv v4, v8, v12, v0.t", sew=sew)
    t("vbrev.v v4, v8", sew=sew)
    t("vbrev8.v v4, v8", sew=sew)
    t("vrev8.v v4, v8", sew=sew)
    t("vclz.v v4, v8", sew=sew)
    t("vctz.v v4, v8", sew=sew)
    t("vcpop.v v4, v8", sew=sew)
    t("vcpop.v v4, v8, v0.t", sew=sew)
    t("vrol.vv v4, v8, v12", sew=sew)
    t("vrol.vx v4, v8, a2", sew=sew)
    t("vror.vv v4, v8, v12", sew=sew)
    t("vror.vx v4, v8, a2", sew=sew)
    t("vror.vi v4, v8, 3", sew=sew)
    # A .vi rotate of 33 only encodes because funct6[0] carries the immediate's
    # top bit -- the case that distinguishes vror.vi from vrol.
    t("vror.vi v4, v8, 33", sew=sew)
    # .vi immediates of 16..31 have bit 4 set: they are unsigned here, never
    # sign-extended as most .vi immediates are.
    t("vror.vi v4, v8, 24", sew=sew)
    # At SEW=64 the widened element exceeds ELEN, so vwsll must trap; the
    # handler prints mcause, so agreeing on the trap is part of the diff.
    t("vwsll.vv v4, v8, v12", sew=sew)
    t("vwsll.vx v4, v8, a2", sew=sew)
    t("vwsll.vi v4, v8, 5", sew=sew)
    t("vwsll.vi v4, v8, 20", sew=sew)

# Zfa.  fli materialises the operands, so the constant table is itself covered.
FLI_CONSTANTS = [
    "-1.0", "min", "0x1p-16", "0x1p-15", "0x1p-8", "0x1p-7", "0.0625", "0.125",
    "0.25", "0.3125", "0.375", "0.4375", "0.5", "0.625", "0.75", "0.875",
    "1.0", "1.25", "1.5", "1.75", "2.0", "2.5", "3.0", "4.0", "8.0", "16.0",
    "128.0", "256.0", "32768.0", "65536.0", "inf", "nan",
]
for v in FLI_CONSTANTS:
    t(f"fli.s ft1, {v}\n\tfsw ft1, 128(a1)")
    t(f"fli.d ft1, {v}\n\tfsd ft1, 136(a1)")

# NaN and infinity are where fminm/fmaxm and the quiet compares differ from the
# ordinary ones, so pair them against normal values in both operand positions.
for a in ("1.5", "-1.0", "nan", "inf", "0.3125"):
    for b in ("2.5", "nan", "-1.0", "inf"):
        for f in ("fminm", "fmaxm"):
            t(f"fli.s ft1, {a}\n\tfli.s ft2, {b}\n\t{f}.s ft3, ft1, ft2\n\tfsw ft3, 128(a1)")
            t(f"fli.d ft1, {a}\n\tfli.d ft2, {b}\n\t{f}.d ft3, ft1, ft2\n\tfsd ft3, 136(a1)")
        for f in ("fleq", "fltq"):
            t(f"fli.s ft1, {a}\n\tfli.s ft2, {b}\n\t{f}.s a3, ft1, ft2\n\tsd a3, 128(a1)")
            t(f"fli.d ft1, {a}\n\tfli.d ft2, {b}\n\t{f}.d a3, ft1, ft2\n\tsd a3, 136(a1)")

# fround must not raise inexact where froundnx must, so both run over every
# rounding mode and over values that do and do not already sit on an integer.
for v in ("0.3125", "1.25", "2.5", "-1.0", "0.5", "inf", "nan", "65536.0"):
    for rm in ("rne", "rtz", "rdn", "rup", "rmm", "dyn"):
        t(f"fli.s ft1, {v}\n\tfround.s ft3, ft1, {rm}\n\tfsw ft3, 128(a1)")
        t(f"fli.s ft1, {v}\n\tfroundnx.s ft3, ft1, {rm}\n\tfsw ft3, 128(a1)")
        t(f"fli.d ft1, {v}\n\tfround.d ft3, ft1, {rm}\n\tfsd ft3, 136(a1)")
        t(f"fli.d ft1, {v}\n\tfroundnx.d ft3, ft1, {rm}\n\tfsd ft3, 136(a1)")
    t(f"fli.d ft1, {v}\n\tfcvtmod.w.d a3, ft1, rtz\n\tsd a3, 128(a1)")

# Zabha: every AMO in both narrow widths, against the pseudo-random scratch.
for op in ("amoswap", "amoadd", "amoxor", "amoand", "amoor",
           "amomin", "amomax", "amominu", "amomaxu"):
    for w in ("b", "h"):
        t(f"{op}.{w} a3, a2, (a1)\n\tsd a3, 128(a1)")

# Zacas: exercise both outcomes -- a comparand that cannot match, and one
# loaded from the location itself so the swap must happen.
for w, ld in (("b", "lbu"), ("h", "lhu"), ("w", "lw"), ("d", "ld")):
    t(f"li a3, -1\n\tamocas.{w} a3, a2, (a1)\n\tsd a3, 128(a1)")
    t(f"{ld} a3, 0(a1)\n\tamocas.{w} a3, a2, (a1)\n\tsd a3, 128(a1)")
# The quadword form needs 16-byte alignment and even register pairs.
t("andi a4, a1, -16\n\tli a2, -1\n\tli a3, -1\n\tamocas.q a2, a6, (a4)\n\tsd a2, 128(a1)\n\tsd a3, 136(a1)")
t("andi a4, a1, -16\n\tld a2, 0(a4)\n\tld a3, 8(a4)\n\tamocas.q a2, a6, (a4)\n\tsd a2, 128(a1)\n\tsd a3, 136(a1)")

# Zcb, Zimop, Zcmop, Zawrs.  The Zcb forms are spelled explicitly so the
# assembler cannot quietly pick the 32-bit encoding instead.
t("c.lbu a3, 0(a1)\n\tsd a3, 128(a1)")
t("c.lhu a3, 0(a1)\n\tsd a3, 128(a1)")
t("c.lh a3, 0(a1)\n\tsd a3, 128(a1)")
t("c.sb a2, 2(a1)")
t("c.sh a2, 2(a1)")
t("c.zext.b a2\n\tsd a2, 128(a1)")
t("c.sext.b a2\n\tsd a2, 128(a1)")
t("c.zext.h a2\n\tsd a2, 128(a1)")
t("c.sext.h a2\n\tsd a2, 128(a1)")
t("c.zext.w a2\n\tsd a2, 128(a1)")
t("c.not a2\n\tsd a2, 128(a1)")
t("c.mul a2, a3\n\tsd a2, 128(a1)")
for n in range(1, 16, 2):
    t(f"c.mop.{n}\n\tsd a2, 128(a1)")
for n in (0, 1, 15, 31):
    t(f"mop.r.{n} a3, a2\n\tsd a3, 128(a1)")
for n in (0, 3, 7):
    t(f"mop.rr.{n} a3, a2, a4\n\tsd a3, 128(a1)")
t("wrs.nto")
t("wrs.sto")

# x0 as the .vx scalar, at one and two registers, each after a .vx of a2.
X0 = ("vadd.vx v4, v2, x0", "vrsub.vx v4, v2, x0", "vmax.vx v4, v2, x0", "vminu.vx v4, v2, x0",
      "vadd.vx v4, v2, x0, v0.t", "vmseq.vx v1, v2, x0", "vmsgt.vx v1, v2, x0",
      "vmerge.vxm v4, v2, x0, v0", "vmadc.vxm v1, v2, x0, v0", "vsbc.vxm v4, v2, x0, v0",
      "vmul.vx v4, v2, x0", "vmulh.vx v4, v2, x0", "vmacc.vx v4, x0, v6", "vdivu.vx v4, v2, x0",
      "vrem.vx v4, v2, x0", "vsll.vx v4, v2, x0", "vsra.vx v4, v2, x0", "vssrl.vx v4, v2, x0",
      "vrgather.vx v4, v2, x0", "vslideup.vx v4, v2, x0", "vslidedown.vx v4, v2, x0",
      "vslide1up.vx v4, v2, x0", "vslide1down.vx v4, v2, x0", "vmv.v.x v4, x0", "vmv.s.x v4, x0")
X0W = ("vwadd.vx v8, v2, x0", "vwaddu.vx v8, v2, x0", "vwsub.wx v8, v12, x0", "vwmul.vx v8, v2, x0",
       "vwmaccu.vx v8, x0, v2", "vnclip.wx v4, v8, x0", "vnsrl.wx v4, v8, x0")
for lmul in ("m1", "m2"):
    for sew in (8, 16, 32, 64):
        for op in X0 + (X0W if sew < 64 else ()):
            t(op, sew=sew, lmul=lmul, avl=13, prep=("vadd.vx v28, v28, a2",))

# ── emit ─────────────────────────────────────────────────────────────────────

PROLOGUE = r"""
# Generated by gen_vtest.py -- do not edit.
	.option	nopic
	.section .text.init,"ax",@progbits
	.globl	_start
_start:
	# Enable the FP and vector units (QEMU starts with both Off).
	li	t0, (3 << 13) | (3 << 9)
	csrs	mstatus, t0
	csrwi	fcsr, 0
	la	sp, stack_top
	# A trap must not be fatal: an instruction one simulator rejects and the
	# other accepts is exactly the divergence we are looking for, and without
	# a handler mtvec is 0 and the guest spins forever instead of telling us.
	la	t0, trap_handler
	csrw	mtvec, t0
	call	init_data
"""

EPILOGUE = r"""
finish:
	li	t0, 0x100000
	li	t1, 0x5555
	sw	t1, 0(t0)
1:	j	1b

# ── runtime ──────────────────────────────────────────────────────────────────

# Report the trap and resume at the next instruction.  Every instruction under
# test is 32 bits, so mepc+4 is the right resume point.  The handler reports
# mcause, so the two simulators must agree on *whether* they trap and on why,
# not merely on the architectural state afterwards.
	.balign 4
trap_handler:
	csrw	mscratch, ra
	addi	sp, sp, -48
	sd	a0, 0(sp)
	sd	s2, 8(sp)
	sd	t0, 16(sp)
	sd	t1, 24(sp)
	csrr	t0, mepc
	addi	t0, t0, 4
	csrw	mepc, t0
	li	a0, 'T'
	call	putchar
	csrr	a0, mcause
	call	puthex16
	ld	a0, 0(sp)
	ld	s2, 8(sp)
	ld	t0, 16(sp)
	ld	t1, 24(sp)
	addi	sp, sp, 48
	csrr	ra, mscratch
	mret

# Fill vdata with a deterministic xorshift stream.
init_data:
	la	a0, vdata
	li	a1, 2048
	li	t0, 0x12345678
1:	slliw	t1, t0, 13
	xor	t0, t0, t1
	sext.w	t0, t0
	srliw	t1, t0, 17
	xor	t0, t0, t1
	sext.w	t0, t0
	slliw	t1, t0, 5
	xor	t0, t0, t1
	sext.w	t0, t0
	sw	t0, 0(a0)
	addi	a0, a0, 4
	addi	a1, a1, -4
	bnez	a1, 1b
	ret

# Restore v0..v31 and the scratch area, and clear the sticky flags.
setup:
	addi	sp, sp, -16
	sd	ra, 0(sp)
	la	t0, vdata
	vl8re8.v v0, (t0)
	addi	t0, t0, 128
	vl8re8.v v8, (t0)
	addi	t0, t0, 128
	vl8re8.v v16, (t0)
	addi	t0, t0, 128
	vl8re8.v v24, (t0)
	la	t0, vdata
	la	t1, scratch
	li	t2, 4096
1:	ld	t3, 0(t0)
	sd	t3, 0(t1)
	addi	t0, t0, 8
	addi	t1, t1, 8
	addi	t2, t2, -8
	bnez	t2, 1b
	csrwi	fflags, 0
	csrwi	vxsat, 0
	csrwi	vstart, 0
	csrwi	frm, 0
	# scalar operands, stable across tests
	li	a2, 0x35
	la	t0, vdata
	fld	ft0, 32(t0)
	la	a0, scratch
	addi	a1, a0, 64
	ld	ra, 0(sp)
	addi	sp, sp, 16
	ret

# Dump the architectural vector state as one line of hex.
dump:
	addi	sp, sp, -16
	sd	ra, 0(sp)
	la	t0, vbuf
	vs8r.v	v0, (t0)
	addi	t0, t0, 128
	vs8r.v	v8, (t0)
	addi	t0, t0, 128
	vs8r.v	v16, (t0)
	addi	t0, t0, 128
	vs8r.v	v24, (t0)
	la	a0, vbuf
	li	a1, 512
	call	puthexbuf
	la	a0, scratch
	li	a1, 256
	call	puthexbuf
	li	a0, ' '
	call	putchar
	csrr	a0, vl
	call	puthex16
	csrr	a0, vtype
	call	puthex16
	csrr	a0, fflags
	call	puthex16
	csrr	a0, vxsat
	call	puthex16
	csrr	a0, vstart
	call	puthex16
	li	a0, 10
	call	putchar
	ld	ra, 0(sp)
	addi	sp, sp, 16
	ret

# a0 = buffer, a1 = length
puthexbuf:
	addi	sp, sp, -32
	sd	ra, 0(sp)
	sd	s0, 8(sp)
	sd	s1, 16(sp)
	mv	s0, a0
	mv	s1, a1
1:	beqz	s1, 2f
	lbu	a0, 0(s0)
	call	puthex8
	addi	s0, s0, 1
	addi	s1, s1, -1
	j	1b
2:	ld	ra, 0(sp)
	ld	s0, 8(sp)
	ld	s1, 16(sp)
	addi	sp, sp, 32
	ret

puthex8:
	addi	sp, sp, -16
	sd	ra, 0(sp)
	sd	s2, 8(sp)
	mv	s2, a0
	srli	a0, s2, 4
	andi	a0, a0, 15
	call	putnibble
	andi	a0, s2, 15
	call	putnibble
	ld	ra, 0(sp)
	ld	s2, 8(sp)
	addi	sp, sp, 16
	ret

# 16 hex digits of a0
puthex16:
	addi	sp, sp, -16
	sd	ra, 0(sp)
	sd	s2, 8(sp)
	mv	s2, a0
	li	t0, 60
1:	srl	a0, s2, t0
	andi	a0, a0, 15
	addi	sp, sp, -16
	sd	t0, 0(sp)
	call	putnibble
	ld	t0, 0(sp)
	addi	sp, sp, 16
	addi	t0, t0, -4
	bgez	t0, 1b
	li	a0, ' '
	call	putchar
	ld	ra, 0(sp)
	ld	s2, 8(sp)
	addi	sp, sp, 16
	ret

putnibble:
	li	t1, 10
	blt	a0, t1, 1f
	addi	a0, a0, 'a' - 10
	j	putchar
1:	addi	a0, a0, '0'
	j	putchar

putchar:
	li	t1, 0x10000000
	sb	a0, 0(t1)
	ret

	.section .data
	.balign 64
vdata:	.space	4096
	.balign 64
scratch:
	.space	8192
	.balign 64
vbuf:	.space	512
	.balign 64
	.space	4096
stack_top:
"""


def main():
    out = [PROLOGUE]
    for n, (sew, lmul, avl, vxrm, prep, insn) in enumerate(TESTS):
        out.append(f"\t# --- test {n}: {insn.splitlines()[-1].strip()}")
        out.append("\tcall\tsetup")
        out.append(f"\tcsrwi\tvxrm, {vxrm}")
        out.append(f"\tli\tt0, {avl}")
        if not insn.startswith("vset"):
            out.append(f"\tvsetvli\tt1, t0, e{sew}, {lmul}, ta, ma")
        for p in prep:
            out.append(f"\t{p}")
        out.append(f"\t{insn}")
        out.append("\tcall\tdump")
    out.append(EPILOGUE)
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
