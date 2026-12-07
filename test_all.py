#!/usr/bin/env python3
"""End-to-end automated verification for MiniRisc16 SSOT generated artifacts."""
import random
import re
import struct
import sys
import types
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent
GEN = ROOT / "generated"
sys.path.insert(0, str(GEN))
import risc16_tool as T  # noqa: E402

DEMO_ASM = """
; MiniRisc16 Demo: sum 1..R0 via subroutine + memory store
main:
    MOVI R0, #0x05        ; count = 5
    CALL sum_loop         ; R0 = 1 + 2 + 3 + 4 + 5
    MOVI R1, #0x80        ; RAM base low byte
    ST   [R1+4], R0       ; store result at [R1 + 4]
    LD   R2, [R1+4]       ; reload into R2
    CMP  R2, R0
    BEQ  done
    NOP
done:
    JMP  done

sum_loop:
    PUSH R1
    MOVI R1, #0x00        ; acc = 0
loop:
    MOVI R3, #0x00
    CMP  R0, R3
    BEQ  loop_end
    ADD  R1, R0
    ADDI R0, #-1
    BNE  loop
loop_end:
    MOV  R0, R1
    POP  R1
    RET
"""


def test_demo_roundtrip():
    bin1 = T.assemble(DEMO_ASM, base_pc=0x0000)
    (GEN / "demo.bin").write_bytes(bin1)
    lines, decoded, labels = T.disassemble_2pass(bin1, base_pc=0x0000, init_labels={0x0000: "main"})
    disasm_text = "\n".join(lines)
    # Strip "  XXXX: YYYY    " prefix to re-assemble disassembled text!
    reasm_src = "\n".join(
        ln if ln.endswith(":") else ln.split("    ", 1)[1]
        for ln in lines
    )
    bin2 = T.assemble(reasm_src, base_pc=0x0000)
    assert bin1 == bin2, "Demo Assemble -> Disassemble -> Re-assemble mismatch!"
    print("[PASS 1/5] Demo Assemble -> 2-Pass Disassemble -> Re-assemble (100% bit-exact):")
    print(disasm_text)
    return bin1


def test_exhaustive_65536_space():
    valid, invalid = 0, 0
    for w in range(65536):
        ins = T.decode_word(w, pc=0x0100)
        if ins is None:
            invalid += 1
        else:
            valid += 1
            re_w = T.encode_insn(ins["mnem"], ins["vals"], pc=0x0100)
            assert re_w == w, f"Word 0x{w:04X} decoded as {ins['mnem']} re-encoded to 0x{re_w:04X}"
    assert valid == 25810 and invalid == 39726
    print(f"[PASS 2/5] Exhaustive 65,536-word decode/re-encode parity: {valid} valid, {invalid} invalid (0 mismatches)")


def test_random_fuzz():
    rng = random.Random(2026)
    for _ in range(2000):
        op = rng.choice(T.OPS)
        pc = rng.randrange(0, 0xFF00, 2)
        vals = {}
        for fname in op["fields"]:
            f = T.FIELDS[fname]
            w = f["hi"] - f["lo"] + 1
            if f.get("signed"):
                vals[fname] = rng.randint(-(1 << (w - 1)), (1 << (w - 1)) - 1)
            else:
                vals[fname] = rng.randint(0, (1 << w) - 1)
        word = T.encode_insn(op["mnem"], vals, pc)
        ins = T.decode_word(word, pc)
        assert ins is not None and ins["mnem"] == op["mnem"] and ins["vals"] == vals
    print("[PASS 3/5] 2,000-case randomized instruction round-trip fuzzing passed")


def test_sleigh_and_xml_strict():
    gdir = GEN / "ghidra"
    sla = (gdir / "MiniRisc16.slaspec").read_text(encoding="utf-8")
    # Check token fields: (lo,hi) strictly lo <= hi and NO stray semicolons inside define token
    m = re.search(r"define token \w+\(16\)\n(.*?)\n;", sla, re.S)
    assert m, "Missing define token block"
    for line in m.group(1).splitlines():
        assert ";" not in line, f"Stray semicolon inside define token: {line}"
        fm = re.search(r"\((\d+),(\d+)\)", line)
        assert fm and int(fm.group(1)) <= int(fm.group(2)), f"Reversed (lo,hi) in token: {line}"
    # Forbidden mrk3-re bugs:
    assert "{rd}" not in sla and "{rs}" not in sla, "Python format braces leaked into SLEIGH!"
    assert "*[SP]" not in sla and "*[rs]" not in sla, "Invalid *[reg] deref syntax!"
    assert "nop;" not in sla, "Invalid nop; statement in SLEIGH!"
    assert "return [LR];" in sla, "Missing proper SLEIGH return [LR];"
    assert "call rel12_tgt;" in sla, "Missing proper SLEIGH call rel12_tgt;"
    # XML validation
    ldefs = ET.parse(gdir / "MiniRisc16.ldefs").getroot()
    pspec = ET.parse(gdir / "MiniRisc16.pspec").getroot()
    cspec = ET.parse(gdir / "MiniRisc16.cspec").getroot()
    assert ldefs.find("./language").attrib["id"] == "MiniRisc16:LE:16:default"
    assert pspec.find("./programcounter").attrib["register"] == "PC"
    assert cspec.find("./stackpointer").attrib["register"] == "SP"
    assert cspec.find("./global/range").attrib["space"] == "ram"
    print("[PASS 4/5] Ghidra SLEIGH & XML strict structural linter passed (0 known SleighCompile pitfalls)")


def test_ida_proc_strict(demo_bin: bytes):
    # Build strict IDA 7.x/8.x/9.x mock enforcing cnbits=8, get_next_word(), flush_outbuf()
    ida_idp = types.ModuleType("ida_idp")
    ida_idp.CF_CALL, ida_idp.CF_STOP, ida_idp.CF_JUMP = 0x40, 0x8000, 0x20
    ida_idp.PRN_HEX, ida_idp.PR_RNAMESOK, ida_idp.PR_NO_SEGMOVE = 1, 2, 4
    for n in ("ASH_HEXF3", "ASD_DECF0", "ASO_OCTF1", "ASB_BINF3"):
        setattr(ida_idp, n, 1)
    ida_idp.processor_t = type("processor_t", (), {"__init__": lambda self: None})
    sys.modules["ida_idp"] = ida_idp

    ida_ua = types.ModuleType("ida_ua")
    for k, v in dict(o_void=0, o_reg=1, o_imm=2, o_near=3, o_displ=4, dt_word=2, OOFW_IMM=0, OOF_SIGNED=4).items():
        setattr(ida_ua, k, v)
    sys.modules["ida_ua"] = ida_ua

    ida_xref = types.ModuleType("ida_xref")
    ida_xref.fl_CN, ida_xref.fl_JN, ida_xref.fl_F = 1, 2, 3
    sys.modules["ida_xref"] = ida_xref

    ida_idaapi = types.ModuleType("ida_idaapi")
    ida_idaapi.BADADDR = -1
    sys.modules["ida_idaapi"] = ida_idaapi

    sys.path.insert(0, str(GEN / "ida"))
    import mini_risc16_proc as P  # noqa: E402

    proc = P.PROCESSOR_ENTRY()
    assert proc.cnbits == 8 and proc.dnbits == 8, "Must be byte-addressed for ea+2 / size=2!"
    assert proc.instruc[proc.itype_JMP]["feature"] & ida_idp.CF_STOP, "JMP must set CF_STOP!"
    assert proc.instruc[proc.itype_RET]["feature"] & ida_idp.CF_STOP, "RET must set CF_STOP!"

    class MockOp:
        def __init__(self): self.type = self.reg = self.value = self.addr = self.dtype = 0

    class MockInsn:
        def __init__(self, ea, mem):
            self.ea, self._mem, self.size, self.itype, self.auxpref = ea, mem, 0, 0, 0
            self.Op1, self.Op2, self.Op3 = MockOp(), MockOp(), MockOp()
            self.crefs = []
        def get_next_word(self):
            w = struct.unpack_from("<H", self._mem, self.ea + self.size)[0]
            self.size += 2
            return w
        def add_cref(self, to, off, typ): self.crefs.append((to, typ))

    class MockCtx:
        def __init__(self, proc, insn):
            self.proc, self.insn, self.buf, self.flushed = proc, insn, [], False
        def out_mnemonic(self): self.buf.append(self.proc.instruc[self.insn.itype]["name"])
        def out_char(self, c): self.buf.append(c)
        def out_symbol(self, s): self.buf.append(s)
        def out_line(self, s): self.buf.append(s)
        def out_register(self, r): self.buf.append(r)
        def out_value(self, op, _f): self.buf.append(str(op.value))
        def out_name_expr(self, op, ea, _b): self.buf.append(f"0x{ea:04X}"); return True
        def out_one_operand(self, i): self.proc.notify_out_operand(self, (self.insn.Op1, self.insn.Op2, self.insn.Op3)[i])
        def flush_outbuf(self): self.flushed = True

    # Cross-check EVERY instruction in demo.bin against Python reference decoder!
    for off in range(0, len(demo_bin), 2):
        insn = MockInsn(off, demo_bin)
        sz = proc.notify_ana(insn)
        assert sz == 2
        proc.notify_emu(insn)
        ctx = MockCtx(proc, insn)
        proc.notify_out_insn(ctx)
        assert ctx.flushed, "notify_out_insn MUST call ctx.flush_outbuf()!"

        ref = T.decode_word(struct.unpack_from("<H", demo_bin, off)[0], off)
        assert proc.instruc[insn.itype]["name"] == ref["mnem"]
        if ref["flow"] in ("branch", "ret"):
            assert (off + 2, ida_xref.fl_F) not in insn.crefs
        else:
            assert (off + 2, ida_xref.fl_F) in insn.crefs
        if ref["target"] is not None:
            exp_t = ida_xref.fl_CN if ref["flow"] == "call" else ida_xref.fl_JN
            assert (ref["target"], exp_t) in insn.crefs

    # Undefined opcode (0xFFFF) MUST return 0!
    bad = MockInsn(0, b"\xFF\xFF")
    assert proc.notify_ana(bad) == 0, "Undefined opcode must return 0!"
    print(f"[PASS 5/5] Strict IDAPython processor_t verification passed across all {len(demo_bin)//2} demo insns + invalid opcode")


if __name__ == "__main__":
    demo = test_demo_roundtrip()
    test_exhaustive_65536_space()
    test_random_fuzz()
    test_sleigh_and_xml_strict()
    test_ida_proc_strict(demo)
    print("\nALL 5 VERIFICATION SUITES PASSED!")
