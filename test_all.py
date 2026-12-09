#!/usr/bin/env python3
"""End-to-End Automated Verification Suite for MiniRisc16 v2.0 Crypto ISA Toolchain.
MiniRisc16 v2.0 密码安全指令集工具链端到端自动化验证套件。

Verification Coverage & Boundaries / 验证覆盖范围与边界声明:
  [Suite 1/6] Firmware Round-Trip + Alignment/Trailing-Byte Boundary Tests:
              Assemble examples/crypto_suite.asm -> generated/demo.bin -> 2-Pass Disassemble ->
              Re-assemble 100% bit-exact, PLUS odd-address rejection, `.align 2`, and odd tail `.byte`.
  [Suite 2/6] Instruction-Level Functional VM Execution & Golden Vectors + SRAM Scrubbing:
              - AES-128 (FIPS-197 Appendix B), SHA-256 "abc" (FIPS 180-4)
              - RSA-62 scaled-down multi-limb demo & 61-bit Montgomery toy-curve ECDH
              - Seeded PRNG stub for TRNG, sram_scrub (1,152 B SRAM + 112 B stack zeroed), ZEROIZE, HALT
              - Unit tests for AESISBOX & GFMUL
  [Suite 3/6] Exhaustive 65,536-Word Encoding Space Parity (decoder injectivity: 38,486 valid / 27,050 reserved).
  [Suite 4/6] 4,000-Case Randomized Instruction Round-Trip Fuzzing across all 59 ops.
  [Suite 5/6] Offline Ghidra SLEIGH & XML Static Structural Linter (text/XML checks; live Ghidra 12.2
              sleigh.bat & C++ Decompiler verification is documented separately in CHANGELOG.md).
  [Suite 6/6] Offline IDAPython processor_t Mock Verification across all code instructions in demo.bin
              (Python mock; live IDA Pro 9.5 verification is documented separately in CHANGELOG.md).
"""
import random
import re
import struct
import sys
import time
import types
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent
GEN = ROOT / "generated"
CRYPTO_ASM = ROOT / "examples" / "crypto_suite.asm"

sys.path.insert(0, str(GEN))
import risc16_tool as T  # noqa: E402
import risc16_vm as VM   # noqa: E402


# =============================================================================
# Expected Standard Cryptographic Test Vectors / 权威密码学标准测试向量
# =============================================================================
EXP_AES128_CT  = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")  # FIPS-197 Appendix B
EXP_SHA256_ABC = bytes.fromhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")  # FIPS 180-4
EXP_RSA_ENC    = 0x334A1B3C63F28F79  # m^e mod n, m=0x123456789ABCDEF0, e=65537
EXP_RSA_DEC    = 0x123456789ABCDEF0  # c^d mod n == original plaintext m
EXP_ALICE_PK   = 0x0862F67C1A3924B4  # Alice_SK * G on y^2 = x^3 + 486662*x^2 + x mod (2^61-1)
EXP_BOB_PK     = 0x0CA2BF4208D55AF5  # Bob_SK   * G
EXP_ECDH_SS    = 0x02DFB324CB7946C5  # Alice_SK * Bob_PK == Bob_SK * Alice_PK


def test_crypto_firmware_roundtrip():
    """Suite 1/6: Assemble examples/crypto_suite.asm -> generated/demo.bin,
    then run 2-Pass Disassembly -> Re-assemble and verify 100% bit-exact parity.
    测试 1/6：汇编完整密码固件生成 demo.bin，两遍符号反汇编后重汇编验证 100% 比特级一致。"""
    src = CRYPTO_ASM.read_text(encoding="utf-8")
    bin1, syms = T.assemble_with_symbols(src, base_pc=0x0000)
    code_end = syms["RODATA_START"]
    (GEN / "demo.bin").write_bytes(bin1)

    # Pass known entry point labels so the disassembly listing is human-readable
    # 传入关键入口符号，模拟逆向工程中标注主函数与算法模块的场景
    init_labels = {
        syms[k]: k for k in (
            "main", "aes128_test", "sha256_test", "rsa62_test", "ecdh_test", "sram_scrub",
            "bn_mul_raw", "bn_mul_mod", "bn_mul_mod_p61", "bn_modexp", "bn_cswap4",
            "ecdh_scalarmul", "RODATA_START",
        ) if k in syms
    }
    lines, decoded, _labels = T.disassemble_2pass(
        bin1, base_pc=0x0000, init_labels=init_labels, code_end=code_end
    )

    # Strip "  XXXX: YYYY    " address/machine-code prefix to re-assemble pure listing!
    # 剥离地址与机器码前缀，将纯反汇编文本送回汇编器做闭环重汇编检验
    reasm_src = "\n".join(
        ln if ln.endswith(":") else ln.split("    ", 1)[1].strip()
        for ln in lines
    )
    bin2 = T.assemble(reasm_src, base_pc=0x0000)
    assert bin1 == bin2, "Crypto demo.bin Assemble -> Disassemble -> Re-assemble mismatch!"

    # --- Alignment & Odd Trailing-Byte Boundary Tests / 2 字节对齐与奇数尾字节边界测试 ---
    # (a) Instruction at odd address after odd-length .byte MUST raise ValueError
    try:
        T.assemble(".byte 0xAA\nNOP")
        raise AssertionError("Assembler failed to reject instruction at unaligned odd address!")
    except ValueError as exc:
        assert "unaligned odd address" in str(exc)

    # (b) .word at odd address after .org 0x0001 MUST raise ValueError
    try:
        T.assemble(".org 0x0001\n.word 0x1234")
        raise AssertionError("Assembler failed to reject .word at unaligned odd address!")
    except ValueError as exc:
        assert "unaligned odd address" in str(exc)

    # (c) Explicit .align 2 pads 1 zero byte before next instruction cleanly
    aligned_bin = T.assemble(".byte 0xAA\n.align 2\nNOP")
    assert aligned_bin == b"\xAA\x00\x00\x50", f"Unexpected .align 2 output: {aligned_bin.hex()}"

    # (d) Odd-length binary preserves trailing byte as `.byte 0xXX` and round-trips losslessly
    odd_bin = b"\x00\x50\xAB"  # NOP (0x5000) + trailing odd byte 0xAB
    odd_lines, _, _ = T.disassemble_2pass(odd_bin, base_pc=0x0000, code_end=2)
    assert any(".byte 0xAB" in ln for ln in odd_lines), f"Trailing odd byte dropped: {odd_lines}"
    odd_reasm = "\n".join(ln if ln.endswith(":") else ln.split("    ", 1)[1].strip() for ln in odd_lines)
    assert T.assemble(odd_reasm) == odd_bin, "Odd-length binary round-trip mismatch!"

    # Count distinct opcodes exercised in the executable code section
    # 统计密码固件代码段覆盖的不同指令种类数
    used_mnems = {ins["mnem"] for _pc, _w, ins in decoded if ins is not None}
    n_code_insns = code_end // 2
    n_rodata_bytes = len(bin1) - code_end

    print(f"[PASS 1/6] Firmware Round-Trip + Alignment/Odd-Byte Boundary Tests (100% bit-exact):")
    print(f"           Size = {len(bin1)} bytes (Code: {code_end} B / {n_code_insns} insns, RODATA: {n_rodata_bytes} B)")
    print(f"           Unique ISA opcodes exercised in demo.bin: {len(used_mnems)}/{len(T.OPS)} ({', '.join(sorted(used_mnems))})")
    print(f"           Alignment guards (.align 2, odd-PC reject, odd tail .byte round-trip): [OK]")
    return bin1, code_end, syms


def test_crypto_vm_golden_vectors(demo_bin: bytes):
    """Suite 2/6: Execute generated/demo.bin on MiniRisc16VM and verify all 4 cryptographic
    algorithms against authoritative FIPS / mathematical test vectors, plus unit tests for
    AESISBOX and GFMUL.
    测试 2/6：在参考虚拟机执行 demo.bin，逐比特断言 AES-128、SHA-256、RSA-62、ECDH、
    TRNG、ZEROIZE 与 HALT 语义，并单独验证 AESISBOX 与 GFMUL 硬件指令。"""
    t0 = time.time()
    vm = VM.MiniRisc16VM(demo_bin, trng_seed=0x20260712)
    steps = vm.run(max_steps=5_000_000)
    dt = time.time() - t0

    assert vm.halted, "VM did not reach HALT instruction!"

    # 1. Verify AES-128 Ciphertext @ SRAM 0x8000..0x800F
    got_aes = bytes(vm.mem[0x8000:0x8010])
    assert got_aes == EXP_AES128_CT, f"AES-128 mismatch: {got_aes.hex()} != {EXP_AES128_CT.hex()}"

    # 2. Verify SHA-256("abc") Digest @ SRAM 0x8020..0x803F
    got_sha = bytes(vm.mem[0x8020:0x8040])
    assert got_sha == EXP_SHA256_ABC, f"SHA-256 mismatch: {got_sha.hex()} != {EXP_SHA256_ABC.hex()}"

    # 3. Verify RSA-62 Encrypt & Decrypt @ SRAM 0x8060..0x806F
    got_rsa_enc = struct.unpack_from("<Q", vm.mem, 0x8060)[0]
    got_rsa_dec = struct.unpack_from("<Q", vm.mem, 0x8068)[0]
    assert got_rsa_enc == EXP_RSA_ENC, f"RSA encrypt mismatch: 0x{got_rsa_enc:016X} != 0x{EXP_RSA_ENC:016X}"
    assert got_rsa_dec == EXP_RSA_DEC, f"RSA decrypt mismatch: 0x{got_rsa_dec:016X} != 0x{EXP_RSA_DEC:016X}"

    # 4. Verify ECDH Montgomery Ladder Public Keys & Shared Secret @ SRAM 0x8080..0x808F
    got_alice_pk = struct.unpack_from("<Q", vm.mem, 0x8580)[0]
    got_bob_pk   = struct.unpack_from("<Q", vm.mem, 0x8588)[0]
    got_ecdh_a   = struct.unpack_from("<Q", vm.mem, 0x8080)[0]
    got_ecdh_b   = struct.unpack_from("<Q", vm.mem, 0x8088)[0]
    assert got_alice_pk == EXP_ALICE_PK, f"ECDH Alice_PK mismatch: 0x{got_alice_pk:016X}"
    assert got_bob_pk   == EXP_BOB_PK,   f"ECDH Bob_PK mismatch:   0x{got_bob_pk:016X}"
    assert got_ecdh_a == got_ecdh_b == EXP_ECDH_SS, (
        f"ECDH shared secret mismatch: A=0x{got_ecdh_a:016X}, B=0x{got_ecdh_b:016X}, exp=0x{EXP_ECDH_SS:016X}"
    )

    # 5. Verify TRNG stub output, SRAM/stack scrubbing (sram_scrub) & register ZEROIZE
    got_trng = struct.unpack_from("<H", vm.mem, 0x8090)[0]
    assert got_trng != 0, "TRNG PRNG stub returned 0!"
    assert all(b == 0 for b in vm.mem[0x8100:0x8580]), "sram_scrub failed to wipe secret SRAM (0x8100..0x857F)!"
    assert all(b == 0 for b in vm.mem[0xEF80:0xEFF0]), "sram_scrub failed to wipe call stack frames (0xEF80..0xEFEF)!"
    assert vm.r == [0] * 8 and vm.hi == 0, f"ZEROIZE failed to wipe registers: R={vm.r}, HI={vm.hi}"
    assert (vm.z, vm.c, vm.n, vm.v) == (0, 0, 0, 0), "ZEROIZE failed to clear status flags!"

    # 6. Unit-test AESISBOX (ISBOX(SBOX(0x53CA)) == 0x53CA) & GFMUL (FIPS-197: 0x57 * 0x83 = 0xC1)
    unit_asm = """
        LI       R0, 0x53CA
        AESSBOX  R1, R0
        AESISBOX R2, R1
        MOVI     R3, #0x57
        MOVI     R4, #0x83
        GFMUL    R3, R4
        HALT
    """
    uvm = VM.MiniRisc16VM(T.assemble(unit_asm))
    uvm.run(max_steps=100)
    assert uvm.r[2] == 0x53CA, f"AESISBOX(AESSBOX(0x53CA)) failed: 0x{uvm.r[2]:04X}"
    assert uvm.r[3] == 0x00C1, f"GFMUL(0x57, 0x83) failed: 0x{uvm.r[3]:04X} != 0x00C1"

    print(f"[PASS 2/6] Functional Reference VM Execution & Golden Vectors PASSED ({steps:,} insns in {dt:.2f}s):")
    print(f"           AES-128 (FIPS-197)         : {got_aes.hex()}  [OK]")
    print(f"           SHA-256 ('abc', FIPS 180-4): {got_sha.hex()}  [OK]")
    print(f"           RSA-62 (educational demo)  : 0x{got_rsa_enc:016X} -> 0x{got_rsa_dec:016X}  [OK]")
    print(f"           ECDH (61-bit toy curve)    : 0x{got_ecdh_a:016X} (PK_A=0x{got_alice_pk:016X}, PK_B=0x{got_bob_pk:016X})  [OK]")
    print(f"           Key Hygiene & Unit Ops     : TRNG_stub=0x{got_trng:04X}, 1,264 B SRAM+stack scrubbed, ZEROIZE, AESISBOX & GFMUL [OK]")


def test_exhaustive_65536_space():
    """Suite 3/6: Exhaustive decode/re-encode sweep across all 65,536 16-bit words.
    测试 3/6：遍历全部 65,536 个 16 位编码字，检验唯一解码与无损重编码。"""
    valid, invalid = 0, 0
    for w in range(65536):
        ins = T.decode_word(w, pc=0x0100)
        if ins is None:
            invalid += 1
        else:
            valid += 1
            re_w = T.encode_insn(ins["mnem"], ins["vals"], pc=0x0100)
            assert re_w == w, f"Word 0x{w:04X} decoded as {ins['mnem']} re-encoded to 0x{re_w:04X}"
    assert valid == 38486 and invalid == 27050, f"Unexpected space split: {valid}/{invalid}"
    print(f"[PASS 3/6] Exhaustive 65,536-word decode/re-encode parity: {valid} valid, {invalid} reserved (0 mismatches)")


def test_random_fuzz():
    """Suite 4/6: 4,000-case randomized instruction round-trip fuzzing across all 59 ops.
    测试 4/6：覆盖全部 59 条指令与边界操作数的 4,000 组随机往返模糊测试。"""
    rng = random.Random(20260712)
    for _ in range(4000):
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
    print(f"[PASS 4/6] 4,000-case randomized round-trip fuzzing across all {len(T.OPS)} instructions passed")


def test_sleigh_and_xml_strict():
    """Suite 5/6: Strict Ghidra SLEIGH (.slaspec) & XML (.ldefs/.pspec/.cspec) linter.
    测试 5/6：严格校验 Ghidra SLEIGH 语法、define pcodeop 硬件原语及 XML 语言元数据。"""
    gdir = GEN / "ghidra"
    for ext in ("slaspec", "ldefs", "pspec", "cspec"):
        txt = (gdir / f"MiniRisc16.{ext}").read_text(encoding="utf-8")
        assert txt.isascii(), f"MiniRisc16.{ext} MUST be pure ASCII for Ghidra SleighCompile & C++ Decompiler!"
    sla = (gdir / "MiniRisc16.slaspec").read_text(encoding="utf-8")

    # 1. Check define token block: (lo,hi) strictly lo <= hi and NO stray semicolons inside block
    m = re.search(r"define token \w+\(16\)\n(.*?)\n;", sla, re.S)
    assert m, "Missing define token block"
    for line in m.group(1).splitlines():
        assert ";" not in line, f"Stray semicolon inside define token: {line}"
        fm = re.search(r"\((\d+),(\d+)\)", line)
        assert fm and int(fm.group(1)) <= int(fm.group(2)), f"Reversed (lo,hi) in token: {line}"

    # 2. Verify all 14 crypto/system pcodeop intrinsics are declared before use
    for pcop in (
        "aes_sbox2", "aes_isbox2", "aes_xtime2", "gf256_mul",
        "sha256_s0_hi", "sha256_s0_lo", "sha256_s1_hi", "sha256_s1_lo",
        "sha256_w0_hi", "sha256_w0_lo", "sha256_w1_hi", "sha256_w1_lo",
        "hw_trng16", "cpu_halt",
    ):
        assert f"define pcodeop {pcop};" in sla, f"Missing define pcodeop {pcop};"

    # 3. Verify architectural register HI, byte/word derefs, control-flow semantics & no known pitfalls
    assert "HI" in sla, "Missing HI register in SLEIGH!"
    assert "{rd}" not in sla and "{rs}" not in sla, "Python format braces leaked into SLEIGH!"
    assert "*[SP]" not in sla and "*[rs]" not in sla, "Invalid *[reg] deref syntax!"
    assert "nop;" not in sla, "Invalid nop; statement in SLEIGH!"
    assert "*:1 ea" in sla and "*:2 ea" in sla, "Missing explicit *:1 / *:2 typed memory access!"
    assert "return [LR];" in sla, "Missing proper SLEIGH return [LR];"
    assert "call rel12_tgt;" in sla, "Missing proper SLEIGH call rel12_tgt;"
    assert "call [rs];" in sla, "Missing proper SLEIGH indirect call [rs];"

    # 4. XML metadata validation
    ldefs = ET.parse(gdir / "MiniRisc16.ldefs").getroot()
    pspec = ET.parse(gdir / "MiniRisc16.pspec").getroot()
    cspec = ET.parse(gdir / "MiniRisc16.cspec").getroot()
    assert ldefs.find("./language").attrib["id"] == "MiniRisc16:LE:16:default"
    assert ldefs.find("./language").attrib["version"] == "2.0"
    assert pspec.find("./programcounter").attrib["register"] == "PC"
    assert cspec.find("./stackpointer").attrib["register"] == "SP"
    assert cspec.find("./global/range").attrib["space"] == "ram"
    print("[PASS 5/6] Offline Ghidra SLEIGH & XML static structural linter passed (4 ASCII files, 14 pcodeops)")


def test_ida_proc_strict(demo_bin: bytes, code_end: int):
    """Suite 6/6: Strict IDAPython processor_t verification across EVERY code instruction in demo.bin.
    测试 6/6：模拟 IDA Pro 7.x/8.x/9.x 内核，全量校验 demo.bin 代码段全部 1,165 条指令的解码、
    字节/字操作数类型（LDB/STB -> dt_byte）、控制流标志（CF_STOP/CF_CALL）与交叉引用。"""
    ida_idp = types.ModuleType("ida_idp")
    ida_idp.CF_CALL, ida_idp.CF_STOP, ida_idp.CF_JUMP = 0x40, 0x8000, 0x20
    ida_idp.PRN_HEX, ida_idp.PR_RNAMESOK, ida_idp.PR_NO_SEGMOVE = 1, 2, 4
    for n in ("ASH_HEXF3", "ASD_DECF0", "ASO_OCTF1", "ASB_BINF3"):
        setattr(ida_idp, n, 1)
    ida_idp.processor_t = type("processor_t", (), {"__init__": lambda self: None})
    sys.modules["ida_idp"] = ida_idp

    ida_ua = types.ModuleType("ida_ua")
    for k, v in dict(
        o_void=0, o_reg=1, o_imm=2, o_near=3, o_displ=4,
        dt_byte=0, dt_word=2, OOFW_IMM=0, OOF_SIGNED=4,
    ).items():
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
    assert "a_seg" in proc.assembler and proc.assembler["a_seg"], "IDA 9.x requires assembler['a_seg']!"
    for cb in ("ev_ana_insn", "ev_emu_insn", "ev_out_insn", "ev_out_operand"):
        assert hasattr(proc, cb), f"IDA 9.x requires callback {cb}!"
    assert len(proc.instruc) == len(T.OPS) + 1, f"IDA instruc table size {len(proc.instruc)} != {len(T.OPS) + 1}"
    assert proc.instruc[proc.itype_JMP]["feature"]  & ida_idp.CF_STOP, "JMP must set CF_STOP!"
    assert proc.instruc[proc.itype_RET]["feature"]  & ida_idp.CF_STOP, "RET must set CF_STOP!"
    assert proc.instruc[proc.itype_HALT]["feature"] & ida_idp.CF_STOP, "HALT must set CF_STOP!"
    assert proc.instruc[proc.itype_CALL]["feature"] & ida_idp.CF_CALL, "CALL must set CF_CALL!"
    assert proc.instruc[proc.itype_JALR]["feature"] & ida_idp.CF_CALL, "JALR must set CF_CALL!"

    class MockOp:
        def __init__(self):
            self.type = self.reg = self.value = self.addr = self.dtype = self.specflag1 = 0

    class MockInsn:
        def __init__(self, ea, mem):
            self.ea, self._mem, self.size, self.itype, self.auxpref = ea, mem, 0, 0, 0
            self.Op1, self.Op2, self.Op3 = MockOp(), MockOp(), MockOp()
            self.crefs = []

        def get_next_word(self):
            w = struct.unpack_from("<H", self._mem, self.ea + self.size)[0]
            self.size += 2
            return w

        def add_cref(self, to, off, typ):
            self.crefs.append((to, typ))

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

    # Cross-check EVERY code instruction in demo.bin (0x0000 .. code_end) against Python reference!
    # 逐条比对 demo.bin 全部代码指令的 IDA 解码结果与 Python 参考解码器
    for off in range(0, code_end, 2):
        insn = MockInsn(off, demo_bin)
        sz = proc.notify_ana(insn)
        assert sz == 2, f"IDA notify_ana failed at 0x{off:04X}"
        proc.notify_emu(insn)
        ctx = MockCtx(proc, insn)
        proc.notify_out_insn(ctx)
        assert ctx.flushed, "notify_out_insn MUST call ctx.flush_outbuf()!"

        ref = T.decode_word(struct.unpack_from("<H", demo_bin, off)[0], off)
        mnem = proc.instruc[insn.itype]["name"]
        assert mnem == ref["mnem"], f"@0x{off:04X}: IDA={mnem} != REF={ref['mnem']}"

        # Verify byte vs word operand dtype for LDB/STB vs LD/ST
        if mnem == "LDB":
            assert insn.Op2.dtype == ida_ua.dt_byte
        elif mnem == "STB":
            assert insn.Op1.dtype == ida_ua.dt_byte
        elif mnem == "LD":
            assert insn.Op2.dtype == ida_ua.dt_word
        elif mnem == "ST":
            assert insn.Op1.dtype == ida_ua.dt_word

        # Verify control-flow fallthrough & branch/call xrefs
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
    print(f"[PASS 6/6] Offline IDAPython processor_t mock verified across all {code_end // 2} crypto firmware insns + invalid opcode")


if __name__ == "__main__":
    demo_bin, code_end, _syms = test_crypto_firmware_roundtrip()
    test_crypto_vm_golden_vectors(demo_bin)
    test_exhaustive_65536_space()
    test_random_fuzz()
    test_sleigh_and_xml_strict()
    test_ida_proc_strict(demo_bin, code_end)
    print("\nALL 6 AUTOMATED VERIFICATION SUITES PASSED! (MiniRisc16 ISA v2.0 / Release v2.0.2)")
