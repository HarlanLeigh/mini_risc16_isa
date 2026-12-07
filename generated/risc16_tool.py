#!/usr/bin/env python3
"""AUTO-GENERATED Standalone MiniRisc16 Assembler & 2-Pass Disassembler (Zero Dependencies)."""
import json, re, struct, sys
from pathlib import Path

ISA = json.loads("{\"meta\": {\"name\": \"MiniRisc16\", \"id\": \"MiniRisc16:LE:16:default\", \"description\": \"Minimal 16-bit Custom RISC ISA (SSOT Template)\", \"endian\": \"little\", \"insn_bits\": 16, \"insn_align\": 2, \"addr_bits\": 16, \"ida_proc_id\": 35350}, \"gprs\": [\"R0\", \"R1\", \"R2\", \"R3\", \"R4\", \"R5\", \"R6\", \"R7\"], \"fields\": {\"op\": {\"name\": \"op\", \"lo\": 12, \"hi\": 15, \"signed\": false}, \"rd\": {\"name\": \"rd\", \"lo\": 9, \"hi\": 11, \"signed\": false, \"is_reg\": true}, \"rs\": {\"name\": \"rs\", \"lo\": 6, \"hi\": 8, \"signed\": false, \"is_reg\": true}, \"b4_5\": {\"name\": \"b4_5\", \"lo\": 4, \"hi\": 5, \"signed\": false}, \"b6_8\": {\"name\": \"b6_8\", \"lo\": 6, \"hi\": 8, \"signed\": false}, \"b9_11\": {\"name\": \"b9_11\", \"lo\": 9, \"hi\": 11, \"signed\": false}, \"b8_11\": {\"name\": \"b8_11\", \"lo\": 8, \"hi\": 11, \"signed\": false}, \"b4_11\": {\"name\": \"b4_11\", \"lo\": 4, \"hi\": 11, \"signed\": false}, \"subop\": {\"name\": \"subop\", \"lo\": 0, \"hi\": 3, \"signed\": false}, \"imm9\": {\"name\": \"imm9\", \"lo\": 0, \"hi\": 8, \"signed\": false}, \"simm9\": {\"name\": \"simm9\", \"lo\": 0, \"hi\": 8, \"signed\": true}, \"simm6\": {\"name\": \"simm6\", \"lo\": 0, \"hi\": 5, \"signed\": true}, \"rel8\": {\"name\": \"rel8\", \"lo\": 0, \"hi\": 7, \"signed\": true, \"scale\": 2}, \"rel12\": {\"name\": \"rel12\", \"lo\": 0, \"hi\": 11, \"signed\": true, \"scale\": 2}}, \"ops\": [{\"mnem\": \"MOV\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 0, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 0}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"ADD\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 1, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 1}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"SUB\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 2, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 2}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"AND\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 3, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 3}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"OR\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 4, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 4}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"XOR\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 5, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 5}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"CMP\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 6, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 6}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"MOVI\", \"fmt\": \"RI_U9\", \"mask\": 61440, \"match\": 4096, \"fixed\": {\"op\": 1}, \"flow\": \"normal\", \"fields\": [\"rd\", \"imm9\"]}, {\"mnem\": \"ADDI\", \"fmt\": \"RI_S9\", \"mask\": 61440, \"match\": 8192, \"fixed\": {\"op\": 2}, \"flow\": \"normal\", \"fields\": [\"rd\", \"simm9\"]}, {\"mnem\": \"LD\", \"fmt\": \"MEM_LD\", \"mask\": 61440, \"match\": 12288, \"fixed\": {\"op\": 3}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\", \"simm6\"]}, {\"mnem\": \"ST\", \"fmt\": \"MEM_ST\", \"mask\": 61440, \"match\": 16384, \"fixed\": {\"op\": 4}, \"flow\": \"normal\", \"fields\": [\"rd\", \"simm6\", \"rs\"]}, {\"mnem\": \"NOP\", \"fmt\": \"NONE\", \"mask\": 65535, \"match\": 20480, \"fixed\": {\"op\": 5, \"b4_11\": 0, \"subop\": 0}, \"flow\": \"normal\", \"fields\": []}, {\"mnem\": \"PUSH\", \"fmt\": \"R_SRC\", \"mask\": 65087, \"match\": 20481, \"fixed\": {\"op\": 5, \"b9_11\": 0, \"b4_5\": 0, \"subop\": 1}, \"flow\": \"normal\", \"fields\": [\"rs\"]}, {\"mnem\": \"POP\", \"fmt\": \"R_DST\", \"mask\": 61951, \"match\": 20482, \"fixed\": {\"op\": 5, \"b6_8\": 0, \"b4_5\": 0, \"subop\": 2}, \"flow\": \"normal\", \"fields\": [\"rd\"]}, {\"mnem\": \"RET\", \"fmt\": \"NONE\", \"mask\": 65535, \"match\": 20483, \"fixed\": {\"op\": 5, \"b4_11\": 0, \"subop\": 3}, \"flow\": \"ret\", \"fields\": []}, {\"mnem\": \"JMP\", \"fmt\": \"REL12\", \"mask\": 61440, \"match\": 32768, \"fixed\": {\"op\": 8}, \"flow\": \"branch\", \"fields\": [\"rel12\"]}, {\"mnem\": \"CALL\", \"fmt\": \"REL12\", \"mask\": 61440, \"match\": 36864, \"fixed\": {\"op\": 9}, \"flow\": \"call\", \"fields\": [\"rel12\"]}, {\"mnem\": \"BEQ\", \"fmt\": \"REL8\", \"mask\": 65280, \"match\": 40960, \"fixed\": {\"op\": 10, \"b8_11\": 0}, \"flow\": \"cond\", \"fields\": [\"rel8\"]}, {\"mnem\": \"BNE\", \"fmt\": \"REL8\", \"mask\": 65280, \"match\": 45056, \"fixed\": {\"op\": 11, \"b8_11\": 0}, \"flow\": \"cond\", \"fields\": [\"rel8\"]}, {\"mnem\": \"BLT\", \"fmt\": \"REL8\", \"mask\": 65280, \"match\": 49152, \"fixed\": {\"op\": 12, \"b8_11\": 0}, \"flow\": \"cond\", \"fields\": [\"rel8\"]}]}")
FIELDS = ISA["fields"]
GPRS = ISA["gprs"]
GPR_IDX = {name: i for i, name in enumerate(GPRS)}
OPS = ISA["ops"]
OPS_BY_MNEM = {o["mnem"]: o for o in OPS}
ADDR_MASK = (1 << ISA["meta"]["addr_bits"]) - 1


def _bits(word: int, lo: int, hi: int) -> int:
    return (word >> lo) & ((1 << (hi - lo + 1)) - 1)


def _signed(val: int, width: int) -> int:
    return val - (1 << width) if (val & (1 << (width - 1))) else val


def decode_word(word: int, pc: int = 0):
    word &= 0xFFFF
    for op in OPS:
        if (word & op["mask"]) == op["match"]:
            vals = {}
            for fname in op["fields"]:
                f = FIELDS[fname]
                raw = _bits(word, f["lo"], f["hi"])
                w = f["hi"] - f["lo"] + 1
                vals[fname] = _signed(raw, w) if f.get("signed") else raw
            target = None
            if op["fmt"] in ("REL12", "REL8"):
                rf = "rel12" if op["fmt"] == "REL12" else "rel8"
                target = (pc + 2 + vals[rf] * 2) & ADDR_MASK
            return {
                "pc": pc, "word": word, "size": 2,
                "mnem": op["mnem"], "fmt": op["fmt"], "flow": op["flow"],
                "vals": vals, "target": target,
            }
    return None


def format_insn(ins, labels=None) -> str:
    if ins is None:
        return ".word ???"
    labels = labels or {}
    mnem, fmt, v = ins["mnem"], ins["fmt"], ins["vals"]
    if fmt == "NONE":
        return mnem
    if fmt == "RR":
        return f"{mnem} {GPRS[v['rd']]}, {GPRS[v['rs']]}"
    if fmt == "RI_U9":
        return f"{mnem} {GPRS[v['rd']]}, #0x{v['imm9']:X}"
    if fmt == "RI_S9":
        return f"{mnem} {GPRS[v['rd']]}, #{v['simm9']}"
    if fmt == "MEM_LD":
        s = v["simm6"]
        return f"{mnem} {GPRS[v['rd']]}, [{GPRS[v['rs']]}{s:+d}]" if s else f"{mnem} {GPRS[v['rd']]}, [{GPRS[v['rs']]}]"
    if fmt == "MEM_ST":
        s = v["simm6"]
        return f"{mnem} [{GPRS[v['rd']]}{s:+d}], {GPRS[v['rs']]}" if s else f"{mnem} [{GPRS[v['rd']]}], {GPRS[v['rs']]}"
    if fmt == "R_SRC":
        return f"{mnem} {GPRS[v['rs']]}"
    if fmt == "R_DST":
        return f"{mnem} {GPRS[v['rd']]}"
    if fmt in ("REL12", "REL8"):
        t = ins["target"]
        sym = labels.get(t, f"0x{t:04X}")
        return f"{mnem} {sym}"
    return mnem


def disassemble_2pass(data: bytes, base_pc: int = 0, init_labels=None):
    """Pass 1: decode & collect branch/call targets; Pass 2: render with labels."""
    decoded = []
    labels = dict(init_labels or {})
    for off in range(0, len(data) - 1, 2):
        pc = (base_pc + off) & ADDR_MASK
        word = struct.unpack_from("<H", data, off)[0]
        ins = decode_word(word, pc)
        decoded.append((pc, word, ins))
        if ins and ins["target"] is not None:
            t = ins["target"]
            if t not in labels:
                labels[t] = f"sub_{t:04X}" if ins["flow"] == "call" else f"L_{t:04X}"
    lines = []
    for pc, word, ins in decoded:
        if pc in labels:
            lines.append(f"{labels[pc]}:")
        txt = format_insn(ins, labels) if ins else f".word 0x{word:04X}"
        lines.append(f"  {pc:04X}: {word:04X}    {txt}")
    return lines, decoded, labels


def encode_insn(mnem: str, vals: dict, pc: int = 0) -> int:
    op = OPS_BY_MNEM[mnem.upper()]
    word = op["match"]
    for fname in op["fields"]:
        f = FIELDS[fname]
        w = f["hi"] - f["lo"] + 1
        if fname in ("rel12", "rel8") and "target" in vals:
            diff = vals["target"] - ((pc + 2) & ADDR_MASK)
            # Wrap 16-bit signed distance
            if diff > 0x7FFF:
                diff -= 0x10000
            elif diff < -0x8000:
                diff += 0x10000
            if diff & 1:
                raise ValueError(f"Unaligned branch target 0x{vals['target']:04X} from 0x{pc:04X}")
            val = diff // 2
        else:
            val = vals[fname]
        if f.get("signed"):
            lo_b, hi_b = -(1 << (w - 1)), (1 << (w - 1)) - 1
            if not (lo_b <= val <= hi_b):
                raise ValueError(f"{mnem}: {fname}={val} out of signed range [{lo_b}, {hi_b}]")
            raw = val & ((1 << w) - 1)
        else:
            if not (0 <= val < (1 << w)):
                raise ValueError(f"{mnem}: {fname}={val} out of unsigned range [0, {(1<<w)-1}]")
            raw = val
        word |= (raw << f["lo"])
    return word & 0xFFFF


def assemble(src: str, base_pc: int = 0) -> bytes:
    """2-pass assembler supporting labels, comments (;), and all MiniRisc16 formats."""
    parsed = []
    labels = {}
    pc = base_pc
    for raw_line in src.splitlines():
        line = raw_line.split(";", 1)[0].strip()
        if not line:
            continue
        while ":" in line:
            lbl, rest = line.split(":", 1)
            labels[lbl.strip()] = pc
            line = rest.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        mnem = parts[0].upper()
        arg_str = parts[1].strip() if len(parts) > 1 else ""
        parsed.append((pc, mnem, arg_str))
        pc = (pc + 2) & ADDR_MASK

    out = bytearray()
    for pc, mnem, arg_str in parsed:
        if mnem == ".WORD":
            out += struct.pack("<H", int(arg_str, 0) & 0xFFFF)
            continue
        op = OPS_BY_MNEM[mnem]
        fmt = op["fmt"]
        vals = {}
        if fmt == "NONE":
            pass
        elif fmt == "RR":
            a, b = [x.strip().upper() for x in arg_str.split(",")]
            vals = {"rd": GPR_IDX[a], "rs": GPR_IDX[b]}
        elif fmt == "RI_U9":
            a, b = [x.strip() for x in arg_str.split(",")]
            vals = {"rd": GPR_IDX[a.upper()], "imm9": int(b.lstrip("#"), 0)}
        elif fmt == "RI_S9":
            a, b = [x.strip() for x in arg_str.split(",")]
            vals = {"rd": GPR_IDX[a.upper()], "simm9": int(b.lstrip("#"), 0)}
        elif fmt == "MEM_LD":
            m = re.match(r"^([Rr]\d)\s*,\s*\[\s*([Rr]\d)\s*([+-]\s*(?:0x[0-9a-fA-F]+|\d+))?\s*\]$", arg_str)
            if not m:
                raise ValueError(f"Bad LD syntax: {arg_str!r}")
            off = int(m.group(3).replace(" ", ""), 0) if m.group(3) else 0
            vals = {"rd": GPR_IDX[m.group(1).upper()], "rs": GPR_IDX[m.group(2).upper()], "simm6": off}
        elif fmt == "MEM_ST":
            m = re.match(r"^\[\s*([Rr]\d)\s*([+-]\s*(?:0x[0-9a-fA-F]+|\d+))?\s*\]\s*,\s*([Rr]\d)$", arg_str)
            if not m:
                raise ValueError(f"Bad ST syntax: {arg_str!r}")
            off = int(m.group(2).replace(" ", ""), 0) if m.group(2) else 0
            vals = {"rd": GPR_IDX[m.group(1).upper()], "rs": GPR_IDX[m.group(3).upper()], "simm6": off}
        elif fmt == "R_SRC":
            vals = {"rs": GPR_IDX[arg_str.upper()]}
        elif fmt == "R_DST":
            vals = {"rd": GPR_IDX[arg_str.upper()]}
        elif fmt in ("REL12", "REL8"):
            tgt = labels[arg_str] if arg_str in labels else int(arg_str, 0)
            vals = {"target": tgt}
        out += struct.pack("<H", encode_insn(mnem, vals, pc))
    return bytes(out)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "disasm":
        raw = Path(sys.argv[2]).read_bytes()
        base = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0
        lines, _, _ = disassemble_2pass(raw, base)
        print("\n".join(lines))
    else:
        print("Usage: python risc16_tool.py disasm <file.bin> [base_pc]")
