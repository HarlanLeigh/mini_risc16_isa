#!/usr/bin/env python3
"""Single-Source-of-Truth (SSOT) ISA Code Generator for MiniRisc16.

Reads isa_spec.yaml, runs exhaustive 65,536-word bitmask collision & memory-map audits,
and generates:
  1. generated/risc16_tool.py           - Standalone zero-dep Assembler + 2-Pass Disassembler
  2. generated/ghidra/MiniRisc16.*      - SleighCompile-compliant Ghidra processor module
  3. generated/ida/mini_risc16_proc.py  - Self-contained IDAPython processor_t module
"""
import json
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parent
SPEC_PATH = ROOT / "isa_spec.yaml"
OUT_DIR = ROOT / "generated"

# Format descriptors: (operand_fields, sleigh_display_template, sleigh_pattern_extra_syms)
FMT_META = {
    "RR":     (["rd", "rs"],           "rd, rs",            ["rd", "rs"]),
    "RI_U9":  (["rd", "imm9"],         "rd, #imm9",         ["rd", "imm9"]),
    "RI_S9":  (["rd", "simm9"],        "rd, #simm9",        ["rd", "simm9"]),
    "MEM_LD": (["rd", "rs", "simm6"],  "rd, [rs + simm6]",  ["rd", "rs", "simm6"]),
    "MEM_ST": (["rd", "simm6", "rs"],  "[rd + simm6], rs",  ["rd", "simm6", "rs"]),
    "R_SRC":  (["rs"],                 "rs",                ["rs"]),
    "R_DST":  (["rd"],                 "rd",                ["rd"]),
    "REL12":  (["rel12"],              "rel12_tgt",         ["rel12_tgt"]),
    "REL8":   (["rel8"],               "rel8_tgt",          ["rel8_tgt"]),
    "NONE":   ([],                     "",                  []),
}


def compute_mask_match(op_entry, fields_by_name):
    mask, match = 0, 0
    for fname, val in op_entry["fixed"].items():
        f = fields_by_name[fname]
        w = f["hi"] - f["lo"] + 1
        fmask = ((1 << w) - 1) << f["lo"]
        if val < 0 or val >= (1 << w):
            raise ValueError(f"{op_entry['mnem']}: fixed {fname}={val} out of {w}-bit range")
        if mask & fmask:
            raise ValueError(f"{op_entry['mnem']}: overlapping fixed bitfields on {fname}")
        mask |= fmask
        match |= (val << f["lo"])
    # Verify operand fields don't overlap fixed bits or each other
    op_mask = 0
    for fname in FMT_META[op_entry["fmt"]][0]:
        f = fields_by_name[fname]
        w = f["hi"] - f["lo"] + 1
        fmask = ((1 << w) - 1) << f["lo"]
        if mask & fmask:
            raise ValueError(f"{op_entry['mnem']}: operand {fname} overlaps fixed bits")
        if op_mask & fmask:
            raise ValueError(f"{op_entry['mnem']}: operand {fname} overlaps another operand")
        op_mask |= fmask
    return mask, match


def audit_spec(spec):
    fields_by_name = {f["name"]: f for f in spec["token"]["fields"]}
    # 1. Exhaustive 16-bit opcode collision check (every word 0x0000..0xFFFF matches <= 1 op)
    entries = []
    for op in spec["ops"]:
        mask, match = compute_mask_match(op, fields_by_name)
        entries.append((op["mnem"], mask, match, op))

    collisions = []
    matched_words = 0
    for w in range(65536):
        hits = [m for m, msk, mat, _ in entries if (w & msk) == mat]
        if len(hits) > 1:
            collisions.append((w, hits))
            if len(collisions) >= 5:
                break
        elif len(hits) == 1:
            matched_words += 1
    if collisions:
        raise RuntimeError(f"ISA encoding collision detected: {collisions}")

    # 2. Memory map non-overlap check
    segs = sorted(spec["memory_map"], key=lambda s: s["start"])
    for a, b in zip(segs, segs[1:]):
        if a["start"] + a["size"] > b["start"]:
            raise RuntimeError(f"Memory map overlap: {a['name']} overlaps {b['name']}")

    # 3. Verify PC/SP/LR exist
    reg_names = {r["name"] for r in spec["registers"]}
    for req in ("PC", "SP", "LR"):
        if req not in reg_names:
            raise RuntimeError(f"Missing required architectural register: {req}")

    print(f"[AUDIT OK] {len(entries)} instructions, 0 bit collisions "
          f"({matched_words}/65536 words assigned, {65536 - matched_words} reserved), "
          f"{len(segs)} non-overlapping memory segments.")
    return fields_by_name, entries


def gen_ghidra(spec, fields_by_name):
    gdir = OUT_DIR / "ghidra"
    gdir.mkdir(parents=True, exist_ok=True)
    name = spec["meta"]["name"]

    # --- 1. .ldefs ---
    ldefs = f"""<?xml version="1.0" encoding="UTF-8"?>
<language_definitions>
  <language processor="{name}"
            endian="{spec['meta']['endian']}"
            size="{spec['meta']['addr_bits']}"
            variant="default"
            version="1.0"
            slafile="{name}.sla"
            processorspec="{name}.pspec"
            id="{spec['meta']['id']}">
    <description>{spec['meta']['description']}</description>
    <compiler name="default" spec="{name}.cspec" id="default"/>
  </language>
</language_definitions>
"""
    (gdir / f"{name}.ldefs").write_text(ldefs, encoding="utf-8")

    # --- 2. .pspec ---
    sym_lines = "\n".join(
        f'    <symbol name="{s["name"]}" address="ram:0x{s["addr"]:04x}"/>'
        for s in spec.get("default_symbols", [])
    )
    pspec = f"""<?xml version="1.0" encoding="UTF-8"?>
<processor_spec>
  <programcounter register="PC"/>
  <default_symbols>
{sym_lines}
  </default_symbols>
</processor_spec>
"""
    (gdir / f"{name}.pspec").write_text(pspec, encoding="utf-8")

    # --- 3. .cspec ---
    cspec = """<?xml version="1.0" encoding="UTF-8"?>
<compiler_spec>
  <data_organization>
    <default_alignment value="2"/>
    <machine_alignment value="2"/>
    <pointer_size value="2"/>
    <short_size value="2"/>
    <integer_size value="2"/>
    <long_size value="4"/>
  </data_organization>
  <global>
    <range space="ram"/>
  </global>
  <stackpointer register="SP" space="ram"/>
  <returnaddress>
    <register name="LR"/>
  </returnaddress>
  <default_proto>
    <prototype name="__stdcall" extrapop="0" stackshift="0">
      <input>
        <pentry minsize="1" maxsize="2"><register name="R0"/></pentry>
        <pentry minsize="1" maxsize="2"><register name="R1"/></pentry>
        <pentry minsize="1" maxsize="2"><register name="R2"/></pentry>
        <pentry minsize="1" maxsize="2"><register name="R3"/></pentry>
      </input>
      <output>
        <pentry minsize="1" maxsize="2"><register name="R0"/></pentry>
      </output>
      <unaffected>
        <register name="R4"/>
        <register name="R5"/>
        <register name="R6"/>
        <register name="R7"/>
        <register name="SP"/>
        <register name="LR"/>
      </unaffected>
    </prototype>
  </default_proto>
</compiler_spec>
"""
    (gdir / f"{name}.cspec").write_text(cspec, encoding="utf-8")

    # --- 4. .slaspec (100% SleighCompile-compliant!) ---
    lines = [
        f"# AUTO-GENERATED by gen_all.py from isa_spec.yaml — DO NOT EDIT BY HAND",
        f"define endian={spec['meta']['endian']};",
        f"define alignment={spec['meta']['insn_align']};",
        "",
        f"define space ram      type=ram_space      size={spec['meta']['addr_bits'] // 8} default;",
        f"define space register type=register_space size={spec['meta']['addr_bits'] // 8};",
        "",
        "# Architectural registers",
    ]
    for r in spec["registers"]:
        lines.append(f"define register offset=0x{r['offset']:02x} size={r['size']} [ {r['name']} ];")

    lines.append("")
    lines.append(f"define token {spec['token']['name']}({spec['token']['bits']})")
    for f in spec["token"]["fields"]:
        sgn = " signed" if f.get("signed") else ""
        # STRICT SLEIGH RULE: (lo,hi) order and NO semicolons between fields!
        lines.append(f"    {f['name']:<8} = ({f['lo']},{f['hi']}){sgn}")
    lines.append(";")
    lines.append("")

    gprs = " ".join(spec["gpr_list"])
    reg_fields = [f["name"] for f in spec["token"]["fields"] if f.get("is_reg")]
    lines.append(f"attach variables [ {' '.join(reg_fields)} ] [ {gprs} ];")
    lines.append("")
    lines.append("# PC-relative word-scaled branch target sub-constructors")
    lines.append("rel12_tgt: target is rel12 [ target = (inst_next + (rel12 * 2)) & 0xffff; ] { export *[ram]:2 target; }")
    lines.append("rel8_tgt:  target is rel8  [ target = (inst_next + (rel8 * 2)) & 0xffff; ]  { export *[ram]:2 target; }")
    lines.append("")

    for op in spec["ops"]:
        _, disp, extra_syms = FMT_META[op["fmt"]]
        pat_parts = [f"{k}=0x{v:x}" for k, v in op["fixed"].items()] + list(extra_syms)
        lhs = f":{op['mnem']} {disp}".rstrip()
        pattern = " & ".join(pat_parts)
        body = (op.get("sleigh") or "").strip()
        if not body:
            lines.append(f"{lhs} is {pattern} {{ }}")
        else:
            lines.append(f"{lhs} is {pattern} {{")
            for bl in body.splitlines():
                lines.append(f"    {bl.strip()}")
            lines.append("}")
        lines.append("")

    (gdir / f"{name}.slaspec").write_text("\n".join(lines), encoding="utf-8")
    print(f"[GEN OK] Ghidra language module -> {gdir}")


def gen_python_tool(spec, fields_by_name, entries):
    compact_ops = []
    for mnem, mask, match, op in entries:
        compact_ops.append({
            "mnem": mnem, "fmt": op["fmt"], "mask": mask, "match": match,
            "fixed": op["fixed"], "flow": op["flow"],
            "fields": FMT_META[op["fmt"]][0],
        })
    payload = {
        "meta": spec["meta"],
        "gprs": spec["gpr_list"],
        "fields": fields_by_name,
        "ops": compact_ops,
    }
    code = f'''#!/usr/bin/env python3
"""AUTO-GENERATED Standalone MiniRisc16 Assembler & 2-Pass Disassembler (Zero Dependencies)."""
import json, re, struct, sys
from pathlib import Path

ISA = json.loads({json.dumps(json.dumps(payload))})
FIELDS = ISA["fields"]
GPRS = ISA["gprs"]
GPR_IDX = {{name: i for i, name in enumerate(GPRS)}}
OPS = ISA["ops"]
OPS_BY_MNEM = {{o["mnem"]: o for o in OPS}}
ADDR_MASK = (1 << ISA["meta"]["addr_bits"]) - 1


def _bits(word: int, lo: int, hi: int) -> int:
    return (word >> lo) & ((1 << (hi - lo + 1)) - 1)


def _signed(val: int, width: int) -> int:
    return val - (1 << width) if (val & (1 << (width - 1))) else val


def decode_word(word: int, pc: int = 0):
    word &= 0xFFFF
    for op in OPS:
        if (word & op["mask"]) == op["match"]:
            vals = {{}}
            for fname in op["fields"]:
                f = FIELDS[fname]
                raw = _bits(word, f["lo"], f["hi"])
                w = f["hi"] - f["lo"] + 1
                vals[fname] = _signed(raw, w) if f.get("signed") else raw
            target = None
            if op["fmt"] in ("REL12", "REL8"):
                rf = "rel12" if op["fmt"] == "REL12" else "rel8"
                target = (pc + 2 + vals[rf] * 2) & ADDR_MASK
            return {{
                "pc": pc, "word": word, "size": 2,
                "mnem": op["mnem"], "fmt": op["fmt"], "flow": op["flow"],
                "vals": vals, "target": target,
            }}
    return None


def format_insn(ins, labels=None) -> str:
    if ins is None:
        return ".word ???"
    labels = labels or {{}}
    mnem, fmt, v = ins["mnem"], ins["fmt"], ins["vals"]
    if fmt == "NONE":
        return mnem
    if fmt == "RR":
        return f"{{mnem}} {{GPRS[v['rd']]}}, {{GPRS[v['rs']]}}"
    if fmt == "RI_U9":
        return f"{{mnem}} {{GPRS[v['rd']]}}, #0x{{v['imm9']:X}}"
    if fmt == "RI_S9":
        return f"{{mnem}} {{GPRS[v['rd']]}}, #{{v['simm9']}}"
    if fmt == "MEM_LD":
        s = v["simm6"]
        return f"{{mnem}} {{GPRS[v['rd']]}}, [{{GPRS[v['rs']]}}{{s:+d}}]" if s else f"{{mnem}} {{GPRS[v['rd']]}}, [{{GPRS[v['rs']]}}]"
    if fmt == "MEM_ST":
        s = v["simm6"]
        return f"{{mnem}} [{{GPRS[v['rd']]}}{{s:+d}}], {{GPRS[v['rs']]}}" if s else f"{{mnem}} [{{GPRS[v['rd']]}}], {{GPRS[v['rs']]}}"
    if fmt == "R_SRC":
        return f"{{mnem}} {{GPRS[v['rs']]}}"
    if fmt == "R_DST":
        return f"{{mnem}} {{GPRS[v['rd']]}}"
    if fmt in ("REL12", "REL8"):
        t = ins["target"]
        sym = labels.get(t, f"0x{{t:04X}}")
        return f"{{mnem}} {{sym}}"
    return mnem


def disassemble_2pass(data: bytes, base_pc: int = 0, init_labels=None):
    """Pass 1: decode & collect branch/call targets; Pass 2: render with labels."""
    decoded = []
    labels = dict(init_labels or {{}})
    for off in range(0, len(data) - 1, 2):
        pc = (base_pc + off) & ADDR_MASK
        word = struct.unpack_from("<H", data, off)[0]
        ins = decode_word(word, pc)
        decoded.append((pc, word, ins))
        if ins and ins["target"] is not None:
            t = ins["target"]
            if t not in labels:
                labels[t] = f"sub_{{t:04X}}" if ins["flow"] == "call" else f"L_{{t:04X}}"
    lines = []
    for pc, word, ins in decoded:
        if pc in labels:
            lines.append(f"{{labels[pc]}}:")
        txt = format_insn(ins, labels) if ins else f".word 0x{{word:04X}}"
        lines.append(f"  {{pc:04X}}: {{word:04X}}    {{txt}}")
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
                raise ValueError(f"Unaligned branch target 0x{{vals['target']:04X}} from 0x{{pc:04X}}")
            val = diff // 2
        else:
            val = vals[fname]
        if f.get("signed"):
            lo_b, hi_b = -(1 << (w - 1)), (1 << (w - 1)) - 1
            if not (lo_b <= val <= hi_b):
                raise ValueError(f"{{mnem}}: {{fname}}={{val}} out of signed range [{{lo_b}}, {{hi_b}}]")
            raw = val & ((1 << w) - 1)
        else:
            if not (0 <= val < (1 << w)):
                raise ValueError(f"{{mnem}}: {{fname}}={{val}} out of unsigned range [0, {{(1<<w)-1}}]")
            raw = val
        word |= (raw << f["lo"])
    return word & 0xFFFF


def assemble(src: str, base_pc: int = 0) -> bytes:
    """2-pass assembler supporting labels, comments (;), and all MiniRisc16 formats."""
    parsed = []
    labels = {{}}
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
        vals = {{}}
        if fmt == "NONE":
            pass
        elif fmt == "RR":
            a, b = [x.strip().upper() for x in arg_str.split(",")]
            vals = {{"rd": GPR_IDX[a], "rs": GPR_IDX[b]}}
        elif fmt == "RI_U9":
            a, b = [x.strip() for x in arg_str.split(",")]
            vals = {{"rd": GPR_IDX[a.upper()], "imm9": int(b.lstrip("#"), 0)}}
        elif fmt == "RI_S9":
            a, b = [x.strip() for x in arg_str.split(",")]
            vals = {{"rd": GPR_IDX[a.upper()], "simm9": int(b.lstrip("#"), 0)}}
        elif fmt == "MEM_LD":
            m = re.match(r"^([Rr]\\d)\\s*,\\s*\\[\\s*([Rr]\\d)\\s*([+-]\\s*(?:0x[0-9a-fA-F]+|\\d+))?\\s*\\]$", arg_str)
            if not m:
                raise ValueError(f"Bad LD syntax: {{arg_str!r}}")
            off = int(m.group(3).replace(" ", ""), 0) if m.group(3) else 0
            vals = {{"rd": GPR_IDX[m.group(1).upper()], "rs": GPR_IDX[m.group(2).upper()], "simm6": off}}
        elif fmt == "MEM_ST":
            m = re.match(r"^\\[\\s*([Rr]\\d)\\s*([+-]\\s*(?:0x[0-9a-fA-F]+|\\d+))?\\s*\\]\\s*,\\s*([Rr]\\d)$", arg_str)
            if not m:
                raise ValueError(f"Bad ST syntax: {{arg_str!r}}")
            off = int(m.group(2).replace(" ", ""), 0) if m.group(2) else 0
            vals = {{"rd": GPR_IDX[m.group(1).upper()], "rs": GPR_IDX[m.group(3).upper()], "simm6": off}}
        elif fmt == "R_SRC":
            vals = {{"rs": GPR_IDX[arg_str.upper()]}}
        elif fmt == "R_DST":
            vals = {{"rd": GPR_IDX[arg_str.upper()]}}
        elif fmt in ("REL12", "REL8"):
            tgt = labels[arg_str] if arg_str in labels else int(arg_str, 0)
            vals = {{"target": tgt}}
        out += struct.pack("<H", encode_insn(mnem, vals, pc))
    return bytes(out)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "disasm":
        raw = Path(sys.argv[2]).read_bytes()
        base = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0
        lines, _, _ = disassemble_2pass(raw, base)
        print("\\n".join(lines))
    else:
        print("Usage: python risc16_tool.py disasm <file.bin> [base_pc]")
'''
    out_path = OUT_DIR / "risc16_tool.py"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(code, encoding="utf-8")
    print(f"[GEN OK] Standalone Python tool -> {out_path}")


def gen_ida_proc(spec, fields_by_name, entries):
    idir = OUT_DIR / "ida"
    idir.mkdir(parents=True, exist_ok=True)
    reg_names = [r["name"] for r in spec["registers"]]
    compact_ops = []
    for mnem, mask, match, op in entries:
        compact_ops.append({
            "mnem": mnem, "fmt": op["fmt"], "mask": mask, "match": match,
            "flow": op["flow"], "fields": FMT_META[op["fmt"]][0],
        })
    embedded = {
        "meta": spec["meta"],
        "reg_names": reg_names,
        "gprs": spec["gpr_list"],
        "fields": fields_by_name,
        "ops": compact_ops,
    }
    code = f'''# -*- coding: utf-8 -*-
"""AUTO-GENERATED Self-Contained IDAPython Processor Module for MiniRisc16.

Drop this single file into <IDA>/procs/ and restart IDA (7.4+ / 8.x / 9.x).
Key correctness guarantees:
  - Byte-addressed cnbits=8, dnbits=8 (matches ea+2, insn.size=2, get_next_word())
  - Returns 0 on undefined opcodes so IDA never turns data bytes into fake instructions
  - CF_STOP set on BOTH unconditional JMP and RET; fl_F/fl_CN/fl_JN xrefs emitted properly
  - Uses o_displ for [reg + simm6] memory operands and calls ctx.flush_outbuf()
"""
import json
import ida_idp
import ida_ua
import ida_xref
import ida_idaapi

_SPEC = json.loads({json.dumps(json.dumps(embedded))})
_FIELDS = _SPEC["fields"]
_GPRS = _SPEC["gprs"]
_REG_NAMES = _SPEC["reg_names"]
_REG_IDX = {{n: i for i, n in enumerate(_REG_NAMES)}}
_OPS = _SPEC["ops"]
_ADDR_MASK = (1 << _SPEC["meta"]["addr_bits"]) - 1

FLOW_NORMAL, FLOW_BRANCH, FLOW_COND, FLOW_CALL, FLOW_RET = 0, 1, 2, 3, 4
_FLOW_MAP = {{"normal": 0, "branch": 1, "cond": 2, "call": 3, "ret": 4}}


def _bits(word, lo, hi):
    return (word >> lo) & ((1 << (hi - lo + 1)) - 1)


def _signed(val, width):
    return val - (1 << width) if (val & (1 << (width - 1))) else val


def _ida_feature(flow):
    if flow == "call":
        return ida_idp.CF_CALL
    if flow == "ret":
        return ida_idp.CF_STOP
    if flow == "branch":
        return ida_idp.CF_JUMP | ida_idp.CF_STOP
    if flow == "cond":
        return ida_idp.CF_JUMP
    return 0


_INSTRUC = [{{"name": "", "feature": 0}}]
_OP_BY_ITYPE = [None]
_ITYPE_BY_MNEM = {{}}
for _op in _OPS:
    _it = len(_INSTRUC)
    _INSTRUC.append({{"name": _op["mnem"], "feature": _ida_feature(_op["flow"])}})
    _OP_BY_ITYPE.append(_op)
    _ITYPE_BY_MNEM[_op["mnem"]] = _it


class MiniRisc16Processor(ida_idp.processor_t):
    id = _SPEC["meta"]["ida_proc_id"]
    flag = ida_idp.PRN_HEX | ida_idp.PR_RNAMESOK | ida_idp.PR_NO_SEGMOVE
    cnbits = 8   # Byte-addressed: 16-bit instruction = 2 bytes (insn.size = 2)
    dnbits = 8
    psnames = [_SPEC["meta"]["name"].lower()]
    plnames = [_SPEC["meta"]["description"]]

    instruc = _INSTRUC
    instruc_start = 0
    instruc_end = len(_INSTRUC)
    segreg_size = 0

    assembler = {{
        "flag": ida_idp.ASH_HEXF3 | ida_idp.ASD_DECF0 | ida_idp.ASO_OCTF1 | ida_idp.ASB_BINF3,
        "uflag": 0,
        "name": "MiniRisc16 Assembler",
        "origin": ".org",
        "end": ".end",
        "cmnt": ";",
        "ascsep": '"',
        "accsep": "'",
        "esccodes": "\\"\\'",
        "a_ascii": ".ascii",
        "a_byte": ".byte",
        "a_word": ".word",
        "a_bss": ".space %s",
        "a_curip": ".",
        "a_public": "",
        "a_weak": "",
        "a_extrn": ".extern",
        "a_comdef": "",
        "a_align": ".align",
        "lbrace": "(",
        "rbrace": ")",
        "a_mod": "%",
        "a_band": "&",
        "a_bor": "|",
        "a_xor": "^",
        "a_bnot": "~",
        "a_shl": "<<",
        "a_shr": ">>",
        "a_sizeof_fmt": "size %s",
    }}

    def __init__(self):
        super().__init__()
        self.reg_names = list(_REG_NAMES) + ["CS", "DS"]
        self.reg_first_sreg = len(_REG_NAMES)
        self.reg_last_sreg = len(_REG_NAMES) + 1
        self.reg_code_sreg = len(_REG_NAMES)
        self.reg_data_sreg = len(_REG_NAMES) + 1
        for i, ent in enumerate(_INSTRUC):
            if ent["name"]:
                setattr(self, "itype_" + ent["name"], i)
        self.icode_return = _ITYPE_BY_MNEM.get("RET", 0)

    def notify_ana(self, insn):
        if insn.ea & 1:
            return 0
        word = insn.get_next_word()  # Reads 2 bytes LE and sets insn.size = 2
        matched = None
        for op in _OPS:
            if (word & op["mask"]) == op["match"]:
                matched = op
                break
        if matched is None:
            return 0  # Undefined opcode -> reject so IDA does not eat data as code

        insn.itype = _ITYPE_BY_MNEM[matched["mnem"]]
        insn.auxpref = _FLOW_MAP[matched["flow"]]
        for opnd in (insn.Op1, insn.Op2, insn.Op3):
            opnd.type = ida_ua.o_void

        fmt = matched["fmt"]
        vals = {{}}
        for fname in matched["fields"]:
            f = _FIELDS[fname]
            raw = _bits(word, f["lo"], f["hi"])
            w = f["hi"] - f["lo"] + 1
            vals[fname] = _signed(raw, w) if f.get("signed") else raw

        if fmt == "RR":
            insn.Op1.type, insn.Op1.reg, insn.Op1.dtype = ida_ua.o_reg, _REG_IDX[_GPRS[vals["rd"]]], ida_ua.dt_word
            insn.Op2.type, insn.Op2.reg, insn.Op2.dtype = ida_ua.o_reg, _REG_IDX[_GPRS[vals["rs"]]], ida_ua.dt_word
        elif fmt == "RI_U9":
            insn.Op1.type, insn.Op1.reg, insn.Op1.dtype = ida_ua.o_reg, _REG_IDX[_GPRS[vals["rd"]]], ida_ua.dt_word
            insn.Op2.type, insn.Op2.value, insn.Op2.dtype = ida_ua.o_imm, vals["imm9"], ida_ua.dt_word
        elif fmt == "RI_S9":
            insn.Op1.type, insn.Op1.reg, insn.Op1.dtype = ida_ua.o_reg, _REG_IDX[_GPRS[vals["rd"]]], ida_ua.dt_word
            insn.Op2.type, insn.Op2.value, insn.Op2.dtype = ida_ua.o_imm, vals["simm9"], ida_ua.dt_word
        elif fmt == "MEM_LD":
            insn.Op1.type, insn.Op1.reg, insn.Op1.dtype = ida_ua.o_reg, _REG_IDX[_GPRS[vals["rd"]]], ida_ua.dt_word
            insn.Op2.type, insn.Op2.reg, insn.Op2.addr, insn.Op2.dtype = ida_ua.o_displ, _REG_IDX[_GPRS[vals["rs"]]], vals["simm6"], ida_ua.dt_word
        elif fmt == "MEM_ST":
            insn.Op1.type, insn.Op1.reg, insn.Op1.addr, insn.Op1.dtype = ida_ua.o_displ, _REG_IDX[_GPRS[vals["rd"]]], vals["simm6"], ida_ua.dt_word
            insn.Op2.type, insn.Op2.reg, insn.Op2.dtype = ida_ua.o_reg, _REG_IDX[_GPRS[vals["rs"]]], ida_ua.dt_word
        elif fmt == "R_SRC":
            insn.Op1.type, insn.Op1.reg, insn.Op1.dtype = ida_ua.o_reg, _REG_IDX[_GPRS[vals["rs"]]], ida_ua.dt_word
        elif fmt == "R_DST":
            insn.Op1.type, insn.Op1.reg, insn.Op1.dtype = ida_ua.o_reg, _REG_IDX[_GPRS[vals["rd"]]], ida_ua.dt_word
        elif fmt in ("REL12", "REL8"):
            rf = "rel12" if fmt == "REL12" else "rel8"
            insn.Op1.type = ida_ua.o_near
            insn.Op1.addr = (insn.ea + 2 + vals[rf] * 2) & _ADDR_MASK
            insn.Op1.dtype = ida_ua.dt_word
        return insn.size

    def notify_emu(self, insn):
        flow = insn.auxpref & 0xFF
        if insn.Op1.type == ida_ua.o_near:
            ftype = ida_xref.fl_CN if flow == FLOW_CALL else ida_xref.fl_JN
            insn.add_cref(insn.Op1.addr, 0, ftype)
        if flow not in (FLOW_BRANCH, FLOW_RET):
            insn.add_cref(insn.ea + insn.size, 0, ida_xref.fl_F)
        return 1

    def notify_out_operand(self, ctx, op):
        if op.type == ida_ua.o_reg:
            ctx.out_register(self.reg_names[op.reg])
        elif op.type == ida_ua.o_imm:
            ctx.out_symbol("#")
            ctx.out_value(op, ida_ua.OOFW_IMM | ida_ua.OOF_SIGNED)
        elif op.type == ida_ua.o_near:
            if not ctx.out_name_expr(op, op.addr, ida_idaapi.BADADDR):
                ctx.out_line(f"0x{{op.addr:04X}}")
        elif op.type == ida_ua.o_displ:
            ctx.out_symbol("[")
            ctx.out_register(self.reg_names[op.reg])
            if op.addr != 0:
                ctx.out_symbol("+" if op.addr > 0 else "-")
                ctx.out_line(str(abs(op.addr)))
            ctx.out_symbol("]")
        else:
            return False
        return True

    def notify_out_insn(self, ctx):
        ctx.out_mnemonic()
        if ctx.insn.Op1.type != ida_ua.o_void:
            ctx.out_char(" ")
            ctx.out_one_operand(0)
        if ctx.insn.Op2.type != ida_ua.o_void:
            ctx.out_symbol(",")
            ctx.out_char(" ")
            ctx.out_one_operand(1)
        ctx.flush_outbuf()


def PROCESSOR_ENTRY():
    return MiniRisc16Processor()
'''
    out_path = idir / "mini_risc16_proc.py"
    out_path.write_text(code, encoding="utf-8")
    print(f"[GEN OK] Self-contained IDAPython processor_t -> {out_path}")


def main():
    spec = yaml.safe_load(SPEC_PATH.read_text(encoding="utf-8"))
    fields_by_name, entries = audit_spec(spec)
    gen_python_tool(spec, fields_by_name, entries)
    gen_ghidra(spec, fields_by_name)
    gen_ida_proc(spec, fields_by_name, entries)


if __name__ == "__main__":
    main()
