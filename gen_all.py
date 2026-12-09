#!/usr/bin/env python3
"""MiniRisc16 v2.0 Single-Source-of-Truth (SSOT) Code Generator.
MiniRisc16 v2.0 单一真源（SSOT）多后端代码生成器。

Reads isa_spec.yaml, performs an exhaustive 65,536-word bitmask collision &
memory-map audit, and generates FOUR synchronized artifacts:
读取 isa_spec.yaml，执行 65,536 全指令空间位掩码零冲突与内存图审计，并同步生成四大后端产物：
  1. generated/risc16_tool.py           - Standalone Python Assembler + 2-Pass Disassembler
                                          零依赖 Python 汇编器（支持 .word/.byte/LI）+ 两遍符号化反汇编器
  2. generated/risc16_vm.py             - Reference CPU Emulator for real crypto vector execution
                                          用于实跑 AES/SHA-256/RSA/ECDH 测试向量的参考虚拟机
  3. generated/ghidra/MiniRisc16.*      - SleighCompile-compliant Ghidra Processor Module
                                          严格合规的 Ghidra SLEIGH 处理器模块（含 P-Code 反编译）
  4. generated/ida/mini_risc16_proc.py  - Self-contained IDAPython processor_t Module
                                          单文件自包含 IDAPython 处理器模块（支持 IDA 7.4+/8.x/9.x）
"""
import json
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parent
SPEC_PATH = ROOT / "isa_spec.yaml"
OUT_DIR = ROOT / "generated"

# -----------------------------------------------------------------------------
# Format Metadata / 操作数格式元数据表:
#   fmt_name -> (operand_field_list, sleigh_display_syntax, sleigh_pattern_symbols)
# -----------------------------------------------------------------------------
FMT_META = {
    "RR":     (["rd", "rs"],           "rd, rs",            ["rd", "rs"]),
    "RI_U9":  (["rd", "imm9"],         "rd, #imm9",         ["rd", "imm9"]),
    "RI_S9":  (["rd", "simm9"],        "rd, #simm9",        ["rd", "simm9"]),
    "RI_HI8": (["rd", "imm8"],         "rd, #imm8",         ["rd", "imm8"]),
    "RI_SH4": (["rd", "imm4"],         "rd, #imm4",         ["rd", "imm4"]),
    "MEM_LD": (["rd", "rs", "simm6"],  "rd, [rs + simm6]",  ["rd", "rs", "simm6"]),
    "MEM_ST": (["rd", "simm6", "rs"],  "[rd + simm6], rs",  ["rd", "simm6", "rs"]),
    "R_SRC":  (["rs"],                 "rs",                ["rs"]),
    "R_DST":  (["rd"],                 "rd",                ["rd"]),
    "REL12":  (["rel12"],              "rel12_tgt",         ["rel12_tgt"]),
    "REL8":   (["rel8"],               "rel8_tgt",          ["rel8_tgt"]),
    "NONE":   ([],                     "",                  []),
}


def compute_mask_match(op_entry, fields_by_name):
    """Compute (mask, match) for one instruction and verify zero intra-instruction bit overlap.
    计算单条指令的 (掩码, 匹配值)，并校验固定位与操作数位域之间绝无重叠。"""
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
    """Run exhaustive 65,536-word opcode collision audit and architectural sanity checks.
    对全部 65,536 个 16 位编码字做穷举冲突检查，并审计内存映射与必需寄存器。"""
    fields_by_name = {f["name"]: f for f in spec["token"]["fields"]}
    entries = []
    seen_mnems = set()
    for op in spec["ops"]:
        if op["mnem"] in seen_mnems:
            raise RuntimeError(f"Duplicate mnemonic: {op['mnem']}")
        seen_mnems.add(op["mnem"])
        mask, match = compute_mask_match(op, fields_by_name)
        entries.append((op["mnem"], mask, match, op))

    collisions = []
    matched_words = 0
    for w in range(65536):
        hits = [m for m, msk, mat, _ in entries if (w & msk) == mat]
        if len(hits) > 1:
            collisions.append((hex(w), hits))
            if len(collisions) >= 5:
                break
        elif len(hits) == 1:
            matched_words += 1
    if collisions:
        raise RuntimeError(f"ISA encoding collision detected / 发现指令编码冲突: {collisions}")

    segs = sorted(spec["memory_map"], key=lambda s: s["start"])
    for a, b in zip(segs, segs[1:]):
        if a["start"] + a["size"] > b["start"]:
            raise RuntimeError(f"Memory map overlap / 内存段重叠: {a['name']} vs {b['name']}")

    reg_names = {r["name"] for r in spec["registers"]}
    for req in ("PC", "SP", "LR", "HI"):
        if req not in reg_names:
            raise RuntimeError(f"Missing required architectural register / 缺少必需寄存器: {req}")

    print(f"[AUDIT OK] {len(entries)} instructions, 0 bit collisions "
          f"({matched_words}/65536 words assigned, {65536 - matched_words} reserved), "
          f"{len(segs)} non-overlapping memory segments.")
    return fields_by_name, entries


def gen_ghidra(spec, fields_by_name):
    """Generate SleighCompile-compliant Ghidra language module (.ldefs/.pspec/.cspec/.slaspec).
    生成严格符合 Ghidra SleighCompile 语法规范的处理器语言包。"""
    gdir = OUT_DIR / "ghidra"
    gdir.mkdir(parents=True, exist_ok=True)
    name = spec["meta"]["name"]

    # 1. Language Definition (.ldefs) — strictly ASCII-only for Ghidra C++ Decompiler XML parser
    ldefs = f"""<?xml version="1.0" encoding="UTF-8"?>
<!-- MiniRisc16 v{spec['meta']['version']} Ghidra Language Definition (ASCII-only for Decompiler XML parser) -->
<language_definitions>
  <language processor="{name}"
            endian="{spec['meta']['endian']}"
            size="{spec['meta']['addr_bits']}"
            variant="default"
            version="{spec['meta']['version']}"
            slafile="{name}.sla"
            processorspec="{name}.pspec"
            id="{spec['meta']['id']}">
    <description>{spec['meta']['description']}</description>
    <compiler name="default" spec="{name}.cspec" id="default"/>
  </language>
</language_definitions>
"""
    (gdir / f"{name}.ldefs").write_text(ldefs, encoding="ascii")

    # 2. Processor Spec (.pspec) — strictly ASCII-only for Ghidra C++ Decompiler XML parser
    sym_lines = "\n".join(
        f'    <symbol name="{s["name"]}" address="ram:0x{s["addr"]:04x}"/>'
        for s in spec.get("default_symbols", [])
    )
    pspec = f"""<?xml version="1.0" encoding="UTF-8"?>
<!-- MiniRisc16 Processor Spec: PC register & Security MMIO symbols (ASCII-only) -->
<processor_spec>
  <programcounter register="PC"/>
  <default_symbols>
{sym_lines}
  </default_symbols>
</processor_spec>
"""
    (gdir / f"{name}.pspec").write_text(pspec, encoding="ascii")

    # 3. Compiler Spec (.cspec) — strictly ASCII-only for Ghidra C++ Decompiler XML parser
    cspec = """<?xml version="1.0" encoding="UTF-8"?>
<!-- MiniRisc16 Compiler ABI Spec: R0-R3 args, R0 return, SP stack, LR link (ASCII-only) -->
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
    (gdir / f"{name}.cspec").write_text(cspec, encoding="ascii")

    # 4. SLEIGH Specification (.slaspec)
    # NOTE / 注意: Ghidra SleighCompile's ANTLR BaseLexer scans `#` comments byte-wise in
    # Latin-1/Windows-1252, where UTF-8 multi-byte Chinese characters containing 0x85 (NEL)
    # prematurely terminate comments! Therefore .slaspec MUST remain strictly ASCII-only
    # (see isa_spec.yaml for full Chinese + English bilingual documentation).
    lines = [
        "# =============================================================================",
        f"# AUTO-GENERATED by gen_all.py from isa_spec.yaml (MiniRisc16 v{spec['meta']['version']})",
        "# Strictly ASCII-only comments for Ghidra SleighCompile ANTLR lexer safety",
        "# (Full bilingual Chinese/English docs live in isa_spec.yaml)",
        "# =============================================================================",
        f"define endian={spec['meta']['endian']};",
        f"define alignment={spec['meta']['insn_align']};",
        "",
        "# Address Spaces (16-bit unified byte-addressed RAM + register space)",
        f"define space ram      type=ram_space      size={spec['meta']['addr_bits'] // 8} default;",
        f"define space register type=register_space size={spec['meta']['addr_bits'] // 8};",
        "",
        "# Architectural Registers",
    ]
    for r in spec["registers"]:
        lines.append(f"define register offset=0x{r['offset']:02x} size={r['size']} [ {r['name']} ];")

    lines.append("")
    lines.append("# Hardware Cryptography & System P-Code Intrinsics")
    for pop in spec.get("pcodeops", []):
        lines.append(f"define pcodeop {pop};")

    lines.append("")
    lines.append("# 16-bit Instruction Token (STRICT SLEIGH RULE: (lo,hi), NO inner semicolons)")
    lines.append(f"define token {spec['token']['name']}({spec['token']['bits']})")
    for f in spec["token"]["fields"]:
        sgn = " signed" if f.get("signed") else ""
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
        if op.get("doc"):
            en_doc = op["doc"].split(" / ")[0].encode("ascii", "ignore").decode("ascii").strip()
            if en_doc:
                lines.append(f"# {op['mnem']}: {en_doc}")
        body = (op.get("sleigh") or "").strip()
        if not body:
            lines.append(f"{lhs} is {pattern} {{ }}")
        else:
            lines.append(f"{lhs} is {pattern} {{")
            for bl in body.splitlines():
                lines.append(f"    {bl.strip()}")
            lines.append("}")
        lines.append("")

    (gdir / f"{name}.slaspec").write_text("\n".join(lines), encoding="ascii")
    print(f"[GEN OK] Ghidra language module -> {gdir}")


def gen_python_tool(spec, fields_by_name, entries):
    """Generate standalone zero-dependency Python Assembler & 2-Pass Disassembler.
    生成零外部依赖的 Python 汇编器（支持 .org/.word/.byte/LI 伪指令）与两遍反汇编器。"""
    compact_ops = []
    for mnem, mask, match, op in entries:
        compact_ops.append({
            "mnem": mnem, "fmt": op["fmt"], "mask": mask, "match": match,
            "fixed": op["fixed"], "flow": op["flow"],
            "fields": FMT_META[op["fmt"]][0],
            "doc": op.get("doc", ""),
        })
    payload = {
        "meta": spec["meta"],
        "gprs": spec["gpr_list"],
        "fields": fields_by_name,
        "ops": compact_ops,
    }
    code = f'''#!/usr/bin/env python3
"""AUTO-GENERATED Standalone MiniRisc16 v{spec['meta']['version']} Assembler & 2-Pass Disassembler.
自动生成的零依赖 MiniRisc16 v{spec['meta']['version']} 汇编器与两遍符号化反汇编器。

Supported Assembly Directives & Pseudo-ops / 支持的伪指令与数据段指令:
  - Labels       : `label_name:`
  - Comments     : `; ...`
  - Directives   : `.org 0xXXXX`, `.align N`, `.word v1, v2, ...`, `.byte b1, b2, ...`
  - Pseudo-op    : `LI rd, expr` -> expands to `MOVI rd, #(val&0xFF)` + `MOVHI rd, #(val>>8)`
                   (supports 16-bit hex/dec constants AND label addresses / 支持 16 位常量与标签地址)
"""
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
    """Extract unsigned bitfield [hi:lo] / 提取无符号位域 [hi:lo]。"""
    return (word >> lo) & ((1 << (hi - lo + 1)) - 1)


def _signed(val: int, width: int) -> int:
    """Sign-extend a `width`-bit integer / 对 width 位整数做二进制补码符号扩展。"""
    return val - (1 << width) if (val & (1 << (width - 1))) else val


def decode_word(word: int, pc: int = 0):
    """Decode one 16-bit instruction word using (word & mask) == match.
    使用 (word & mask) == match 解码单条 16 位机器码，未命中则返回 None。"""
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
    """Format a decoded instruction dict into canonical assembly syntax.
    将解码后的指令对象格式化为规范汇编文本（带符号标签解析）。"""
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
    if fmt == "RI_HI8":
        return f"{{mnem}} {{GPRS[v['rd']]}}, #0x{{v['imm8']:02X}}"
    if fmt == "RI_SH4":
        return f"{{mnem}} {{GPRS[v['rd']]}}, #{{v['imm4']}}"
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


def disassemble_2pass(data: bytes, base_pc: int = 0, init_labels=None, code_end: int = None):
    """Two-pass symbolizing disassembler / 两遍符号化反汇编器:
    Pass 1: Decode code words and collect all branch/call targets into `labels`.
            第一遍：解码指令区，收集所有跳转与函数调用目标生成标签。
    Pass 2: Emit labeled assembly listing (trailing constant tables emitted as .word).
            第二遍：按标签格式化输出汇编清单（数据表区域自动以 .word 输出）。
    """
    code_limit = len(data) if code_end is None else min(len(data), code_end - base_pc)
    decoded = []
    labels = dict(init_labels or {{}})
    for off in range(0, len(data) - 1, 2):
        pc = (base_pc + off) & ADDR_MASK
        word = struct.unpack_from("<H", data, off)[0]
        ins = decode_word(word, pc) if off < code_limit else None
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
    # Preserve trailing odd byte explicitly instead of silently dropping it
    # 若二进制总长度为奇数，显式将末尾 1 字节输出为 .byte 0xXX，避免静默丢弃
    if len(data) & 1:
        tail_off = len(data) - 1
        tail_pc = (base_pc + tail_off) & ADDR_MASK
        tail_b = data[tail_off]
        if tail_pc in labels:
            lines.append(f"{{labels[tail_pc]}}:")
        lines.append(f"  {{tail_pc:04X}}: {{tail_b:02X}}      .byte 0x{{tail_b:02X}}")
    return lines, decoded, labels


def encode_insn(mnem: str, vals: dict, pc: int = 0) -> int:
    """Encode mnemonic + operand dict into a 16-bit instruction word.
    将助记符与操作数字典编码为 16 位机器字，并做严格范围与对齐校验。"""
    op = OPS_BY_MNEM[mnem.upper()]
    word = op["match"]
    for fname in op["fields"]:
        f = FIELDS[fname]
        w = f["hi"] - f["lo"] + 1
        if fname in ("rel12", "rel8") and "target" in vals:
            diff = vals["target"] - ((pc + 2) & ADDR_MASK)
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
                raise ValueError(f"{{mnem}} @0x{{pc:04X}}: {{fname}}={{val}} out of signed range [{{lo_b}}, {{hi_b}}]")
            raw = val & ((1 << w) - 1)
        else:
            if not (0 <= val < (1 << w)):
                raise ValueError(f"{{mnem}} @0x{{pc:04X}}: {{fname}}={{val}} out of unsigned range [0, {{(1<<w)-1}}]")
            raw = val
        word |= (raw << f["lo"])
    return word & 0xFFFF


def _eval_expr(expr: str, labels: dict) -> int:
    """Evaluate a constant or label (+/- offset) expression / 解析常量或标签加减偏移表达式。"""
    s = expr.strip().lstrip("#")
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\\s*([+-]\\s*(?:0x[0-9a-fA-F]+|\\d+))?$", s)
    if m and m.group(1) in labels:
        base = labels[m.group(1)]
        off = int(m.group(2).replace(" ", ""), 0) if m.group(2) else 0
        return (base + off) & 0xFFFF
    return int(s, 0) & 0xFFFF


def assemble_with_symbols(src: str, base_pc: int = 0):
    """2-pass assembler returning (binary_bytes, symbol_table).
    两遍汇编器，返回 (二进制字节流, 符号地址表)。"""
    items = []
    labels = {{}}
    pc = base_pc

    # Pass 1: parse directives/labels and compute exact addresses / 第一遍：计算精确地址与符号表
    for line_no, raw_line in enumerate(src.splitlines(), 1):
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
        if mnem == ".ORG":
            new_pc = int(arg_str, 0)
            if new_pc < pc:
                raise ValueError(f"Line {{line_no}}: .org 0x{{new_pc:04X}} < current pc 0x{{pc:04X}}")
            items.append((pc, ".PAD", new_pc - pc, line_no))
            pc = new_pc
        elif mnem == ".ALIGN":
            align = int(arg_str, 0)
            if align <= 0:
                raise ValueError(f"Line {{line_no}}: .align must be positive, got {{align}}")
            pad = (-pc) % align
            if pad:
                items.append((pc, ".PAD", pad, line_no))
                pc = (pc + pad) & ADDR_MASK
        elif mnem == ".WORD":
            if pc & 1:
                raise ValueError(f"Line {{line_no}}: .word at unaligned odd address 0x{{pc:04X}}; add `.align 2` first")
            toks = [t.strip() for t in arg_str.split(",") if t.strip()]
            items.append((pc, ".WORD", toks, line_no))
            pc = (pc + 2 * len(toks)) & ADDR_MASK
        elif mnem == ".BYTE":
            toks = [t.strip() for t in arg_str.split(",") if t.strip()]
            items.append((pc, ".BYTE", toks, line_no))
            pc = (pc + len(toks)) & ADDR_MASK
        elif mnem == "LI":
            if pc & 1:
                raise ValueError(f"Line {{line_no}}: instruction LI at unaligned odd address 0x{{pc:04X}}; add `.align 2` first")
            # Pseudo-instruction: expands to 2 words (MOVI + MOVHI) / 伪指令展开为 2 条原生指令
            items.append((pc, "LI", arg_str, line_no))
            pc = (pc + 4) & ADDR_MASK
        else:
            if pc & 1:
                raise ValueError(f"Line {{line_no}}: instruction {{mnem}} at unaligned odd address 0x{{pc:04X}}; add `.align 2` first")
            items.append((pc, mnem, arg_str, line_no))
            pc = (pc + 2) & ADDR_MASK

    # Pass 2: encode machine words / 第二遍：回填符号并编码机器字
    out = bytearray()
    for pc, mnem, arg, line_no in items:
        if mnem == ".PAD":
            out.extend(b"\\x00" * arg)
        elif mnem == ".WORD":
            for tok in arg:
                out += struct.pack("<H", _eval_expr(tok, labels))
        elif mnem == ".BYTE":
            for tok in arg:
                out.append(int(tok, 0) & 0xFF)
        elif mnem == "LI":
            reg_s, expr_s = [x.strip() for x in arg.split(",", 1)]
            rd = GPR_IDX[reg_s.upper()]
            val = _eval_expr(expr_s, labels)
            out += struct.pack("<H", encode_insn("MOVI",  {{"rd": rd, "imm9": val & 0xFF}}, pc))
            out += struct.pack("<H", encode_insn("MOVHI", {{"rd": rd, "imm8": (val >> 8) & 0xFF}}, (pc + 2) & ADDR_MASK))
        else:
            op = OPS_BY_MNEM[mnem]
            fmt = op["fmt"]
            vals = {{}}
            if fmt == "NONE":
                pass
            elif fmt == "RR":
                a, b = [x.strip().upper() for x in arg.split(",")]
                vals = {{"rd": GPR_IDX[a], "rs": GPR_IDX[b]}}
            elif fmt == "RI_U9":
                a, b = [x.strip() for x in arg.split(",")]
                vals = {{"rd": GPR_IDX[a.upper()], "imm9": int(b.lstrip("#"), 0)}}
            elif fmt == "RI_S9":
                a, b = [x.strip() for x in arg.split(",")]
                vals = {{"rd": GPR_IDX[a.upper()], "simm9": int(b.lstrip("#"), 0)}}
            elif fmt == "RI_HI8":
                a, b = [x.strip() for x in arg.split(",")]
                vals = {{"rd": GPR_IDX[a.upper()], "imm8": int(b.lstrip("#"), 0)}}
            elif fmt == "RI_SH4":
                a, b = [x.strip() for x in arg.split(",")]
                vals = {{"rd": GPR_IDX[a.upper()], "imm4": int(b.lstrip("#"), 0)}}
            elif fmt == "MEM_LD":
                m = re.match(r"^([Rr]\\d)\\s*,\\s*\\[\\s*([Rr]\\d)\\s*([+-]\\s*(?:0x[0-9a-fA-F]+|\\d+))?\\s*\\]$", arg)
                if not m:
                    raise ValueError(f"Line {{line_no}}: bad {{mnem}} syntax: {{arg!r}}")
                off = int(m.group(3).replace(" ", ""), 0) if m.group(3) else 0
                vals = {{"rd": GPR_IDX[m.group(1).upper()], "rs": GPR_IDX[m.group(2).upper()], "simm6": off}}
            elif fmt == "MEM_ST":
                m = re.match(r"^\\[\\s*([Rr]\\d)\\s*([+-]\\s*(?:0x[0-9a-fA-F]+|\\d+))?\\s*\\]\\s*,\\s*([Rr]\\d)$", arg)
                if not m:
                    raise ValueError(f"Line {{line_no}}: bad {{mnem}} syntax: {{arg!r}}")
                off = int(m.group(2).replace(" ", ""), 0) if m.group(2) else 0
                vals = {{"rd": GPR_IDX[m.group(1).upper()], "rs": GPR_IDX[m.group(3).upper()], "simm6": off}}
            elif fmt == "R_SRC":
                vals = {{"rs": GPR_IDX[arg.upper()]}}
            elif fmt == "R_DST":
                vals = {{"rd": GPR_IDX[arg.upper()]}}
            elif fmt in ("REL12", "REL8"):
                vals = {{"target": _eval_expr(arg, labels)}}
            out += struct.pack("<H", encode_insn(mnem, vals, pc))
    return bytes(out), labels


def assemble(src: str, base_pc: int = 0) -> bytes:
    """Convenience wrapper returning assembled bytes / 返回汇编后字节流的便捷入口。"""
    return assemble_with_symbols(src, base_pc)[0]


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "disasm":
        raw = Path(sys.argv[2]).read_bytes()
        base = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0
        code_end = int(sys.argv[4], 0) if len(sys.argv) > 4 else None
        lines, _, _ = disassemble_2pass(raw, base, code_end=code_end)
        print("\\n".join(lines))
    else:
        print("Usage: python risc16_tool.py disasm <file.bin> [base_pc] [code_end]")
'''
    out_path = OUT_DIR / "risc16_tool.py"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(code, encoding="utf-8")
    print(f"[GEN OK] Standalone Python tool -> {out_path}")


def gen_python_vm(spec):
    """Generate a bilingual, instruction-level functional reference VM to execute firmware.
    生成带详细中英文注释的指令级功能参考虚拟机（统计执行指令条数，非硬件周期精确模型）。"""
    code = f'''#!/usr/bin/env python3
"""AUTO-GENERATED MiniRisc16 ISA v{spec['meta']['version']} Instruction-Level Functional Reference VM.
自动生成的 MiniRisc16 ISA v{spec['meta']['version']} 指令级功能参考虚拟机（非周期精确硬件仿真器）。

Scope & Limitations / 模型定位与边界:
  - Functional instruction-stepping emulator (counts executed instructions, NOT clock cycles).
    指令级功能仿真器（仅统计执行指令条数，不包含流水线或硬件时钟周期模型）。
  - `TRNG` is backed by Python's seeded `random.Random` PRNG for deterministic tests (NOT a real hardware TRNG).
    `TRNG` 由 Python 带种子伪随机数生成器模拟，仅用于可复现测试，非真实物理熵源。
  - `CSWAP` models branchless functional swap semantics; physical constant-time/side-channel safety requires RTL & silicon verification.
    `CSWAP` 仅做功能级无分支语义建模，不能证明物理硬件抗侧信道能力。
  - `ZEROIZE` wipes architectural registers (R0..R7, HI) and flags only; firmware must explicitly scrub SRAM/stack buffers.
    `ZEROIZE` 仅清零架构寄存器与标志位，不会自动擦除 SRAM 与栈中的敏感数据副本。
"""
import random
import struct
from risc16_tool import decode_word

# FIPS-197 Official AES Forward S-Box / FIPS-197 标准 AES 正向 S 盒（256 字节）
AES_SBOX = bytes([
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
])
AES_ISBOX = bytes([AES_SBOX.index(i) for i in range(256)])


def _xtime(b: int) -> int:
    """GF(2^8) multiplication by 0x02 modulo x^8+x^4+x^3+x+1 (0x11B) / AES 有限域乘 2。"""
    return (((b << 1) ^ 0x1B) & 0xFF) if (b & 0x80) else ((b << 1) & 0xFF)


def _gfmul(a: int, b: int) -> int:
    """GF(2^8) polynomial multiplication modulo 0x11B / 有限域 GF(2^8) 乘法。"""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p & 0xFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF


class MiniRisc16VM:
    """Reference emulator for MiniRisc16 v2.0 / MiniRisc16 v2.0 参考虚拟机。"""

    def __init__(self, rom: bytes, base_pc: int = 0x0000, trng_seed: int = 0x5EED2026):
        self.mem = bytearray(65536)
        self.mem[base_pc : base_pc + len(rom)] = rom
        self.r = [0] * 8          # R0..R7 (16-bit unsigned)
        self.sp = 0xEFF0          # Top of work SRAM / 栈顶地址
        self.lr = 0x0000          # Link register / 链接寄存器
        self.pc = base_pc         # Program counter / 程序计数器
        self.hi = 0x0000          # Multiply-high & SHA-256 low-16 register / 辅助寄存器 HI
        self.z = self.c = self.n = self.v = 0
        self.halted = False
        self.steps = 0
        self.rng = random.Random(trng_seed)

    def read16(self, addr: int) -> int:
        addr &= 0xFFFF
        return self.mem[addr] | (self.mem[(addr + 1) & 0xFFFF] << 8)

    def write16(self, addr: int, val: int) -> None:
        addr &= 0xFFFF
        self.mem[addr] = val & 0xFF
        self.mem[(addr + 1) & 0xFFFF] = (val >> 8) & 0xFF

    def _set_zn(self, val: int) -> None:
        val &= 0xFFFF
        self.z = 1 if val == 0 else 0
        self.n = 1 if (val & 0x8000) else 0

    def step(self) -> None:
        """Fetch, decode, and execute a single 16-bit instruction / 单步取指、译码并执行。"""
        word = self.read16(self.pc)
        ins = decode_word(word, self.pc)
        if ins is None:
            raise RuntimeError(f"Illegal instruction 0x{{word:04X}} at PC=0x{{self.pc:04X}}")

        next_pc = (self.pc + 2) & 0xFFFF
        mnem, v = ins["mnem"], ins["vals"]
        self.steps += 1

        # --- Group 0x0: ALU / Multi-precision / Constant-time ---
        if mnem == "MOV":
            self.r[v["rd"]] = self.r[v["rs"]]
        elif mnem == "ADD":
            a, b = self.r[v["rd"]], self.r[v["rs"]]
            res = a + b
            self.c = 1 if res > 0xFFFF else 0
            r16 = res & 0xFFFF
            self.v = 1 if ((~(a ^ b) & (a ^ r16)) & 0x8000) else 0
            self.r[v["rd"]] = r16
            self._set_zn(r16)
        elif mnem == "SUB":
            a, b = self.r[v["rd"]], self.r[v["rs"]]
            self.c = 1 if a < b else 0  # unsigned borrow / 无符号借位
            r16 = (a - b) & 0xFFFF
            self.v = 1 if (((a ^ b) & (a ^ r16)) & 0x8000) else 0
            self.r[v["rd"]] = r16
            self._set_zn(r16)
        elif mnem == "ADC":
            a, b, cin = self.r[v["rd"]], self.r[v["rs"]], self.c
            res = a + b + cin
            self.c = 1 if res > 0xFFFF else 0
            r16 = res & 0xFFFF
            self.v = 1 if ((~(a ^ b) & (a ^ r16)) & 0x8000) else 0
            self.r[v["rd"]] = r16
            self._set_zn(r16)
        elif mnem == "SBC":
            a, b, bin_ = self.r[v["rd"]], self.r[v["rs"]], self.c
            res = a - b - bin_
            self.c = 1 if res < 0 else 0
            r16 = res & 0xFFFF
            self.v = 1 if (((a ^ b) & (a ^ r16)) & 0x8000) else 0
            self.r[v["rd"]] = r16
            self._set_zn(r16)
        elif mnem == "AND":
            r16 = self.r[v["rd"]] & self.r[v["rs"]]
            self.r[v["rd"]] = r16; self._set_zn(r16)
        elif mnem == "OR":
            r16 = self.r[v["rd"]] | self.r[v["rs"]]
            self.r[v["rd"]] = r16; self._set_zn(r16)
        elif mnem == "XOR":
            r16 = self.r[v["rd"]] ^ self.r[v["rs"]]
            self.r[v["rd"]] = r16; self._set_zn(r16)
        elif mnem == "CMP":
            a, b = self.r[v["rd"]], self.r[v["rs"]]
            self.c = 1 if a < b else 0
            r16 = (a - b) & 0xFFFF
            self.v = 1 if (((a ^ b) & (a ^ r16)) & 0x8000) else 0
            self._set_zn(r16)
        elif mnem == "MULU":
            prod = self.r[v["rd"]] * self.r[v["rs"]]
            self.r[v["rd"]] = prod & 0xFFFF
            self.hi = (prod >> 16) & 0xFFFF
        elif mnem == "MACU":
            prod = self.r[v["rd"]] * self.r[v["rs"]] + self.hi
            self.r[v["rd"]] = prod & 0xFFFF
            self.hi = (prod >> 16) & 0xFFFF
        elif mnem == "NOT":
            r16 = (~self.r[v["rs"]]) & 0xFFFF
            self.r[v["rd"]] = r16; self._set_zn(r16)
        elif mnem == "BSWAP":
            x = self.r[v["rs"]]
            self.r[v["rd"]] = ((x & 0xFF) << 8) | (x >> 8)
        elif mnem == "CSWAP":
            # Constant-time conditional swap / 恒定时间条件交换（无分支）
            mask = 0xFFFF if self.c else 0x0000
            diff = (self.r[v["rd"]] ^ self.r[v["rs"]]) & mask
            self.r[v["rd"]] ^= diff
            self.r[v["rs"]] ^= diff
        elif mnem == "SHLR":
            r16 = (self.r[v["rd"]] << (self.r[v["rs"]] & 15)) & 0xFFFF
            self.r[v["rd"]] = r16; self.z = 1 if r16 == 0 else 0
        elif mnem == "SHRR":
            r16 = (self.r[v["rd"]] >> (self.r[v["rs"]] & 15)) & 0xFFFF
            self.r[v["rd"]] = r16; self.z = 1 if r16 == 0 else 0

        # --- Group 0x1 / 0x2 / 0xB: Immediates ---
        elif mnem == "MOVI":
            self.r[v["rd"]] = v["imm9"] & 0xFFFF
            self.z = 1 if self.r[v["rd"]] == 0 else 0
        elif mnem == "ADDI":
            a = self.r[v["rd"]]
            b = v["simm9"] & 0xFFFF
            res = a + b
            self.c = 1 if res > 0xFFFF else 0
            r16 = res & 0xFFFF
            self.v = 1 if ((~(a ^ b) & (a ^ r16)) & 0x8000) else 0
            self.r[v["rd"]] = r16; self._set_zn(r16)
        elif mnem == "MOVHI":
            self.r[v["rd"]] = (self.r[v["rd"]] & 0x00FF) | ((v["imm8"] & 0xFF) << 8)

        # --- Group 0x3 / 0x4 / 0x6 / 0x7: Memory ---
        elif mnem == "LD":
            self.r[v["rd"]] = self.read16(self.r[v["rs"]] + v["simm6"])
        elif mnem == "ST":
            self.write16(self.r[v["rd"]] + v["simm6"], self.r[v["rs"]])
        elif mnem == "LDB":
            self.r[v["rd"]] = self.mem[(self.r[v["rs"]] + v["simm6"]) & 0xFFFF]
        elif mnem == "STB":
            self.mem[(self.r[v["rd"]] + v["simm6"]) & 0xFFFF] = self.r[v["rs"]] & 0xFF

        # --- Group 0x5: Stack, Special Regs & Security System ---
        elif mnem == "NOP":
            pass
        elif mnem == "PUSH":
            self.sp = (self.sp - 2) & 0xFFFF
            self.write16(self.sp, self.r[v["rs"]])
        elif mnem == "POP":
            self.r[v["rd"]] = self.read16(self.sp)
            self.sp = (self.sp + 2) & 0xFFFF
        elif mnem == "RET":
            next_pc = self.lr
        elif mnem == "HALT":
            self.halted = True
        elif mnem == "ZEROIZE":
            self.r = [0] * 8
            self.hi = 0
            self.z = self.c = self.n = self.v = 0
        elif mnem == "MFHI":
            self.r[v["rd"]] = self.hi
        elif mnem == "MTHI":
            self.hi = self.r[v["rs"]]
        elif mnem == "MFLR":
            self.r[v["rd"]] = self.lr
        elif mnem == "MTLR":
            self.lr = self.r[v["rs"]]
        elif mnem == "MFSP":
            self.r[v["rd"]] = self.sp
        elif mnem == "MTSP":
            self.sp = self.r[v["rs"]]
        elif mnem == "TRNG":
            self.r[v["rd"]] = self.rng.getrandbits(16)
        elif mnem == "JALR":
            self.lr = next_pc
            next_pc = self.r[v["rs"]]
        elif mnem == "SETC":
            self.c = 1
        elif mnem == "CLRC":
            self.c = 0

        # --- Group 0x8 / 0x9 / 0xA: Control Flow ---
        elif mnem == "JMP":
            next_pc = ins["target"]
        elif mnem == "CALL":
            self.lr = next_pc
            next_pc = ins["target"]
        elif mnem == "BEQ":
            if self.z: next_pc = ins["target"]
        elif mnem == "BNE":
            if not self.z: next_pc = ins["target"]
        elif mnem == "BCS":
            if self.c: next_pc = ins["target"]
        elif mnem == "BCC":
            if not self.c: next_pc = ins["target"]
        elif mnem == "BLT":
            if self.n != self.v: next_pc = ins["target"]
        elif mnem == "BGE":
            if self.n == self.v: next_pc = ins["target"]

        # --- Group 0xC: Immediate Shifts & Rotates ---
        elif mnem == "SHL":
            r16 = (self.r[v["rd"]] << v["imm4"]) & 0xFFFF
            self.r[v["rd"]] = r16; self.z = 1 if r16 == 0 else 0
        elif mnem == "SHR":
            amt = v["imm4"]
            if amt > 0:
                self.c = (self.r[v["rd"]] >> (amt - 1)) & 1
            r16 = (self.r[v["rd"]] >> amt) & 0xFFFF
            self.r[v["rd"]] = r16; self.z = 1 if r16 == 0 else 0
        elif mnem == "SAR":
            x = self.r[v["rd"]]
            sx = x - 0x10000 if (x & 0x8000) else x
            r16 = (sx >> v["imm4"]) & 0xFFFF
            self.r[v["rd"]] = r16; self.z = 1 if r16 == 0 else 0
        elif mnem == "ROR":
            amt = v["imm4"] & 15
            x = self.r[v["rd"]]
            r16 = ((x >> amt) | ((x << (16 - amt)) & 0xFFFF)) & 0xFFFF if amt else x
            self.r[v["rd"]] = r16; self.z = 1 if r16 == 0 else 0

        # --- Group 0xE: Hardware Crypto Acceleration ---
        elif mnem == "AESSBOX":
            x = self.r[v["rs"]]
            self.r[v["rd"]] = (AES_SBOX[x >> 8] << 8) | AES_SBOX[x & 0xFF]
        elif mnem == "AESISBOX":
            x = self.r[v["rs"]]
            self.r[v["rd"]] = (AES_ISBOX[x >> 8] << 8) | AES_ISBOX[x & 0xFF]
        elif mnem == "AESXTIME":
            x = self.r[v["rs"]]
            self.r[v["rd"]] = (_xtime(x >> 8) << 8) | _xtime(x & 0xFF)
        elif mnem == "GFMUL":
            self.r[v["rd"]] = _gfmul(self.r[v["rd"]] & 0xFF, self.r[v["rs"]] & 0xFF)
        elif mnem in ("SHA256S0", "SHA256S1", "SHA256W0", "SHA256W1"):
            x32 = (self.r[v["rd"]] << 16) | self.r[v["rs"]]
            if mnem == "SHA256S0":
                res = _rotr32(x32, 2) ^ _rotr32(x32, 13) ^ _rotr32(x32, 22)
            elif mnem == "SHA256S1":
                res = _rotr32(x32, 6) ^ _rotr32(x32, 11) ^ _rotr32(x32, 25)
            elif mnem == "SHA256W0":
                res = _rotr32(x32, 7) ^ _rotr32(x32, 18) ^ (x32 >> 3)
            else:
                res = _rotr32(x32, 17) ^ _rotr32(x32, 19) ^ (x32 >> 10)
            self.r[v["rd"]] = (res >> 16) & 0xFFFF
            self.hi = res & 0xFFFF
        else:
            raise RuntimeError(f"Unimplemented mnemonic in VM: {{mnem}}")

        self.pc = next_pc

    def run(self, max_steps: int = 5_000_000) -> int:
        """Run until HALT or max_steps / 持续运行直到遇到 HALT 指令或达到步数上限。"""
        while not self.halted and self.steps < max_steps:
            self.step()
        if not self.halted:
            raise RuntimeError(f"VM did not halt within {{max_steps}} steps (PC=0x{{self.pc:04X}})")
        return self.steps


if __name__ == "__main__":
    import sys, time
    from pathlib import Path
    if len(sys.argv) < 2:
        print("Usage: python risc16_vm.py <firmware.bin> [max_steps]")
        sys.exit(1)
    rom_data = Path(sys.argv[1]).read_bytes()
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 5_000_000
    t0 = time.time()
    vm = MiniRisc16VM(rom_data)
    executed = vm.run(max_steps=limit)
    dt = time.time() - t0
    print(f"[VM HALT] Executed {{executed:,}} instructions in {{dt:.2f}}s (PC=0x{{vm.pc:04X}})")
    print(f"  SRAM 0x8000 (AES-128) : {{bytes(vm.mem[0x8000:0x8010]).hex()}}")
    print(f"  SRAM 0x8020 (SHA-256) : {{bytes(vm.mem[0x8020:0x8040]).hex()}}")
    print(f"  SRAM 0x8060 (RSA Enc) : 0x{{struct.unpack_from('<Q', vm.mem, 0x8060)[0]:016X}}")
    print(f"  SRAM 0x8068 (RSA Dec) : 0x{{struct.unpack_from('<Q', vm.mem, 0x8068)[0]:016X}}")
    print(f"  SRAM 0x8080 (ECDH A)  : 0x{{struct.unpack_from('<Q', vm.mem, 0x8080)[0]:016X}}")
    print(f"  SRAM 0x8088 (ECDH B)  : 0x{{struct.unpack_from('<Q', vm.mem, 0x8088)[0]:016X}}")
    print(f"  SRAM 0x8090 (TRNG)    : 0x{{struct.unpack_from('<H', vm.mem, 0x8090)[0]:04X}}")
    print(f"  Post-ZEROIZE Regs     : R={{vm.r}}, HI={{vm.hi}}, Flags=(Z={{vm.z}},C={{vm.c}},N={{vm.n}},V={{vm.v}})")
'''
    out_path = OUT_DIR / "risc16_vm.py"
    out_path.write_text(code, encoding="utf-8")
    print(f"[GEN OK] Reference Crypto VM -> {out_path}")


def gen_ida_proc(spec, fields_by_name, entries):
    """Generate self-contained IDAPython processor_t module (IDA 7.4+ / 8.x / 9.x).
    生成单文件自包含的 IDAPython 处理器模块（可直接复制到 <IDA>/procs/）。"""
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
"""AUTO-GENERATED Self-Contained IDAPython Processor Module for MiniRisc16 v{spec['meta']['version']}.
自动生成的 MiniRisc16 v{spec['meta']['version']} 单文件自包含 IDAPython 处理器模块。

Installation / 安装方法:
  Copy this single file to `<IDA>/procs/` and restart IDA Pro (7.4+ / 8.x / 9.x).
  将本文件单独复制到 `<IDA>/procs/` 并重启 IDA，加载二进制时选择 MiniRisc16 即可。

Engineering Guarantees / 工程正确性保障:
  - Byte-addressed cnbits=8, dnbits=8 (consistent with ea+2, insn.size=2, get_next_word())
  - Returns 0 on undefined opcodes so IDA never converts data tables into fake instructions
  - Sets CF_STOP on JMP, RET, and HALT; emits fl_F / fl_CN / fl_JN xrefs accurately
  - Properly distinguishes 8-bit (LDB/STB -> dt_byte) vs 16-bit (LD/ST -> dt_word) operands
  - Always flushes output buffer via ctx.flush_outbuf()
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
    cnbits = 8   # Byte-addressed / 按字节寻址（与 insn.size=2 及 get_next_word 严格一致）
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
        "name": "MiniRisc16 Crypto Assembler",
        "header": ["; MiniRisc16 v2.0 Secure-Element Crypto-RISC ISA"],
        "origin": ".org",
        "end": ".end",
        "cmnt": ";",
        "ascsep": '"',
        "accsep": "'",
        "esccodes": "\\"\\'",
        "a_ascii": ".ascii",
        "a_byte": ".byte",
        "a_word": ".word",
        "a_dword": ".dword",
        "a_qword": ".qword",
        "a_bss": ".space %s",
        "a_equ": ".equ",
        "a_seg": "seg",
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
        "flag2": 0,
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

    def ev_ana_insn(self, insn):
        """Phase 1 (Analyze): decode 16-bit word -> populate insn.itype & operands.
        阶段一（解码）：读取 16 位指令字，填充助记符编号与操作数（兼容 IDA 7.x/8.x/9.x）。"""
        if insn.ea & 1:
            return 0
        word = insn.get_next_word()
        matched = None
        for op in _OPS:
            if (word & op["mask"]) == op["match"]:
                matched = op
                break
        if matched is None:
            return 0  # Reject unknown opcodes / 拒绝非法机器码，避免误把常量表当代码

        insn.itype = _ITYPE_BY_MNEM[matched["mnem"]]
        insn.auxpref = _FLOW_MAP[matched["flow"]]
        for opnd in (insn.Op1, insn.Op2, insn.Op3):
            opnd.type = ida_ua.o_void
            opnd.specflag1 = 0

        fmt = matched["fmt"]
        mnem = matched["mnem"]
        mem_dt = ida_ua.dt_byte if mnem in ("LDB", "STB") else ida_ua.dt_word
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
            insn.Op2.type, insn.Op2.value, insn.Op2.dtype = ida_ua.o_imm, vals["imm9"] & 0xFFFF, ida_ua.dt_word
        elif fmt == "RI_S9":
            insn.Op1.type, insn.Op1.reg, insn.Op1.dtype = ida_ua.o_reg, _REG_IDX[_GPRS[vals["rd"]]], ida_ua.dt_word
            insn.Op2.type, insn.Op2.value, insn.Op2.dtype = ida_ua.o_imm, vals["simm9"] & 0xFFFF, ida_ua.dt_word
            insn.Op2.specflag1 = 1  # Mark signed immediate for OOF_SIGNED / 标记有符号立即数
        elif fmt == "RI_HI8":
            insn.Op1.type, insn.Op1.reg, insn.Op1.dtype = ida_ua.o_reg, _REG_IDX[_GPRS[vals["rd"]]], ida_ua.dt_word
            insn.Op2.type, insn.Op2.value, insn.Op2.dtype = ida_ua.o_imm, vals["imm8"] & 0xFF, ida_ua.dt_byte
        elif fmt == "RI_SH4":
            insn.Op1.type, insn.Op1.reg, insn.Op1.dtype = ida_ua.o_reg, _REG_IDX[_GPRS[vals["rd"]]], ida_ua.dt_word
            insn.Op2.type, insn.Op2.value, insn.Op2.dtype = ida_ua.o_imm, vals["imm4"] & 0xF, ida_ua.dt_byte
        elif fmt == "MEM_LD":
            insn.Op1.type, insn.Op1.reg, insn.Op1.dtype = ida_ua.o_reg, _REG_IDX[_GPRS[vals["rd"]]], ida_ua.dt_word
            insn.Op2.type, insn.Op2.reg, insn.Op2.addr, insn.Op2.dtype = ida_ua.o_displ, _REG_IDX[_GPRS[vals["rs"]]], vals["simm6"] & 0xFFFF, mem_dt
        elif fmt == "MEM_ST":
            insn.Op1.type, insn.Op1.reg, insn.Op1.addr, insn.Op1.dtype = ida_ua.o_displ, _REG_IDX[_GPRS[vals["rd"]]], vals["simm6"] & 0xFFFF, mem_dt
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

    def ev_emu_insn(self, insn):
        """Phase 2 (Emulate): emit code cross-references & control-flow edges.
        阶段二（建图）：向 IDA 内核添加跳转/调用/顺序执行交叉引用，构建 CFG。"""
        flow = insn.auxpref & 0xFF
        if insn.Op1.type == ida_ua.o_near:
            ftype = ida_xref.fl_CN if flow == FLOW_CALL else ida_xref.fl_JN
            insn.add_cref(insn.Op1.addr, 0, ftype)
        if flow not in (FLOW_BRANCH, FLOW_RET):
            insn.add_cref(insn.ea + insn.size, 0, ida_xref.fl_F)
        return True

    def ev_out_operand(self, ctx, op):
        """Phase 3a: render one operand / 阶段三a：渲染单个操作数。"""
        if op.type == ida_ua.o_reg:
            ctx.out_register(self.reg_names[op.reg])
        elif op.type == ida_ua.o_imm:
            ctx.out_symbol("#")
            flags = ida_ua.OOFW_IMM | (ida_ua.OOF_SIGNED if op.specflag1 else 0)
            ctx.out_value(op, flags)
        elif op.type == ida_ua.o_near:
            if not ctx.out_name_expr(op, op.addr, ida_idaapi.BADADDR):
                ctx.out_line(f"0x{{op.addr:04X}}")
        elif op.type == ida_ua.o_displ:
            ctx.out_symbol("[")
            ctx.out_register(self.reg_names[op.reg])
            off = op.addr & 0xFFFF
            if off & 0x8000:
                off -= 0x10000
            if off != 0:
                ctx.out_symbol("+" if off > 0 else "-")
                ctx.out_line(str(abs(off)))
            ctx.out_symbol("]")
        else:
            return False
        return True

    def ev_out_insn(self, ctx):
        """Phase 3b: render full instruction line & flush buffer / 阶段三b：输出整行并刷新缓冲。"""
        ctx.out_mnemonic()
        if ctx.insn.Op1.type != ida_ua.o_void:
            ctx.out_one_operand(0)
        if ctx.insn.Op2.type != ida_ua.o_void:
            ctx.out_symbol(",")
            ctx.out_char(" ")
            ctx.out_one_operand(1)
        ctx.flush_outbuf()
        return True

    # IDA 7.x / 8.x backward-compatible callback aliases / 兼容旧版 IDA 回调别名
    notify_ana = ev_ana_insn
    notify_emu = ev_emu_insn
    notify_out_operand = ev_out_operand
    notify_out_insn = ev_out_insn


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
    gen_python_vm(spec)
    gen_ghidra(spec, fields_by_name)
    gen_ida_proc(spec, fields_by_name, entries)


if __name__ == "__main__":
    main()
