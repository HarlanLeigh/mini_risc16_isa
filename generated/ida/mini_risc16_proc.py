# -*- coding: utf-8 -*-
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

_SPEC = json.loads("{\"meta\": {\"name\": \"MiniRisc16\", \"id\": \"MiniRisc16:LE:16:default\", \"description\": \"Minimal 16-bit Custom RISC ISA (SSOT Template)\", \"endian\": \"little\", \"insn_bits\": 16, \"insn_align\": 2, \"addr_bits\": 16, \"ida_proc_id\": 35350}, \"reg_names\": [\"R0\", \"R1\", \"R2\", \"R3\", \"R4\", \"R5\", \"R6\", \"R7\", \"SP\", \"LR\", \"PC\", \"Z\", \"C\", \"N\", \"V\"], \"gprs\": [\"R0\", \"R1\", \"R2\", \"R3\", \"R4\", \"R5\", \"R6\", \"R7\"], \"fields\": {\"op\": {\"name\": \"op\", \"lo\": 12, \"hi\": 15, \"signed\": false}, \"rd\": {\"name\": \"rd\", \"lo\": 9, \"hi\": 11, \"signed\": false, \"is_reg\": true}, \"rs\": {\"name\": \"rs\", \"lo\": 6, \"hi\": 8, \"signed\": false, \"is_reg\": true}, \"b4_5\": {\"name\": \"b4_5\", \"lo\": 4, \"hi\": 5, \"signed\": false}, \"b6_8\": {\"name\": \"b6_8\", \"lo\": 6, \"hi\": 8, \"signed\": false}, \"b9_11\": {\"name\": \"b9_11\", \"lo\": 9, \"hi\": 11, \"signed\": false}, \"b8_11\": {\"name\": \"b8_11\", \"lo\": 8, \"hi\": 11, \"signed\": false}, \"b4_11\": {\"name\": \"b4_11\", \"lo\": 4, \"hi\": 11, \"signed\": false}, \"subop\": {\"name\": \"subop\", \"lo\": 0, \"hi\": 3, \"signed\": false}, \"imm9\": {\"name\": \"imm9\", \"lo\": 0, \"hi\": 8, \"signed\": false}, \"simm9\": {\"name\": \"simm9\", \"lo\": 0, \"hi\": 8, \"signed\": true}, \"simm6\": {\"name\": \"simm6\", \"lo\": 0, \"hi\": 5, \"signed\": true}, \"rel8\": {\"name\": \"rel8\", \"lo\": 0, \"hi\": 7, \"signed\": true, \"scale\": 2}, \"rel12\": {\"name\": \"rel12\", \"lo\": 0, \"hi\": 11, \"signed\": true, \"scale\": 2}}, \"ops\": [{\"mnem\": \"MOV\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 0, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"ADD\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 1, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"SUB\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 2, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"AND\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 3, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"OR\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 4, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"XOR\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 5, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"CMP\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 6, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"]}, {\"mnem\": \"MOVI\", \"fmt\": \"RI_U9\", \"mask\": 61440, \"match\": 4096, \"flow\": \"normal\", \"fields\": [\"rd\", \"imm9\"]}, {\"mnem\": \"ADDI\", \"fmt\": \"RI_S9\", \"mask\": 61440, \"match\": 8192, \"flow\": \"normal\", \"fields\": [\"rd\", \"simm9\"]}, {\"mnem\": \"LD\", \"fmt\": \"MEM_LD\", \"mask\": 61440, \"match\": 12288, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\", \"simm6\"]}, {\"mnem\": \"ST\", \"fmt\": \"MEM_ST\", \"mask\": 61440, \"match\": 16384, \"flow\": \"normal\", \"fields\": [\"rd\", \"simm6\", \"rs\"]}, {\"mnem\": \"NOP\", \"fmt\": \"NONE\", \"mask\": 65535, \"match\": 20480, \"flow\": \"normal\", \"fields\": []}, {\"mnem\": \"PUSH\", \"fmt\": \"R_SRC\", \"mask\": 65087, \"match\": 20481, \"flow\": \"normal\", \"fields\": [\"rs\"]}, {\"mnem\": \"POP\", \"fmt\": \"R_DST\", \"mask\": 61951, \"match\": 20482, \"flow\": \"normal\", \"fields\": [\"rd\"]}, {\"mnem\": \"RET\", \"fmt\": \"NONE\", \"mask\": 65535, \"match\": 20483, \"flow\": \"ret\", \"fields\": []}, {\"mnem\": \"JMP\", \"fmt\": \"REL12\", \"mask\": 61440, \"match\": 32768, \"flow\": \"branch\", \"fields\": [\"rel12\"]}, {\"mnem\": \"CALL\", \"fmt\": \"REL12\", \"mask\": 61440, \"match\": 36864, \"flow\": \"call\", \"fields\": [\"rel12\"]}, {\"mnem\": \"BEQ\", \"fmt\": \"REL8\", \"mask\": 65280, \"match\": 40960, \"flow\": \"cond\", \"fields\": [\"rel8\"]}, {\"mnem\": \"BNE\", \"fmt\": \"REL8\", \"mask\": 65280, \"match\": 45056, \"flow\": \"cond\", \"fields\": [\"rel8\"]}, {\"mnem\": \"BLT\", \"fmt\": \"REL8\", \"mask\": 65280, \"match\": 49152, \"flow\": \"cond\", \"fields\": [\"rel8\"]}]}")
_FIELDS = _SPEC["fields"]
_GPRS = _SPEC["gprs"]
_REG_NAMES = _SPEC["reg_names"]
_REG_IDX = {n: i for i, n in enumerate(_REG_NAMES)}
_OPS = _SPEC["ops"]
_ADDR_MASK = (1 << _SPEC["meta"]["addr_bits"]) - 1

FLOW_NORMAL, FLOW_BRANCH, FLOW_COND, FLOW_CALL, FLOW_RET = 0, 1, 2, 3, 4
_FLOW_MAP = {"normal": 0, "branch": 1, "cond": 2, "call": 3, "ret": 4}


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


_INSTRUC = [{"name": "", "feature": 0}]
_OP_BY_ITYPE = [None]
_ITYPE_BY_MNEM = {}
for _op in _OPS:
    _it = len(_INSTRUC)
    _INSTRUC.append({"name": _op["mnem"], "feature": _ida_feature(_op["flow"])})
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

    assembler = {
        "flag": ida_idp.ASH_HEXF3 | ida_idp.ASD_DECF0 | ida_idp.ASO_OCTF1 | ida_idp.ASB_BINF3,
        "uflag": 0,
        "name": "MiniRisc16 Assembler",
        "origin": ".org",
        "end": ".end",
        "cmnt": ";",
        "ascsep": '"',
        "accsep": "'",
        "esccodes": "\"\'",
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
    }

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
        vals = {}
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
                ctx.out_line(f"0x{op.addr:04X}")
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
