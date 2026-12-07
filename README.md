# MiniRisc16 — Single-Source-of-Truth (SSOT) Custom ISA Reverse-Engineering Toolchain

[English](README.md) | [简体中文](README_ZH.md)

[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](#quick-start)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Bit Collisions: 0/65536](https://img.shields.io/badge/Opcode%20Audit-0%2F65536%20Collisions-brightgreen.svg)](#verification--quality-gates)

**One YAML ISA specification (`isa_spec.yaml`) → automatically generates a standalone Python Assembler/2-Pass Disassembler, a `SleighCompile`-compliant Ghidra Processor Module (with P-Code decompilation), and a self-contained IDAPython `processor_t` Module.**

Designed as a clean, production-grade reference template for reverse engineers and embedded systems developers who need to:
- Build disassembler/decompiler support for **proprietary / undocumented MCU ISAs** from a hardware datasheet;
- Prototype **custom RISC instruction sets / extensions** without manually maintaining inconsistent decoder tables across tools.

---

## Architecture Overview

```mermaid
flowchart LR
    SPEC["isa_spec.yaml<br/>(Single Source of Truth:<br/>Registers, Memory Map, Bitfields, P-Code)"] --> AUDIT["gen_all.py<br/>Exhaustive 65,536-Word<br/>Bitmask Collision & Overlap Audit"]
    AUDIT --> PY["generated/risc16_tool.py<br/>Zero-Dep Assembler +<br/>2-Pass Symbolizing Disassembler"]
    AUDIT --> GHI["generated/ghidra/MiniRisc16.*<br/>.slaspec / .ldefs / .pspec / .cspec<br/>(Disassembly + Ghidra Decompiler)"]
    AUDIT --> IDA["generated/ida/mini_risc16_proc.py<br/>Self-Contained IDAPython processor_t<br/>(Drop-in for IDA 7.4+ / 8.x / 9.x)"]
    PY & GHI & IDA --> TEST["test_all.py<br/>5-Suite Automated Verification<br/>(Round-Trip, 65,536 Parity, SLEIGH Lint, IDA Mock)"]
```

---

## Key Engineering Highlights

| Component | Highlights & Pitfalls Explicitly Solved |
| :--- | :--- |
| **SSOT Spec (`isa_spec.yaml`)** | 20 clean 16-bit RISC instructions covering hierarchical main/sub-opcode decoding (`op=0x0` ALU family, `op=0x5` stack/sys family), unsigned/signed 9-bit immediates, base+offset memory ops (`LD`/`ST`), and word-scaled PC-relative branches (`JMP`/`CALL`/`BEQ`/`BNE`/`BLT`). |
| **Build-Time Formal Audit (`gen_all.py`)** | Exhaustively checks all **65,536** 16-bit words (`0x0000..0xFFFF`) to guarantee **zero bitmask collisions** (25,810 assigned, 39,726 reserved) and non-overlapping `ROM`/`RAM`/`MMIO` memory regions. |
| **Ghidra SLEIGH Module** | Generates strictly compliant `.slaspec`, `.ldefs`, `.pspec`, and `.cspec`: correct `(lo,hi)` token bit ordering without stray semicolons, all display/semantic fields bound in `is` patterns, PC-relative branch sub-constructors (`rel12_tgt`/`rel8_tgt`), proper `*:2 ea` deref, `call` / `return [LR];`, `<programcounter register="PC"/>`, `<stackpointer>`, and `<global>`. |
| **IDAPython Processor Module** | Single self-contained file (`mini_risc16_proc.py`) ready to drop into `<IDA>/procs/`: consistent byte-addressed `cnbits=8`/`dnbits=8` with `get_next_word()`, rejects undefined words (`return 0`), sets `CF_STOP` on both `JMP` and `RET`, emits `fl_F`/`fl_CN`/`fl_JN` crefs, uses `o_displ` for `[reg±off]`, and calls `ctx.flush_outbuf()`. |
| **Zero-Dep Python Tool (`risc16_tool.py`)** | Includes both a 2-pass label-aware Assembler and a 2-pass symbolizing Disassembler with zero runtime third-party dependencies. |

---

## Repository Layout

```text
mini_risc16_isa/
├── isa_spec.yaml                    # Single Source of Truth ISA specification
├── gen_all.py                       # Exhaustive auditor + 3-backend code generator
├── test_all.py                      # 5-suite automated verification & fuzzing harness
├── requirements.txt                 # PyYAML (used only by gen_all.py)
├── LICENSE                          # MIT License
└── generated/
    ├── risc16_tool.py               # Standalone Python Assembler + 2-Pass Disassembler
    ├── demo.bin                     # Assembled demo binary (sum 1..5 loop)
    ├── ghidra/
    │   ├── MiniRisc16.slaspec       # SLEIGH instruction & P-Code specification
    │   ├── MiniRisc16.ldefs         # Language definition (MiniRisc16:LE:16:default)
    │   ├── MiniRisc16.pspec         # Processor spec (PC + default symbols)
    │   └── MiniRisc16.cspec         # Compiler spec (SP, LR, calling convention)
    └── ida/
        └── mini_risc16_proc.py      # Self-contained IDAPython processor_t module
```

---

## Quick Start

### 1. Install Build Dependency
```bash
pip install -r requirements.txt
```
*(Note: the generated `generated/risc16_tool.py` and `generated/ida/mini_risc16_proc.py` require **zero** external packages.)*

### 2. Audit Spec & Regenerate All 3 Backends
```bash
python gen_all.py
```
Expected output:
```text
[AUDIT OK] 20 instructions, 0 bit collisions (25810/65536 words assigned, 39726 reserved), 3 non-overlapping memory segments.
[GEN OK] Standalone Python tool -> .../generated/risc16_tool.py
[GEN OK] Ghidra language module -> .../generated/ghidra
[GEN OK] Self-contained IDAPython processor_t -> .../generated/ida/mini_risc16_proc.py
```

### 3. Run the 5-Suite Verification Harness
```bash
python test_all.py
```
This runs:
1. **Demo Round-Trip**: Assembles a subroutine/loop/memory demo (`demo.bin`), performs 2-pass disassembly with automatic `sub_XXXX` / `L_XXXX` labels, re-assembles the output, and asserts **100% bit-exact parity**;
2. **Exhaustive 65,536-Word Parity**: Decodes every single 16-bit integer `0x0000..0xFFFF` and verifies re-encoding every valid word reproduces the exact original opcode;
3. **Randomized Round-Trip Fuzzing**: 2,000 random instruction + boundary operand cases;
4. **Strict Ghidra SLEIGH & XML Linter**: Verifies token `(lo,hi)` syntax, pattern bindings, P-Code forms, and `.ldefs`/`.pspec`/`.cspec` tags;
5. **Strict IDA Pro Behavioral Mock**: Cross-checks `notify_ana`, `notify_emu`, `notify_out_insn`, `flush_outbuf()`, `CF_STOP`, and crefs against the Python reference decoder across every instruction in `demo.bin` plus invalid opcodes.

### 4. Disassemble a Binary from CLI
```bash
python generated/risc16_tool.py disasm generated/demo.bin 0x0000
```

---

## Installing Into Ghidra & IDA Pro

### Ghidra (10.x / 11.x / 12.x — Verified on Ghidra 12.2 PUBLIC)
1. Copy `generated/ghidra/*` to `<GHIDRA_HOME>/Ghidra/Processors/MiniRisc16/data/languages/`.
2. Create an empty `<GHIDRA_HOME>/Ghidra/Processors/MiniRisc16/Module.manifest` file (required by Ghidra 11/12 to register the processor module).
3. Restart Ghidra (or pre-compile with `<GHIDRA_HOME>/support/sleigh.bat` / `sleigh` → compiles `MiniRisc16.slaspec` → `MiniRisc16.sla` with **0 errors**).
4. Import `generated/demo.bin` as **Raw Binary**, select Language `MiniRisc16:LE:16:default`, and open in CodeBrowser to view disassembly, Function Graph (CFG), and decompiled C pseudocode.

### IDA Pro (7.4+ / 8.x / 9.x, Python 3)
1. Copy the single file `generated/ida/mini_risc16_proc.py` into `<IDA_HOME>/procs/`.
2. Restart IDA, open `generated/demo.bin`, and select processor **`Minimal 16-bit Custom RISC ISA (SSOT Template)`**.
3. Press `C` at `0x0000` to recursively disassemble and build function graphs & XREFs.

---

## Extending to Your Own ISA

1. Edit `isa_spec.yaml` to update registers, memory map, token bitfields, and instruction encodings/P-Code.
2. Run `python gen_all.py && python test_all.py` to immediately catch any bitmask overlap or encoding bug before touching Ghidra or IDA.

## License

[MIT](LICENSE)
