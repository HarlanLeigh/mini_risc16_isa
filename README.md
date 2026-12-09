# MiniRisc16 v2.0 — Secure-Element Cryptographic RISC-16 ISA & SSOT Reverse-Engineering Toolchain

[English](README.md) | [简体中文](README_ZH.md) | [ISA & Machine-Code Manual (ZH)](docs/ISA_MANUAL_ZH.md) | [Changelog & Patch Notes](CHANGELOG.md)

[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](#quick-start)
[![ISA: 59 Crypto Ops](https://img.shields.io/badge/ISA-59%20Instructions%20(Crypto%20SE)-purple.svg)](#cryptographic-isa-architecture-59-instructions)
[![Bit Collisions: 0/65536](https://img.shields.io/badge/Opcode%20Audit-0%2F65536%20Collisions-brightgreen.svg)](#verification--quality-gates)
[![Verified: Ghidra 12.2 + IDA 9.5](https://img.shields.io/badge/Verified-Ghidra%2012.2%20%2B%20IDA%20Pro%209.5-blue.svg)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**One YAML ISA specification (`isa_spec.yaml`, ISA Spec `2.0`) → automatically generates 4 synchronized backends: a zero-dependency Python Assembler / 2-Pass Disassembler, an Instruction-Level Functional Reference VM (`risc16_vm.py`), a `SleighCompile`-compliant Ghidra Processor Module (with P-Code & 14 crypto/system `pcodeop`s), and a self-contained IDAPython `processor_t` Module.**

To exercise both the custom **chip-security ISA** and every generated **disassembler/decoder** on realistic firmware complexity, `generated/demo.bin` is a **2,840-byte educational cryptographic firmware** (`examples/crypto_suite.asm`, 1,183 instructions exercising 49/59 unique opcodes) implementing **AES-128, SHA-256, RSA-62 (scaled-down demo), 61-bit Montgomery-curve ECDH (toy curve), and two-layer key hygiene (`sram_scrub` + `ZEROIZE`)**.

> **Scope & Security Boundaries (Read Before Use)**:
> - **Educational & Prototyping Only**: Designed for custom ISA learning, firmware reverse-engineering practice, and toolchain prototyping — **NOT** a production cryptographic library or certified secure element.
> - **Scaled-Down Asymmetric Parameters**: `AES-128` (FIPS-197 Appendix B) and `SHA-256` (`"abc"`, FIPS 180-4) execute full standard rounds; `RSA-62` (62-bit textbook modexp, no OAEP/PSS) and `ECDH` (61-bit Montgomery toy curve over $p=2^{61}-1$ sharing Curve25519's equation form — **not** standard X25519 and **not** mathematically isomorphic to Curve25519) are scaled-down demos for verifying multi-precision arithmetic and the X-only Montgomery ladder.
> - **Reference VM & Hardware Primitive Boundaries**: `risc16_vm.py` is an **instruction-level functional emulator** (counts instructions, not hardware clock cycles). `TRNG` uses Python's seeded `random.Random` PRNG for deterministic tests (not a physical entropy source); `CSWAP` models architectural branchless swap semantics (physical constant-time/side-channel safety requires RTL & silicon verification); `ZEROIZE` clears registers/flags only — secret SRAM & stack buffers require explicit software scrubbing (demonstrated by `sram_scrub @ 0x091C`).
> - **Versioning Convention**: **`ISA Spec 2.0`** denotes the architectural encoding/ABI version (`isa_spec.yaml` & `.ldefs`); **`Release v2.0.2`** denotes the current toolchain & documentation patch release (`CHANGELOG.md`).

> **Bilingual Educational Codebase / 双语教学注释**: Every source file (`isa_spec.yaml`, `gen_all.py`, `examples/crypto_suite.asm`, `examples/crypto_suite_ref.c`, `test_all.py`, and generated Python/IDA backends) contains thorough **English + Chinese comments** for researchers and learners. (Ghidra `.slaspec`/`.ldefs`/`.pspec`/`.cspec` remain pure ASCII for `SleighCompile` and C++ `decompile.exe` XML parser safety.)

---

## Learning Roadmap: Beginner vs. Secure-Element Edition

Because **v2.0** expands the ISA into a full Secure-Element cryptographic coprocessor (59 instructions + AES/SHA-256/RSA/ECDH firmware), we preserve the original **v1.0 Minimal Edition** permanently in this repository so newcomers can ramp up step by step:

| Edition | Branch / Tag | Audience | Scope |
| :--- | :--- | :--- | :--- |
| **Beginner / Minimal** | [`v1.0-minimal`](https://github.com/HarlanLeigh/mini_risc16_isa/tree/v1.0-minimal) / [`v1.0.0`](https://github.com/HarlanLeigh/mini_risc16_isa/releases/tag/v1.0.0) | First-time ISA / Ghidra / IDAPython learners | 20 basic RISC-16 instructions, simple `sum 1..5` demo, easiest to read end-to-end in 15 minutes. |
| **Secure-Element Crypto (Current)** | [`main`](https://github.com/HarlanLeigh/mini_risc16_isa/tree/main) / [`v2.0.2`](https://github.com/HarlanLeigh/mini_risc16_isa/releases/tag/v2.0.2) | Chip-security & firmware reverse-engineering researchers | ISA Spec `2.0` (59 instructions: `CSWAP`, `TRNG`, `ZEROIZE`, `MACU`, AES/SHA-256 ops), functional VM, `sram_scrub`, C99 reference, and AES-128 / SHA-256 / RSA-62 / 61-bit ECDH demo firmware. |

> **Tip**: Compare [`v1.0.0...v2.0.0`](https://github.com/HarlanLeigh/mini_risc16_isa/compare/v1.0.0...v2.0.0) on GitHub to see exactly how a minimal RISC core evolves into a dedicated external security coprocessor.

---

## Architecture Overview

```mermaid
flowchart LR
    SPEC["isa_spec.yaml<br/>(Single Source of Truth:<br/>59 Crypto Ops, HI/SP/LR/PC,<br/>14 P-Code Intrinsics)"] --> AUDIT["gen_all.py<br/>Exhaustive 65,536-Word<br/>Bitmask & Memory Overlap Audit"]
    AUDIT --> PY["generated/risc16_tool.py<br/>Assembler (.org/.align/.word/.byte/LI) +<br/>2-Pass Symbolizing Disassembler"]
    AUDIT --> VM["generated/risc16_vm.py<br/>Instruction-Level Functional VM<br/>(AES/SHA-256/BigInt/CSWAP/TRNG stub)"]
    AUDIT --> GHI["generated/ghidra/MiniRisc16.*<br/>.slaspec / .ldefs / .pspec / .cspec<br/>(Disassembly + P-Code Decompiler)"]
    AUDIT --> IDA["generated/ida/mini_risc16_proc.py<br/>Self-Contained IDAPython processor_t<br/>(Drop-in for IDA 7.4+ / 8.x / 9.x)"]
    FW["examples/crypto_suite.asm<br/>AES-128 + SHA-256 + RSA-62 + 61b ECDH + Scrub"] --> PY --> BIN["generated/demo.bin<br/>(2,840 B Educational Crypto Firmware)"]
    BIN & PY & VM & GHI & IDA --> TEST["test_all.py<br/>6-Suite Automated Checks<br/>(Round-Trip, VM Vectors, 65,536 Parity,<br/>Fuzzing, Offline SLEIGH Lint & IDA Mock)"]
```

---

## Cryptographic ISA Architecture (59 Instructions)

MiniRisc16 v2.0 models a **16-bit Secure Element / Hardware Security Module (HSM) coprocessor** (`R0..R7`, `HI`, `SP`, `LR`, `PC`, flags `Z/C/N/V`, little-endian byte-addressed 64 KB space):

| Group / Family | Instructions | Chip-Security & Cryptographic Role |
| :--- | :--- | :--- |
| **ALU & Multi-Precision BigInt** (`op=0x0`, 16 ops) | `ADD`, `SUB`, `AND`, `OR`, `XOR`, `MOV`, `CMP`, `ADC`, `SBC`, `MULU`, `MACU`, `NOT`, `BSWAP`, `CSWAP`, `SHLR`, `SHRR` | `ADC`/`SBC` carry chains & `MULU`/`MACU` (`(HI,rd) = rd*rs + HI`) drive multi-limb **RSA-62** & **ECDH**; `BSWAP` converts **SHA-256** big-endian words; branchless **`CSWAP`** (swap iff `C!=0`) models architectural constant-time conditional swap in the Montgomery ladder. |
| **Immediates & 16-bit Materialization** (`op=0x1,0x2,0xB`) | `MOVI`, `ADDI`, `MOVHI` (+ assembler pseudo-op `LI rd, expr`) | Load arbitrary 16-bit SRAM pointers, ROM table addresses, and masks in 2 words (`MOVI` + `MOVHI`). |
| **Byte & Word Memory Access** (`op=0x3,0x4,0x6,0x7`) | `LD`, `ST`, `LDB`, `STB` (`[base ± simm6]`) | Zero-extended 8-bit `LDB`/`STB` enable **AES** byte-level ShiftRows/MixColumns/KeySchedule alongside 16-bit word `LD`/`ST` for BigInt limbs and SHA-256 half-words. |
| **System, Stack & Security Primitives** (`op=0x5`, 16 ops) | `NOP`, `PUSH`, `POP`, `RET`, `HALT`, `ZEROIZE`, `MFHI`, `MTHI`, `MFLR`, `MTLR`, `MFSP`, `MTSP`, `TRNG`, `JALR`, `SETC`, `CLRC` | **`ZEROIZE`** clears `R0..R7`, `HI`, and flags (paired with `sram_scrub` for memory hygiene); **`TRNG`** models a hardware entropy read (seeded PRNG stub in VM); **`JALR`** supports indirect function-pointer dispatch (`bn_modexp`); `MFLR`/`MTLR`/`MFSP`/`MTSP` enable full nested stack frames. |
| **PC-Relative Control Flow** (`op=0x8,0x9,0xA`) | `JMP`, `CALL`, `BEQ`, `BNE`, `BLT`, `BCS`, `BCC`, `BGE` | Word-scaled signed offsets (`±4 KB` for `JMP`/`CALL`, `±256 B` for conditional branches including carry `BCS`/`BCC` for multi-precision arithmetic). |
| **Immediate Shifts & Rotates** (`op=0xC`, 4 ops) | `SHL`, `SHR`, `SAR`, `ROR` | Fast bit extraction (e.g., `SHR R2, #1` feeds `C` directly into `CSWAP`), Mersenne folding (`>> 13`, `<< 3`), and 16-bit rotates. |
| **Hardware Crypto Extension** (`op=0xE`, 8 ops) | `AESSBOX`, `AESISBOX`, `AESXTIME`, `GFMUL`, `SHA256S0`, `SHA256S1`, `SHA256W0`, `SHA256W1` | Dual-byte parallel FIPS-197 AES SubBytes/InvSubBytes & `GF(2^8)` xtime/mul (`0x11B`), plus hardware FIPS 180-4 SHA-256 `Σ0`, `Σ1`, `σ0`, `σ1` over `(rd:rs) -> (rd:HI)` — lifted to 14 dedicated Ghidra `define pcodeop` intrinsics. |

---

## Educational Cryptographic Firmware (`examples/crypto_suite.asm` → `generated/demo.bin`)

Running `generated/demo.bin` (2,840 bytes = 2,366 B code / 1,183 instructions + 474 B ROM tables) on the functional reference VM (`MiniRisc16VM`) executes **2,218,685 instructions** cleanly to `HALT` and produces bit-exact reference outputs in SRAM:

| Algorithm | Implementation Details | SRAM Output | Observed VM Output | Reference / Scope |
| :--- | :--- | :--- | :--- | :--- |
| **AES-128** | Full 10-round Key Expansion (`Rcon`), `AESSBOX`, ShiftRows (`LDB`/`STB`), parallel `AESXTIME` MixColumns, AddRoundKey | `0x8000..0x800F` | `3925841d02dc09fbdc118597196a0b32` | **FIPS-197 Appendix B** (standard test vector) |
| **SHA-256** | Full 64-word Message Schedule (`SHA256W0`/`W1`), 64-round compression (`SHA256S0`/`S1`, `Ch`, `Maj`), `BSWAP` digest | `0x8020..0x803F` | `ba7816bf8f01cfea414140de5dae2223` `b00361a396177a9cb410ff61f20015ad` | **FIPS 180-4 (`"abc"`)** (standard test vector) |
| **RSA-62** *(demo)* | 4×16-bit BigInt `MACU` schoolbook multiply + 128-bit restoring modular reduction + `bn_modexp` via `JALR` (`e=65537`) | `0x8060..0x806F` | Enc: `0x334A1B3C63F28F79` → Dec: `0x123456789ABCDEF0` | Scaled-down 62-bit textbook modexp demo |
| **ECDH** *(demo)* | X-only Montgomery ladder on 61-bit toy curve ($y^2=x^3+486662x^2+x \bmod (2^{61}-1)$) using `CSWAP`, fast Mersenne reduction (`bn_mul_mod_p61`), and Fermat inversion | `0x8080..0x808F` | `Alice_SS == Bob_SS == 0x02DFB324CB7946C5` | 61-bit Montgomery toy curve (**not** X25519) |
| **Key Hygiene** | `TRNG` stub sample + **`sram_scrub`** (wipes 1,152 B secret SRAM + 112 B stack) + `ZEROIZE` + `HALT` | `0x8090` / SRAM / Regs | `TRNG_stub=0xC838`, `0x8100..0x857F` & `0xEF80..0xEFEF` all `0`, `R0..R7=HI=flags=0` | Two-layer register + SRAM/stack cleanup demo |

---

## Repository Layout

```text
mini_risc16_isa/
├── isa_spec.yaml                    # SSOT ISA spec (59 crypto ops, 14 pcodeops, bilingual comments)
├── gen_all.py                       # 65,536-word auditor + 4-backend code generator
├── test_all.py                      # 6-suite automated verification & crypto vector test harness
├── requirements.txt                 # PyYAML (used only by gen_all.py)
├── docs/
│   └── ISA_MANUAL_ZH.md             # Standalone Chinese ISA & machine-code reference manual
├── examples/
│   ├── crypto_suite.asm             # Full AES-128 + SHA-256 + RSA-62 + ECDH assembly firmware
│   └── crypto_suite_ref.c           # 1:1 executable C99 reference (for C <-> ASM <-> Ghidra Decompiler study)
├── generated/
│   ├── risc16_tool.py               # Standalone Python Assembler + 2-Pass Disassembler
│   ├── risc16_vm.py                 # Instruction-level functional reference VM
│   ├── demo.bin                     # Assembled 2,840-byte educational crypto firmware
│   ├── ghidra/
│   │   ├── MiniRisc16.slaspec       # SLEIGH instruction & P-Code spec (with crypto pcodeops)
│   │   ├── MiniRisc16.ldefs         # Language definition (MiniRisc16:LE:16:default, v2.0)
│   │   ├── MiniRisc16.pspec         # Processor spec (PC + default symbols)
│   │   └── MiniRisc16.cspec         # Compiler spec (SP, LR, calling convention)
│   └── ida/
│       └── mini_risc16_proc.py      # Self-contained IDAPython processor_t module (60 entries)
├── README.md                        # English documentation
├── README_ZH.md                     # Chinese documentation
└── LICENSE                          # MIT License
```

---

## Quick Start

### 1. Install Build Dependency
```bash
pip install -r requirements.txt
```
*(Generated `risc16_tool.py`, `risc16_vm.py`, and `mini_risc16_proc.py` require **zero** external packages.)*

### 2. Audit Spec & Regenerate All 4 Backends
```bash
python gen_all.py
```
Expected output:
```text
[AUDIT OK] 59 instructions, 0 bit collisions (38486/65536 words assigned, 27050 reserved), 3 non-overlapping memory segments.
[GEN OK] Standalone Python tool -> .../generated/risc16_tool.py
[GEN OK] Reference Crypto VM -> .../generated/risc16_vm.py
[GEN OK] Ghidra language module -> .../generated/ghidra
[GEN OK] Self-contained IDAPython processor_t -> .../generated/ida/mini_risc16_proc.py
```

### 3. Run the 6-Suite Automated Checks (`test_all.py`)
```bash
python test_all.py
```
**Verification Scope (Automated vs. Live Tool Testing)**:
- **Automated in `test_all.py`**:
  1. **Firmware Round-Trip & Alignment Guards**: Assembles `examples/crypto_suite.asm` → `generated/demo.bin` (2,840 B / 1,183 insns, 49/59 unique opcodes), runs 2-pass disassembly → re-assemble bit-exact check, plus odd-PC rejection, `.align 2`, and odd trailing `.byte` round-trip tests.
  2. **Functional Reference VM Vectors & Key Hygiene**: Executes all 2,218,685 instructions of `demo.bin` and checks AES-128, SHA-256, RSA-62 demo, 61-bit ECDH demo, `sram_scrub` (1,264 B secret SRAM + stack wiped to `0`), `ZEROIZE`, `TRNG` stub, plus `AESISBOX`/`GFMUL` unit tests.
  3. **Exhaustive 65,536-Word Encoding Parity**: Sweeps `0x0000..0xFFFF` (`38,486` valid, `27,050` reserved, `0` decode/re-encode collisions — guarantees decoder injectivity, not cross-backend semantic equivalence).
  4. **Randomized Round-Trip Fuzzing**: 4,000 random cases across all 59 instructions and operand boundaries.
  5. **Offline Ghidra SLEIGH & XML Static Linter**: Validates pure-ASCII requirement across all 4 Ghidra files, token `(lo,hi)` rules, 14 `define pcodeop` declarations, `*:1`/`*:2`, `return [LR];`, `call [rs];`, and `.ldefs`/`.pspec`/`.cspec` XML structure.
  6. **Offline IDAPython `processor_t` Mock**: Exercises `ev_ana_insn`/`ev_emu_insn`/`ev_out_insn`, `assembler['a_seg']`, `dt_byte`/`dt_word`, `CF_STOP`/`CF_CALL`, `flush_outbuf()`, xrefs, and `0xFFFF` rejection across all 1,183 code instructions in `demo.bin`.
- **Live External Tool Verification (documented in `CHANGELOG.md`)**:
  - **Ghidra 12.2 PUBLIC**: `sleigh.bat` compiled `MiniRisc16.slaspec` → `MiniRisc16.sla` with `0` errors; live CodeBrowser + C++ Decompiler (`decompile.exe`) disassembled `demo.bin` and decompiled `aes128_test` into C pseudocode.
  - **IDA Professional 9.5 (Python 3.14.4)**: Live processor module loaded cleanly, auto-discovered subroutines, separated code from ROM tables, and stopped `main` at `HALT`.
  - **Host GCC (`-O2 -Wall -Wextra -std=c99`)**: Compiled and ran `examples/crypto_suite_ref.c` with `0` warnings and identical outputs.

### 4. Disassemble or Execute `demo.bin` from CLI
```bash
# 2-pass symbolizing disassembly (stop decoding at RODATA_START = 0x093E)
python generated/risc16_tool.py disasm generated/demo.bin 0x0000 0x093E

# Run demo.bin directly on the Instruction-Level Functional VM
python generated/risc16_vm.py generated/demo.bin
```

---

## Installing Into Ghidra & IDA Pro

### Ghidra (10.x / 11.x / 12.x)
1. Copy `generated/ghidra/*` to `<GHIDRA_HOME>/Ghidra/Processors/MiniRisc16/data/languages/`.
2. Create an empty `<GHIDRA_HOME>/Ghidra/Processors/MiniRisc16/Module.manifest` file (required by Ghidra 11/12).
3. Restart Ghidra (or run `<GHIDRA_HOME>/support/sleigh.bat` to compile `MiniRisc16.slaspec` → `MiniRisc16.sla`).
4. Import `generated/demo.bin` as **Raw Binary**, select Language `MiniRisc16:LE:16:default`, and inspect the **AES-128**, **SHA-256**, **RSA**, and **ECDH** call graphs and decompiled C pseudocode (with hardware intrinsics like `aes_sbox2()`, `sha256_s0_hi()`, `hw_trng16()` cleanly visible!).

### IDA Pro (7.4+ / 8.x / 9.x, Python 3)
1. Copy `generated/ida/mini_risc16_proc.py` into `<IDA_HOME>/procs/`.
2. Restart IDA, open `generated/demo.bin`, and choose processor **`MiniRisc16 v2.0 Crypto Security RISC ISA`**.
3. Press `C` at `0x0000` to recursively disassemble all cryptographic routines and build complete Function Graphs & XREFs.

---

## License

[MIT](LICENSE)
