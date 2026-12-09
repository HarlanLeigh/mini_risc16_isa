# Changelog / 版本更新与补丁排错日志

All notable changes, real-machine compatibility patches, and root-cause analyses for **MiniRisc16** are documented in this file.  
本项目遵循 [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) 与 [Semantic Versioning 2.0.0 (语义化版本规范)](https://semver.org/)，详细记录每个版本的新增特性、真机逆向工具实测中定位的底层根因与补丁方案，方便安全芯片与逆向工程研究者查阅复现。

---

## [v2.0.2] - 2026-12-10 — Engineering Rigor, Alignment Hardening & SRAM Key Scrubbing

> **Summary / 概述**: Addressed every code, boundary, and technical-precision finding from an independent static engineering review — hardening assembler/disassembler alignment rules, adding explicit SRAM & stack key scrubbing (`sram_scrub`) to the demo firmware, and aligning all terminology, versioning, and security scope statements with strict engineering rigor.

### Added / 新增功能与防护
- **Assembler `.align N` & 2-Byte Alignment Enforcement (`gen_all.py` → `generated/risc16_tool.py`)**:
  - Added `.align N` directive (zero-pads until `pc % N == 0`).
  - Emitting any instruction, `LI`, or `.word` at an unaligned odd address now explicitly raises `ValueError` instead of silently producing misaligned bytecode.
- **Lossless Odd Trailing-Byte Disassembly (`disassemble_2pass`)**:
  - Odd-length binaries now explicitly emit the final byte as `.byte 0xXX` instead of silently dropping it, preserving bit-exact round-trip behavior.
- **Explicit SRAM & Stack Frame Scrubbing (`examples/crypto_suite.asm` → `sram_scrub @ 0x091C`, `examples/crypto_suite_ref.c`)**:
  - Added leaf routine `sram_scrub` before `ZEROIZE` to zeroize all 1,152 bytes of secret crypto workspaces (`0x8100..0x857F`: AES `RK[0..10]`, SHA-256 `W`/state, BigInt/ECDH ladder) plus 112 bytes of call stack frames (`0xEF80..0xEFEF`), demonstrating proper two-layer (memory + register) key hygiene.
- **Expanded Automated Regression Guards (`test_all.py`)**:
  - Added tests for odd-address rejection, `.align 2`, odd trailing-byte round-trip, and post-execution zero verification of all 1,264 scrubbed SRAM + stack bytes.

### Fixed & Clarified / 修正与口径校准
- **Instruction Count Comment (`isa_spec.yaml`)**: Corrected stale header comment from `49 Instructions` to `59 Instructions` (distinguishing 59 ISA ops from 49/59 opcodes exercised by `demo.bin`).
- **VM Positioning (`isa_spec.yaml`, `gen_all.py`, `README*`)**: Corrected `"Cycle-accurate"` / `"cycle-counting"` wording to **Instruction-Level Functional Reference VM** (counts executed instructions, not hardware clock cycles).
- **Security & Cryptographic Scope (`README.md`, `README_ZH.md`, `docs/ISA_MANUAL_ZH.md`, `examples/*`)**:
  - Added upfront **Scope & Security Boundaries** statement explicitly clarifying educational/prototyping positioning (not production crypto or certified secure-element silicon).
  - Corrected imprecise `"Curve25519-isomorphic"` phrasing to **"61-bit Montgomery toy curve over $p=2^{61}-1$ sharing Curve25519's equation form (not standard X25519)"** and labeled `RSA-62` as a scaled-down multi-limb demo.
  - Explicitly documented that VM `TRNG` is a seeded PRNG stub, `CSWAP` models functional branchless semantics (not physical side-channel proof), and `ZEROIZE` clears registers/flags only.
- **Versioning & Test Boundary Clarity**: Distinguished **ISA Spec `2.0`** (encoding/ABI) from **Toolchain Release `v2.0.2`**, and separated offline static/mock checks in `test_all.py` from live Ghidra 12.2 / IDA Pro 9.5 verification records.

---

## [v2.0.1] - 2026-12-08 — Real-Machine Ghidra 12.2 Decompiler & IDA Pro 9.5 Compatibility Patch

> **Summary / 概述**: End-to-end live verification on **Ghidra 12.2 PUBLIC** (both `SleighCompile` and C++ `decompile.exe` pseudocode decompilation) and **IDA Professional 9.5 (Python 3.14.4)** surfaced three subtle real-world toolchain pitfalls. All three root causes have been permanently fixed in the SSOT generator (`gen_all.py`) and guarded by automated regression checks in `test_all.py`.

### Added / 新增教学参考
- **1:1 Executable Pure C99 Reference (`examples/crypto_suite_ref.c`)**: Complete bilingual C99 equivalent of `examples/crypto_suite.asm` (covering all 14 functions `main`/`aes128_test`/`sha256_test`/`bn_*`/`rsa62_test`/`ecdh_*` annotated with exact Ghidra `FUN_XXXX` & IDA `sub_XXXX` addresses) for side-by-side **Pure C ↔ MiniRisc16 ASM ↔ Ghidra Decompiled C** reverse-engineering study.
- **Standalone Chinese ISA & Machine-Code Reference Manual (`docs/ISA_MANUAL_ZH.md`)**: Complete lookup manual covering registers & ABI (`MFLR`/`MTLR`, single-reg `PUSH`/`POP`), 64 KB memory map, 12 bitfield formats, all 59 instructions with exact 16-bit binary patterns, `mask/match`, little-endian machine-code examples, and hands-on manual decoding walkthroughs.

### Fixed / 补丁修复与根因定位

1. **Ghidra 12.2 C++ Decompiler (`decompile.exe`) Registration Failure (`error: syntax error`)**
   - **Symptom / 现象**: Listing disassembled `demo.bin` accurately, but opening any function (`FUN_001a`, `FUN_08d8`) showed `Decompiler: Unable to initialize the DecompilerInterface: Could not register program: ... error: syntax error`.
   - **Root Cause / 根因定位**: While Ghidra's Java frontend parses UTF-8 XML cleanly, the standalone C++ Decompiler engine (`decompile.exe`) uses a custom Bison XML parser (`xml.y`) that strictly requires 7-bit ASCII and rejects multi-byte UTF-8 Chinese characters inside `<!-- ... -->` XML comments in `.cspec` / `.pspec` / `.ldefs`.
   - **Fix / 修复方案**: Emitted strictly pure-ASCII comments across all 4 Ghidra files (`.ldefs`, `.pspec`, `.cspec`, `.slaspec`) in `gen_all.py`, and enforced `txt.isascii()` across all 4 files in `test_all.py` (Suite 5/6).
   - **Verified / 实测验证**: Live Ghidra 12.2 Decompiler cleanly decompiles `FUN_001a` (AES-128) into structured C `do { ... } while` loops, pointer arithmetic (`&DAT_091a` → `&DAT_8110`), and crypto intrinsics (`aes_sbox2`, `aes_xtime2`).

2. **Ghidra 12.2 `SleighCompile` (`sleigh.bat`) Lexer & Size-Inference Errors**
   - **Symptom / 现象**:
     - `BaseLexer` failed on `.slaspec` `#` comments containing UTF-8 Chinese characters whose byte sequence includes `0x85` (e.g., `内` = `E5 86 85`, interpreted as Unicode NEL newline under single-byte lexing).
     - `SHR` instruction failed with `Could not resolve at least 1 variable size` on `if (imm4 == 0) goto <no_c>;` because both `imm4` and `0` are unsized tokens.
   - **Fix / 修复方案**: Enforced pure-ASCII `.slaspec` comments (full bilingual docs stay in `isa_spec.yaml`) and introduced explicit 2-byte local `local amt:2 = imm4;` in `SHR` (`isa_spec.yaml`).
   - **Verified / 实测验证**: `sleigh.bat MiniRisc16.slaspec` compiles `MiniRisc16.sla` with **0 errors**.

3. **IDA Pro 9.5 (`IDAPython 9.5 / Python 3.14`) Processor Initialization & Signed Operand Overflow**
   - **Symptom / 现象**: Selecting `minirisc16` in IDA Pro 9.5 failed to initialize with `Assembler field 'a_seg' is missing or incorrectly defined`. Additionally, IDA 9.x uses `ev_*` processor callbacks and enforces unsigned 64-bit `uval_t`/`ea_t` on `op.value`/`op.addr`.
   - **Root Cause / 根因定位**: IDA 9.5 strictly validates required keys in `processor_t.assembler` (`a_seg`, `a_dword`, `a_qword`, `a_equ`, `flag2`, `header`) and prefers `ev_ana_insn` / `ev_emu_insn` / `ev_out_insn` / `ev_out_operand` over legacy `notify_*` hooks; negative signed immediates/displacements (`ADDI R3, #-1`, `LD R0, [R6-8]`) must be 16-bit masked and rendered via `OOF_SIGNED` / signed 16-bit decode.
   - **Fix / 修复方案**: Updated `gen_ida_proc()` in `gen_all.py` with full IDA 9.5 `assembler` metadata, native `ev_*` callbacks (keeping `notify_*` aliases for IDA 7.4–8.x compatibility), and unsigned-safe 16-bit immediate/displacement handling; added strict assertions in `test_all.py` (Suite 6/6).
   - **Verified / 实测验证**: Live IDA Pro 9.5 auto-discovered all 13 crypto subroutines (`sub_0` through `sub_8D8`), separated code (`0x0000..0x0919`) from ROM tables (`0x091A..0x0AF3`), and terminated `sub_0` cleanly at `HALT`.

---

## [v2.0.0] - 2026-12-08 — Secure-Element Cryptographic RISC-16 ISA

### Added / 新增特性
- **59-Instruction Chip-Security ISA** (`isa_spec.yaml`, 38,486/65,536 words assigned, **0 bitmask collisions**):
  - Multi-precision BigInt engine (`ADC`, `SBC`, `MULU`, `MACU`, architectural `HI` register).
  - Byte-level memory (`LDB`, `STB`), endian swap (`BSWAP`), register-indirect calls (`JALR`).
  - Hardware security & side-channel defense primitives: branchless constant-time **`CSWAP`**, hardware **`TRNG`**, atomic anti-leakage **`ZEROIZE`**, and **`HALT`**.
  - Dedicated `op=0xE` hardware crypto acceleration (`AESSBOX`, `AESISBOX`, `AESXTIME`, `GFMUL`, `SHA256S0`, `SHA256S1`, `SHA256W0`, `SHA256W1`) backed by 14 Ghidra `define pcodeop` intrinsics.
- **4th Synchronized Backend — Reference Crypto VM** (`generated/risc16_vm.py`): Executes full firmware and verifies cryptographic outputs from CLI or test harness.
- **Complex Cryptographic Firmware (`examples/crypto_suite.asm` → `generated/demo.bin`, 2,804 B / 1,165 insns / 49 unique opcodes)**:
  - **AES-128** verified against FIPS-197 Appendix B (`3925841d02dc09fbdc118597196a0b32`).
  - **SHA-256** verified against FIPS 180-4 `"abc"` (`ba7816bf...f20015ad`).
  - **RSA-62** multi-limb encrypt/decrypt round-trip (`0x334A1B3C63F28F79` → `0x123456789ABCDEF0`).
  - **ECDH** constant-time RFC 7748 Montgomery Ladder (`CSWAP` + Mersenne $p=2^{61}-1$ fast reduction): `Alice_SS == Bob_SS == 0x02DFB324CB7946C5`.
- **6-Suite Automated Verification** (`test_all.py`) & full **English + Chinese bilingual comments** across the entire codebase, plus beginner-to-advanced learning roadmap (`v1.0-minimal` ↔ `main`).

---

## [v1.0.0] - 2026-12-07 — Beginner / Minimal Educational Edition (Preserved on `v1.0-minimal`)

### Added / 初代发布
- **20-Instruction Minimal 16-bit RISC ISA** (`25,810/65,536` assigned, 0 collisions) preserved permanently on branch `v1.0-minimal` for beginners.
- **3 Synchronized Backends**: Zero-dependency Python Assembler/2-Pass Disassembler, Ghidra SLEIGH module, and IDAPython `processor_t`.
- **Minimal `demo.bin`**: Simple `sum 1..5` subroutine/loop/memory example with 5-suite verification harness.
