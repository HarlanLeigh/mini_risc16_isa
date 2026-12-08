# MiniRisc16 v2.0 — 面向芯片安全的自研 16 位密码 RISC 指令集与 SSOT 逆向工具链

[English](README.md) | [简体中文](README_ZH.md) | [指令集与机器码中文手册](docs/ISA_MANUAL_ZH.md) | [更新与补丁排错日志 (CHANGELOG)](CHANGELOG.md)

[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](#快速开始)
[![ISA: 59 Crypto Ops](https://img.shields.io/badge/ISA-59%20条芯片安全密码指令-purple.svg)](#芯片安全密码指令集架构59-条指令)
[![Bit Collisions: 0/65536](https://img.shields.io/badge/Opcode%20Audit-0%2F65536%20冲突-brightgreen.svg)](#自动化验证与质量门禁)
[![Verified: Ghidra 12.2 + IDA 9.5](https://img.shields.io/badge/真机实测-Ghidra%2012.2%20%2B%20IDA%20Pro%209.5-blue.svg)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**一份 YAML 指令集规范（`isa_spec.yaml`）→ 自动同步生成四套后端：零依赖 Python 汇编器 / 两遍符号化反汇编器、参考密码 CPU 虚拟机（`risc16_vm.py`）、严格符合 `SleighCompile` 规范的 Ghidra 处理器模块（含 P-Code 与 14 个硬件密码 `pcodeop` 原语），以及单文件自包含的 IDAPython `processor_t` 模块。**

为了在真实复杂度下验证这套自研安全芯片指令集及其反汇编/解码器的正确性，项目中的 `generated/demo.bin` 是一份完整的 **2,804 字节真实密码学固件**（源码 `examples/crypto_suite.asm`，含 1,165 条可执行机器指令，覆盖 49/59 种指令），完整实现了 **AES-128、SHA-256、RSA-62 与恒定时间 ECDH** 四大核心密码算法，并全部通过 FIPS-197、FIPS 180-4 与数学标准向量的逐比特校验。

> **全仓库中英文双语教学注释**：`isa_spec.yaml`、`gen_all.py`、`examples/crypto_suite.asm`、`test_all.py` 以及全部自动生成的工具与插件代码中，均编写了详尽的**中英文双语注释**，方便安全芯片研究者与逆向学习者逐行研读。

---

## 学习路线图：初学者版 vs 安全芯片进阶版

考虑到 **v2.0** 升级为面向 MCU 外挂安全芯片的完整密码指令集（59 条指令 + AES/SHA-256/RSA/ECDH 真实固件）后复杂度大幅提升，本仓库永久保留了最纯粹的 **v1.0 极简入门版**，建议按阶段循序渐进：

| 版本定位 | 分支 / 标签 | 适合人群 | 核心内容 |
| :--- | :--- | :--- | :--- |
| **极简入门版（初代）** | [`v1.0-minimal`](https://github.com/HarlanLeigh/mini_risc16_isa/tree/v1.0-minimal) / [`v1.0.0`](https://github.com/HarlanLeigh/mini_risc16_isa/releases/tag/v1.0.0) | **初级研究者 / 零基础入门** | 仅 20 条基础指令 + `1..5` 累加 Demo，15 分钟即可通读 SSOT → Python / Ghidra / IDA 全链路。 |
| **安全芯片密码版（当前）** | [`main`](https://github.com/HarlanLeigh/mini_risc16_isa/tree/main) / [`v2.0.0`](https://github.com/HarlanLeigh/mini_risc16_isa/releases/tag/v2.0.0) | **进阶 / 芯片安全与固件逆向研究者** | 59 条安全密码指令（`CSWAP`/`TRNG`/`ZEROIZE`/`MACU`/AES & SHA-256 硬件加速）、参考虚拟机与完整 AES-128 / SHA-256 / RSA-62 / ECDH 固件。 |

> **小技巧**：你可以在 GitHub 上直接打开 [`v1.0.0...v2.0.0` 变更对比](https://github.com/HarlanLeigh/mini_risc16_isa/compare/v1.0.0...v2.0.0)，直观学习一个极简教学 RISC 核是如何一步步演进为外挂安全加密芯片架构的。

---

## 架构总览

```mermaid
flowchart LR
    SPEC["isa_spec.yaml<br/>(单一事实来源 SSOT:<br/>59 条安全密码指令、HI/SP/LR/PC、<br/>14 个硬件 P-Code 原语)"] --> AUDIT["gen_all.py<br/>全空间 65,536 字<br/>位掩码冲突与内存重叠审计"]
    AUDIT --> PY["generated/risc16_tool.py<br/>汇编器 (.org/.word/.byte/LI) +<br/>两遍符号化反汇编器"]
    AUDIT --> VM["generated/risc16_vm.py<br/>参考密码 CPU 虚拟机<br/>(AES/SHA-256/大数/CSWAP/TRNG)"]
    AUDIT --> GHI["generated/ghidra/MiniRisc16.*<br/>.slaspec / .ldefs / .pspec / .cspec<br/>(反汇编 + P-Code 伪 C 反编译)"]
    AUDIT --> IDA["generated/ida/mini_risc16_proc.py<br/>单文件自包含 IDAPython processor_t<br/>(即拷即用，兼容 IDA 7.4+ / 8.x / 9.x)"]
    FW["examples/crypto_suite.asm<br/>AES-128 + SHA-256 + RSA + ECDH"] --> PY --> BIN["generated/demo.bin<br/>(2,804 B 已校验密码固件)"]
    BIN & PY & VM & GHI & IDA --> TEST["test_all.py<br/>6 套件端到端自动化验证<br/>(标准密码向量、65,536 穷举、<br/>模糊测试、SLEIGH 检查、IDA 模拟)"]
```

---

## 芯片安全密码指令集架构（59 条指令）

MiniRisc16 v2.0 对标真实**安全芯片（Secure Element / HSM 密码协处理器）**设计，提供 `R0..R7` 通用寄存器、乘加高位寄存器 `HI`、`SP`、`LR`、`PC` 及 `Z/C/N/V` 状态标志（16 位小端、字节编址 64 KB 地址空间）：

| 指令族 | 指令清单 | 芯片安全与密码算法核心作用 |
| :--- | :--- | :--- |
| **ALU 与多精度大数算术**（`op=0x0`，16 条） | `ADD`, `SUB`, `AND`, `OR`, `XOR`, `MOV`, `CMP`, `ADC`, `SBC`, `MULU`, `MACU`, `NOT`, `BSWAP`, `CSWAP`, `SHLR`, `SHRR` | `ADC`/`SBC` 带进借位链与 `MULU`/`MACU`（`(HI,rd) = rd*rs + HI`）驱动多字 **RSA** 与 **ECDH** 大数运算；`BSWAP` 处理 **SHA-256** 大端字节序；无分支 **`CSWAP`**（按进位标志 `C` 原子条件交换）防御蒙哥马利阶梯的计时与功耗侧信道攻击。 |
| **立即数与 16 位地址构造**（`op=0x1,0x2,0xB`） | `MOVI`, `ADDI`, `MOVHI`（配汇编伪指令 `LI rd, expr`） | 两条指令（`MOVI` + `MOVHI`）构造任意 16 位 SRAM 指针、ROM 常量表地址与掩码。 |
| **字节与半字访存**（`op=0x3,0x4,0x6,0x7`） | `LD`, `ST`, `LDB`, `STB`（`[base ± simm6]`） | 零扩展 8 位 `LDB`/`STB` 精准支撑 **AES** 字节级 ShiftRows/MixColumns/密钥扩展；16 位 `LD`/`ST` 支撑大数 Limb 与 SHA-256 半字存取。 |
| **系统、栈与硬件安全原语**（`op=0x5`，16 条） | `NOP`, `PUSH`, `POP`, `RET`, `HALT`, `ZEROIZE`, `MFHI`, `MTHI`, `MFLR`, `MTLR`, `MFSP`, `MTSP`, `TRNG`, `JALR`, `SETC`, `CLRC` | **`ZEROIZE`** 原子清零 `R0..R7`、`HI` 与所有标志位，防止密钥在寄存器残留泄露；**`TRNG`** 采样硬件真随机数；**`JALR`** 实现寄存器间接调用（在 `bn_modexp` 中动态切换通用 RSA 乘法器与梅森快速乘法器）；`MFLR`/`MTLR`/`MFSP`/`MTSP` 支持任意深度嵌套调用栈帧。 |
| **PC 相对控制流**（`op=0x8,0x9,0xA`） | `JMP`, `CALL`, `BEQ`, `BNE`, `BLT`, `BCS`, `BCC`, `BGE` | 字对齐有符号相对跳转（`JMP`/`CALL` 覆盖 ±4 KB；条件分支覆盖 ±256 B，含进借位判断 `BCS`/`BCC`）。 |
| **立即数移位与循环右移**（`op=0xC`，4 条） | `SHL`, `SHR`, `SAR`, `ROR` | 高效位提取（如 `SHR R2, #1` 将密钥位直接送入 `C` 驱动 `CSWAP`）、梅森素数域折叠移位（`>> 13`、`<< 3`）及 16 位循环右移。 |
| **专用硬件密码加速扩展**（`op=0xE`，8 条） | `AESSBOX`, `AESISBOX`, `AESXTIME`, `GFMUL`, `SHA256S0`, `SHA256S1`, `SHA256W0`, `SHA256W1` | 双字节并行 FIPS-197 AES 正/逆 S 盒与 `GF(2^8)` 有限域乘 2 / 乘法（模 `0x11B`），以及 FIPS 180-4 SHA-256 四大核心非线性函数 `Σ0`/`Σ1`/`σ0`/`σ1`（输入 `rd:rs`，输出 `rd:HI`）——在 Ghidra 中精确提升为 14 个 `define pcodeop` 硬件内建函数。 |

---

## 四大复杂密码算法实测固件（`examples/crypto_suite.asm` → `generated/demo.bin`）

`generated/demo.bin`（2,804 字节 = 2,330 B 代码段 / 1,165 条指令 + 474 B 只读密码常量表）在 `MiniRisc16VM` 上完整执行 **2,216,147 条指令** 后干净停机，所有 SRAM 输出与国际标准向量 100% 逐比特吻合：

| 密码算法 | 汇编固件实现细节 | SRAM 输出地址 | 虚拟机实测输出 | 权威校验基准 |
| :--- | :--- | :--- | :--- | :--- |
| **AES-128** | 完整 10 轮密钥扩展（`Rcon`）、双字节 `AESSBOX`、字节级 ShiftRows（`LDB`/`STB`）、并行 `AESXTIME` MixColumns、AddRoundKey | `0x8000..0x800F` | `3925841d02dc09fbdc118597196a0b32` | **FIPS-197 Appendix B** |
| **SHA-256** | 完整 64 字消息扩展（`SHA256W0`/`W1`）、64 轮主压缩（`SHA256S0`/`S1`、`Ch`、`Maj`）、`BSWAP` 大端摘要输出 | `0x8020..0x803F` | `ba7816bf8f01cfea414140de5dae2223` `b00361a396177a9cb410ff61f20015ad` | **FIPS 180-4 (`"abc"`)** |
| **RSA-62** | 4×16 位多精度 `MACU` 教科书乘法 + 128 位恢复余数通用模约减 + `JALR` 间接调用二进制模幂（`e=65537`） | `0x8060..0x806F` | 加密: `0x334A1B3C63F28F79` → 解密: `0x123456789ABCDEF0` | 严格满足 $m^{ed} \equiv m \pmod n$ |
| **ECDH** | 恒定时间 RFC 7748 蒙哥马利阶梯（$y^2=x^3+486662x^2+x \bmod (2^{61}-1)$），结合无分支 **`CSWAP`**、**梅森素数快速折叠模乘**（`bn_mul_mod_p61`）与费马小定理求逆 | `0x8080..0x808F` | `Alice_SS == Bob_SS == 0x02DFB324CB7946C5` | Curve25519 同构蒙哥马利曲线 |
| **芯片安全原语** | 硬件 `TRNG` 采样 + 原子 `ZEROIZE` 清零 + `HALT` 停机 | `0x8090` / 寄存器 | `TRNG=0xC838`，`R0..R7=0`，`HI=0`，`Z=C=N=V=0` | 防密钥残留清零校验 |

---

## 仓库目录结构

```text
mini_risc16_isa/
├── isa_spec.yaml                    # 单一事实来源（59 条安全密码指令，14 个 pcodeop，双语注释）
├── gen_all.py                       # 65,536 全空间位掩码审计器 + 四后端代码生成器
├── test_all.py                      # 6 套件端到端自动化验证与密码标准向量测试脚本
├── requirements.txt                 # 仅 gen_all.py 构建期依赖 PyYAML
├── docs/
│   └── ISA_MANUAL_ZH.md             # 独立中文指令集与机器码速查手册（全 59 条指令）
├── examples/
│   ├── crypto_suite.asm             # 完整 AES-128 + SHA-256 + RSA-62 + ECDH 汇编固件源码
│   └── crypto_suite_ref.c           # 1:1 可编译运行纯 C 参考源码（用于纯 C ↔ 汇编 ↔ Ghidra 伪 C 三方对照）
├── generated/
│   ├── risc16_tool.py               # 独立 Python 汇编器 + 两遍符号化反汇编器
│   ├── risc16_vm.py                 # 参考密码 CPU 虚拟机（支持执行与追踪全部 59 条指令）
│   ├── demo.bin                     # 汇编生成的 2,804 字节真实密码学固件
│   ├── ghidra/
│   │   ├── MiniRisc16.slaspec       # SLEIGH 指令解码与 P-Code 语义（含硬件密码原语）
│   │   ├── MiniRisc16.ldefs         # 语言注册文件（MiniRisc16:LE:16:default, v2.0）
│   │   ├── MiniRisc16.pspec         # 处理器规范（PC 与默认符号）
│   │   └── MiniRisc16.cspec         # 编译器规范（SP、LR 与调用约定）
│   └── ida/
│       └── mini_risc16_proc.py      # 单文件自包含 IDAPython processor_t 模块（60 项）
├── README.md                        # 英文文档
├── README_ZH.md                     # 简体中文文档（本文）
└── LICENSE                          # MIT 开源协议
```

---

## 快速开始

### 1. 安装构建期依赖
```bash
pip install -r requirements.txt
```
*（生成的 `risc16_tool.py`、`risc16_vm.py` 与 `mini_risc16_proc.py` 运行时均**零第三方依赖**。）*

### 2. 审计规范并生成全部四套后端
```bash
python gen_all.py
```
预期输出：
```text
[AUDIT OK] 59 instructions, 0 bit collisions (38486/65536 words assigned, 27050 reserved), 3 non-overlapping memory segments.
[GEN OK] Standalone Python tool -> .../generated/risc16_tool.py
[GEN OK] Reference Crypto VM -> .../generated/risc16_vm.py
[GEN OK] Ghidra language module -> .../generated/ghidra
[GEN OK] Self-contained IDAPython processor_t -> .../generated/ida/mini_risc16_proc.py
```

### 3. 自动化验证与质量门禁
```bash
python test_all.py
```
6 项全自动质量门禁：
1. **复杂密码固件回环一致性**：汇编 `examples/crypto_suite.asm` → `generated/demo.bin`（2,804 字节，覆盖 49/59 种指令），执行两遍符号化反汇编再重新汇编，断言 **100% 比特级一致**；
2. **参考虚拟机标准密码向量校验**：完整执行 `demo.bin` 全部 2,216,147 条指令，逐比特验证 **AES-128**、**SHA-256**、**RSA-62 加解密**、**ECDH (`Alice == Bob`)**、**TRNG**、**ZEROIZE**，并补充验证 `AESISBOX` 与 `GFMUL` 单元测试；
3. **65,536 全编码空间穷举校验**：穷举 `0x0000..0xFFFF`（`38,486` 个有效指令字、`27,050` 个保留字、`0` 冲突）；
4. **4,000 组随机模糊测试**：覆盖全部 59 条指令与边界操作数；
5. **严格 Ghidra SLEIGH 与 XML 静态检查器**：校验 `(lo,hi)` 位域语法、14 个 `define pcodeop` 声明、`*:1`/`*:2` 显式宽度访存、`return [LR];`、`call [rs];` 及 `.ldefs`/`.pspec`/`.cspec` 规范；
6. **严格 IDAPython `processor_t` 全量指令交叉校验**：模拟 IDA 内核，逐条核对 `demo.bin` 全部 1,165 条代码指令的助记符、`dt_byte` / `dt_word` 访存宽度、`CF_STOP`（`JMP`/`RET`/`HALT`）、`CF_CALL`（`CALL`/`JALR`）、`flush_outbuf()`、交叉引用与非法指令字（`0xFFFF`）拒绝逻辑。

### 4. 命令行反汇编与执行密码固件
```bash
# 两遍符号化反汇编（指定 RODATA_START = 0x091A 自动区分代码段与只读常量表）
python generated/risc16_tool.py disasm generated/demo.bin 0x0000 0x091A

# 直接在参考密码虚拟机上运行 demo.bin
python generated/risc16_vm.py generated/demo.bin
```

---

## 安装到 Ghidra 与 IDA Pro

### Ghidra（10.x / 11.x / 12.x）
1. 将 `generated/ghidra/*` 全部复制到 `<GHIDRA_HOME>/Ghidra/Processors/MiniRisc16/data/languages/`；
2. 在 `<GHIDRA_HOME>/Ghidra/Processors/MiniRisc16/` 目录下创建空文件 **`Module.manifest`**（Ghidra 11/12 注册处理器模块必需）；
3. 重启 Ghidra（或运行 `<GHIDRA_HOME>/support/sleigh.bat` 编译 `MiniRisc16.slaspec` → `MiniRisc16.sla`）；
4. 以 **Raw Binary** 导入 `generated/demo.bin`，选择 Language `MiniRisc16:LE:16:default`，在 CodeBrowser 中即可直观看到 **AES-128**、**SHA-256**、**RSA**、**ECDH** 的完整函数调用图（CFG）与伪 C 反编译结果（包括 `aes_sbox2()`、`sha256_s0_hi()`、`hw_trng16()` 等硬件密码原语！）。

### IDA Pro（7.4+ / 8.x / 9.x，Python 3）
1. 将单文件 `generated/ida/mini_risc16_proc.py` 复制到 `<IDA_HOME>/procs/`；
2. 重启 IDA，打开 `generated/demo.bin`，选择处理器 **`MiniRisc16 v2.0 Crypto Security RISC ISA`**；
3. 在 `0x0000` 处按 `C` 键，IDA 即可递归反汇编所有密码学子程序并自动生成完整函数流程图与交叉引用。

---

## 开源协议

[MIT](LICENSE)
