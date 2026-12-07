# MiniRisc16 — 单一事实来源（SSOT）自定义指令集逆向工具链模板

[English](README.md) | [简体中文](README_ZH.md)

[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](#快速开始)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Bit Collisions: 0/65536](https://img.shields.io/badge/Opcode%20Audit-0%2F65536%20Collisions-brightgreen.svg)](#自动化验证与质量门禁)

**一份 YAML 指令集定义文件（`isa_spec.yaml`）→ 自动生成三套逆向后端：零依赖 Python 汇编器 / 两遍符号化反汇编器、严格符合 `SleighCompile` 规范的 Ghidra 处理器模块（含 P-Code 反编译支持），以及单文件自包含的 IDAPython `processor_t` 处理器模块。**

本项目专为嵌入式固件逆向工程师和底层系统开发者打造，适用于以下场景：
- 面对**私有 / 无公开工具链的专用 MCU 指令集**，根据芯片手册快速构建反汇编与反编译支持；
- 设计或原型验证**自定义 RISC 指令集 / 私有扩展指令**，彻底避免在 Python 脚本、Ghidra 和 IDA Pro 之间手工同步多套解码表导致的维护灾难。

---

## 架构总览

```mermaid
flowchart LR
    SPEC["isa_spec.yaml<br/>(单一事实来源 SSOT:<br/>寄存器、内存映射、位域编码、P-Code 语义)"] --> AUDIT["gen_all.py<br/>全空间 65,536 字<br/>位掩码冲突与内存重叠审计"]
    AUDIT --> PY["generated/risc16_tool.py<br/>零依赖 Python 汇编器 +<br/>两遍符号化反汇编器"]
    AUDIT --> GHI["generated/ghidra/MiniRisc16.*<br/>.slaspec / .ldefs / .pspec / .cspec<br/>(支持反汇编与 Ghidra F5 反编译)"]
    AUDIT --> IDA["generated/ida/mini_risc16_proc.py<br/>单文件自包含 IDAPython processor_t<br/>(兼容 IDA 7.4+ / 8.x / 9.x)"]
    PY & GHI & IDA --> TEST["test_all.py<br/>5 套件自动化验证<br/>(回环一致、65,536 全空间 parity、SLEIGH 检查、IDA 模拟)"]
```

---

## 核心工程亮点

| 模块 | 工程实现与规避的经典深坑 |
| :--- | :--- |
| **SSOT 规范 (`isa_spec.yaml`)** | 定义 20 条清晰的 16 位定长 RISC 指令，涵盖主/子操作码分层解码（`op=0x0` ALU 族、`op=0x5` 栈与系统族）、无符号/有符号 9 位立即数、基址+偏移访存（`LD`/`ST`）以及按字缩放的 PC 相对跳转（`JMP`/`CALL`/`BEQ`/`BNE`/`BLT`）。 |
| **构建期形式化审计 (`gen_all.py`)** | 遍历穷举全部 **65,536** 个 16 位指令字（`0x0000..0xFFFF`），强制保证 **0 个位掩码重叠冲突**（25,810 个有效指令字、39,726 个保留字），同时校验 `ROM`/`RAM`/`MMIO` 地址段无重叠。 |
| **Ghidra SLEIGH 模块** | 生成严格兼容 `SleighCompile` 的 `.slaspec`/`.ldefs`/`.pspec`/`.cspec`：正确的 `(lo,hi)` 位域顺序且无多余分号、展示区与语义区用到的字段均在 `is` 模式中显式绑定、PC 相对跳转子构造器（`rel12_tgt`/`rel8_tgt`）、标准 `*:2 ea` 解引用、`call` / `return [LR];`，以及规范的 `<programcounter register="PC"/>`、`<stackpointer>`、`<global>` 配置。 |
| **IDAPython 处理器模块** | 单文件完全自包含（`mini_risc16_proc.py`），可直接复制到 `<IDA>/procs/` 加载：统一采用字节编址（`cnbits=8`/`dnbits=8`）配 `get_next_word()`、非法指令字严格 `return 0` 拒绝、为 `JMP`/`RET` 正确设置 `CF_STOP` 控制流终结标志、发出 `fl_F`/`fl_CN`/`fl_JN` 交叉引用、`[reg±off]` 使用 `o_displ`，并正确调用 `ctx.flush_outbuf()`。 |
| **零依赖 Python 工具 (`risc16_tool.py`)** | 内置支持标签解析的两遍汇编器与自动生成 `sub_XXXX` / `L_XXXX` 符号的两遍反汇编器，运行时不依赖任何第三方库。 |

---

## 仓库目录结构

```text
mini_risc16_isa/
├── isa_spec.yaml                    # 单一事实来源（SSOT）指令集规范
├── gen_all.py                       # 全空间位掩码审计器 + 三后端代码生成器
├── test_all.py                      # 5 套件自动化验证与模糊测试脚本
├── requirements.txt                 # 仅 gen_all.py 构建期依赖 PyYAML
├── README.md                        # 英文文档
├── README_ZH.md                     # 简体中文文档（本文）
├── LICENSE                          # MIT 开源协议
└── generated/
    ├── risc16_tool.py               # 独立 Python 汇编器 + 两遍符号化反汇编器
    ├── demo.bin                     # 汇编生成的示例固件（1..5 累加子程序）
    ├── ghidra/
    │   ├── MiniRisc16.slaspec       # SLEIGH 指令解码与 P-Code 语义定义
    │   ├── MiniRisc16.ldefs         # 语言注册文件（MiniRisc16:LE:16:default）
    │   ├── MiniRisc16.pspec         # 处理器规范（PC 与默认符号）
    │   └── MiniRisc16.cspec         # 编译器规范（SP、LR 与调用约定）
    └── ida/
        └── mini_risc16_proc.py      # 单文件自包含 IDAPython processor_t 模块
```

---

## 快速开始

### 1. 安装构建期依赖
```bash
pip install -r requirements.txt
```
*（注：生成后的 `generated/risc16_tool.py` 和 `generated/ida/mini_risc16_proc.py` 均**零第三方依赖**。）*

### 2. 执行规范审计并生成全部三套后端
```bash
python gen_all.py
```
预期输出：
```text
[AUDIT OK] 20 instructions, 0 bit collisions (25810/65536 words assigned, 39726 reserved), 3 non-overlapping memory segments.
[GEN OK] Standalone Python tool -> .../generated/risc16_tool.py
[GEN OK] Ghidra language module -> .../generated/ghidra
[GEN OK] Self-contained IDAPython processor_t -> .../generated/ida/mini_risc16_proc.py
```

### 3. 自动化验证与质量门禁
```bash
python test_all.py
```
验证套件包含：
1. **Demo 回环一致性测试**：汇编包含子程序调用、循环与访存的示例程序（`demo.bin`），执行两遍符号化反汇编（自动生成 `sub_XXXX`/`L_XXXX`），再重新汇编，断言**字节级 100% 一致**；
2. **65,536 全指令空间穷举校验**：解码 `0x0000..0xFFFF` 中的每一个 16 位值，并验证所有合法指令重编码后与原始机器码完全一致；
3. **随机模糊回环测试**：生成 2,000 组随机指令与边界操作数进行汇编/反汇编往返测试；
4. **严格 Ghidra SLEIGH 与 XML 静态检查器**：校验 `(lo,hi)` 位域语法、模式绑定、`P-Code` 书写及 `.ldefs`/`.pspec`/`.cspec` 关键标签；
5. **严格 IDA Pro 行为模拟测试**：在离线环境下模拟 `notify_ana`、`notify_emu`、`notify_out_insn`、`flush_outbuf()`、`CF_STOP` 与交叉引用（cref），与 Python 参考解码器逐条对账，并验证非法字节码拒绝逻辑。

### 4. 命令行反汇编固件示例
```bash
python generated/risc16_tool.py disasm generated/demo.bin 0x0000
```

---

## 安装到 Ghidra 与 IDA Pro

### Ghidra（10.x / 11.x / 12.x — 已在 Ghidra 12.2 PUBLIC 实测验证）
1. 将 `generated/ghidra/*` 全部复制到 `<GHIDRA_HOME>/Ghidra/Processors/MiniRisc16/data/languages/` 目录；
2. 在 `<GHIDRA_HOME>/Ghidra/Processors/MiniRisc16/` 目录下新建一个空文件 **`Module.manifest`**（Ghidra 11/12 注册自定义处理器模块必需）；
3. 重启 Ghidra（或手动运行 `<GHIDRA_HOME>/support/sleigh.bat` 预编译 `MiniRisc16.slaspec` → `MiniRisc16.sla`，**实测 0 报错通过**）；
4. 以 **Raw Binary** 方式导入 `generated/demo.bin`，Language 选择 `MiniRisc16:LE:16:default`，在 CodeBrowser 中打开即可同时查看反汇编、Function Graph 控制流图与伪 C 反编译结果。

### IDA Pro（7.4+ / 8.x / 9.x，Python 3）
1. 将单文件 `generated/ida/mini_risc16_proc.py` 复制到 `<IDA_HOME>/procs/` 目录；
2. 重启 IDA，打开 `generated/demo.bin`，在处理器列表中选择 **`Minimal 16-bit Custom RISC ISA (SSOT Template)`**；
3. 在 `0x0000` 处按 `C` 键，IDA 即可递归反汇编并自动构建函数控制流图（CFG）与交叉引用（XREF）。

---

## 扩展为你自己的自定义指令集

1. 直接编辑 `isa_spec.yaml`，修改寄存器列表、内存地址段、位域格式与指令编码/P-Code 规则；
2. 运行 `python gen_all.py && python test_all.py`，在放进 Ghidra 或 IDA 之前就自动暴露任何位掩码冲突或编码 Bug。

## 开源协议

[MIT](LICENSE)
