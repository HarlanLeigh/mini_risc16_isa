# MiniRisc16 v2.0 芯片安全指令集与机器码速查手册（中文版）

> **独立中文参考手册（对应 ISA Spec 2.0 / Release v2.0.2）**：本文档为与 `isa_spec.yaml` 严格对齐的独立中文指令集与机器码速查文档，适用于教学与固件逆向学习（非商用安全芯片硬件手册）。所有位域掩码、二进制编码模式与机器码示例均与 Python 解码器、功能参考虚拟机、Ghidra SLEIGH 及 IDA Pro 处理器模块一致。

---

## 1. 体系结构总览、寄存器与调用约定（ABI）

- **架构定位**：MCU 外挂独立安全加密芯片（Secure Element / 密码协处理器）
- **指令宽度**：定长 **16 位（2 字节）**，**小端序（Little-Endian）**，按字节编址（64 KB 统一地址空间 `0x0000 ~ 0xFFFF`）
- **指令规模**：共 **59 条指令**（已分配 38,486 / 65,536 个指令字，**0 位掩码冲突**；`op=0xD` 与 `op=0xF` 等 27,050 个编码字保留给未来 v3.0 扩展）

### 1.1 体系结构寄存器清单

| 寄存器 | 位宽 | 编码编号 | 用途与 ABI 约定 |
| :--- | :---: | :---: | :--- |
| **`R0` ~ `R3`** | 16-bit | `000` ~ `011` | 通用寄存器 / **函数传参寄存器**（`R0` 同时作为返回值，调用者保存 Caller-Saved） |
| **`R4` ~ `R7`** | 16-bit | `100` ~ `111` | 通用寄存器 / **被调用者保存（Callee-Saved）**，函数使用前需 `PUSH`、返回前 `POP` |
| **`SP`** | 16-bit | 特殊寄存器 | 栈指针（向下生长：`PUSH` 先 `SP -= 2` 再写入；通过 `MFSP` / `MTSP` 读写） |
| **`LR`** | 16-bit | 特殊寄存器 | 链接寄存器（`CALL`/`JALR` 自动将返回地址写入 `LR`；嵌套调用前须用 `MFLR` + `PUSH` 压栈，返回前 `POP` + `MTLR` 恢复） |
| **`PC`** | 16-bit | 特殊寄存器 | 程序计数器（始终 2 字节对齐，指向当前执行指令地址） |
| **`HI`** | 16-bit | 特殊寄存器 | 乘加高位与密码辅助寄存器（`MULU`/`MACU` 存放高 16 位乘积，`SHA256*` 存放低 16 位输出；通过 `MFHI` / `MTHI` 读写） |
| **`Z, C, N, V`** | 1-bit × 4 | 状态标志位 | `Z` 零标志、`C` 进位/借位/条件交换标志（`CSWAP` 依据 `C` 决定是否交换）、`N` 符号负标志、`V` 有符号溢出标志 |

### 1.2 常见架构设计问答（FAQ）

- **为什么有 `MFLR` / `MTLR` / `MFHI` / `MTHI` / `MFSP` / `MTSP`？**  
  命名沿袭经典的 **PowerPC / MIPS** RISC 风格：**`MF` = Move From（从特殊寄存器读出到通用寄存器）**，**`MT` = Move To（从通用寄存器写入特殊寄存器）**。因为通用指令里寄存器位域只有 3 bit（仅能寻址 `R0~R7`），所以特殊寄存器 `LR`/`HI`/`SP` 通过 `op=0x5` 专用传输指令与 `R0~R7` 交互。
- **为什么 `PUSH` 每次只压 1 个寄存器，而不是像 ARM `PUSH {R4-R7, LR}` 一次全压？**  
  这是极简安全芯片典型的 **单周期定长 RISC 权衡**：单寄存器 `PUSH`/`POP` 每条指令固定只做 1 次访存，硬件无需多周期状态机扫描寄存器掩码，硅片面积更小、恒定时间分析更简单。若未来 v3.0 需要进一步压缩固件体积，可直接使用保留的 `op=0xD` 主操作码扩展多寄存器批量入栈指令 `PUSHM {mask}` / `POPM {mask}`。

---

## 2. 64 KB 内存空间映射与小端字节序读法

| 地址段 | 起止地址 | 大小 | 权限 | 用途说明 |
| :--- | :--- | :---: | :---: | :--- |
| **ROM** | `0x0000 ~ 0x7FFF` | 32,768 B (32 KB) | `RX (只读可执行)` | 固件代码与只读密码常量表（Secure Firmware Flash/ROM (32 KB)） |
| **RAM** | `0x8000 ~ 0xEFFF` | 28,672 B (28 KB) | `RW (读写)` | 运行时工作区、栈与加密输出缓冲区（Crypto Work SRAM & Stack (28 KB)） |
| **MMIO** | `0xF000 ~ 0xFFFF` | 4,096 B (4 KB) | `RW (外设寄存器)` | 硬件安全外设寄存器（TRNG / 安全状态位）（Security Peripheral MMIO (4 KB)） |

> **小端序（Little-Endian）看十六进制文件必知**：  
> 每一条 16 位指令字 `0xHHLL`，在二进制文件（及 Ghidra/IDA 的字节视图）中按 **`LL HH`（低字节在前、高字节在后）** 存放。  
> 例如 `MFLR R4` 的 16 位指令字是 `0x5808`，在 `demo.bin` 中看到的连续两个字节就是 **`08 58`**！

---

## 3. 16 位指令位域格式总览（`bit 15 → bit 0`）

```text
Bit:   15 14 13 12 | 11 10  9 |  8  7  6 |  5  4 |  3  2  1  0
-------+-----------+----------+----------+-------+-------------
RR     [   op=0/E  |    rd    |    rs    |  0 0  |    subop   ]  双寄存器 ALU / 硬件密码
RI_U9  [   op=1    |    rd    |            imm9 (无符号 0..511) ]  MOVI
RI_S9  [   op=2    |    rd    |          simm9 (补码 -256..+255)]  ADDI
RI_HI8 [   op=B    |    rd    | 0 |         imm8 (高8位 0..255) ]  MOVHI
MEM_LD [   op=3/6  |    rd    |    rs    |    simm6 (-32..+31)  ]  LD / LDB
MEM_ST [   op=4/7  |    rd    |    rs    |    simm6 (-32..+31)  ]  ST / STB (rd=基址, rs=源值)
NONE   [   op=5    | 0  0  0  | 0  0  0  |  0 0  |    subop   ]  NOP / RET / HALT / ZEROIZE / SETC / CLRC
R_SRC  [   op=5    | 0  0  0  |    rs    |  0 0  |    subop   ]  PUSH / MTHI / MTLR / MTSP / JALR
R_DST  [   op=5    |    rd    | 0  0  0  |  0 0  |    subop   ]  POP / MFHI / MFLR / MFSP / TRNG
REL12  [   op=8/9  |            rel12 (补码，目标 = PC+2+rel12*2) ]  JMP / CALL (±4 KB)
REL8   [   op=A    |   cond   |      rel8 (补码，目标 = PC+2+rel8*2)]  BEQ/BNE/BCS/BCC/BLT/BGE (±256 B)
RI_SH4 [   op=C    |    rd    |  sh_op   |  0 0  |    imm4    ]  SHL / SHR / SAR / ROR
```

位符号含义：`d` = 目标/基址寄存器 `rd`（3 bit），`s` = 源寄存器 `rs`（3 bit），`i` = 立即数，`o` = 访存偏移 `simm6`，`r` = PC 相对偏移（按字缩放 ×2）。

---

## 4. 全部 59 条指令速查手册（含二进制编码与机器码示例）

### 4.1 通用 ALU、多精度大数与抗侧信道指令族（主操作码 `op = 0x0`，16 条）

| 助记符 | 英文全称 | 汇编语法 | 16 位二进制编码 (`[15:0]`) | `mask / match` | 机器码示例 (`指令字` / `文件小端字节`) | 功能说明 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`MOV`** | Move | `MOV Rd, Rs` | `0000 ddds ss00 0000` | `0xF03F / 0x0000` | `MOV R1, R2` → `0x0280` (`80 02`) | rd = rs / 寄存器拷贝 |
| **`ADD`** | Add | `ADD Rd, Rs` | `0000 ddds ss00 0001` | `0xF03F / 0x0001` | `ADD R1, R2` → `0x0281` (`81 02`) | rd = rd + rs (updates C,V,Z,N) / 16 位加法 |
| **`SUB`** | Subtract | `SUB Rd, Rs` | `0000 ddds ss00 0010` | `0xF03F / 0x0002` | `SUB R1, R2` → `0x0282` (`82 02`) | rd = rd - rs (C = unsigned borrow: rd < rs) / 16 位减法（C 为无符号借位） |
| **`AND`** | Bitwise AND | `AND Rd, Rs` | `0000 ddds ss00 0011` | `0xF03F / 0x0003` | `AND R1, R2` → `0x0283` (`83 02`) | rd = rd & rs / 按位与 |
| **`OR`** | Bitwise OR | `OR Rd, Rs` | `0000 ddds ss00 0100` | `0xF03F / 0x0004` | `OR R1, R2` → `0x0284` (`84 02`) | rd = rd \| rs / 按位或 |
| **`XOR`** | Bitwise XOR | `XOR Rd, Rs` | `0000 ddds ss00 0101` | `0xF03F / 0x0005` | `XOR R1, R2` → `0x0285` (`85 02`) | rd = rd ^ rs / 按位异或（AES AddRoundKey / SHA-256 核心） |
| **`CMP`** | Compare | `CMP Rd, Rs` | `0000 ddds ss00 0110` | `0xF03F / 0x0006` | `CMP R1, R2` → `0x0286` (`86 02`) | flags(rd - rs) without writing rd / 比较并更新标志位 |
| **`ADC`** | Add with Carry | `ADC Rd, Rs` | `0000 ddds ss00 0111` | `0xF03F / 0x0007` | `ADC R1, R2` → `0x0287` (`87 02`) | rd = rd + rs + C / 带进位加法（32 位 SHA-256 与大数 RSA/ECDH 核心） |
| **`SBC`** | Subtract with Borrow | `SBC Rd, Rs` | `0000 ddds ss00 1000` | `0xF03F / 0x0008` | `SBC R1, R2` → `0x0288` (`88 02`) | rd = rd - rs - C (C = borrow) / 带借位减法（大数模约减核心） |
| **`MULU`** | Unsigned Multiply (16x16->32) | `MULU Rd, Rs` | `0000 ddds ss00 1001` | `0xF03F / 0x0009` | `MULU R1, R2` → `0x0289` (`89 02`) | (HI, rd) = uint16(rd) * uint16(rs) / 无符号 16x16->32 位乘法（RSA/ECDH 核心） |
| **`MACU`** | Unsigned Multiply-Accumulate | `MACU Rd, Rs` | `0000 ddds ss00 1010` | `0xF03F / 0x000A` | `MACU R1, R2` → `0x028A` (`8A 02`) | (HI, rd) = uint16(rd) * uint16(rs) + uint16(HI) / 无符号乘加（大数内层循环核心） |
| **`NOT`** | Bitwise NOT | `NOT Rd, Rs` | `0000 ddds ss00 1011` | `0xF03F / 0x000B` | `NOT R1, R2` → `0x028B` (`8B 02`) | rd = ~rs / 按位取反（SHA-256 Ch 函数所需） |
| **`BSWAP`** | Byte Swap (Endian) | `BSWAP Rd, Rs` | `0000 ddds ss00 1100` | `0xF03F / 0x000C` | `BSWAP R1, R2` → `0x028C` (`8C 02`) | rd = swap_bytes(rs) / 16 位高低字节交换（大端 SHA-256 转换） |
| **`CSWAP`** | Branchless Conditional Swap | `CSWAP Rd, Rs` | `0000 ddds ss00 1101` | `0xF03F / 0x000D` | `CSWAP R1, R2` → `0x028D` (`8D 02`) | 无分支条件交换（当 `C!=0` 交换 `rd, rs`；物理恒定时间需硬件 RTL 验证） |
| **`SHLR`** | Shift Left by Register | `SHLR Rd, Rs` | `0000 ddds ss00 1110` | `0xF03F / 0x000E` | `SHLR R1, R2` → `0x028E` (`8E 02`) | rd = rd << (rs & 15) / 寄存器控制逻辑左移 |
| **`SHRR`** | Shift Right Logical by Register | `SHRR Rd, Rs` | `0000 ddds ss00 1111` | `0xF03F / 0x000F` | `SHRR R1, R2` → `0x028F` (`8F 02`) | rd = rd >> (rs & 15) (logical) / 寄存器控制逻辑右移 |

### 4.2 立即数加载与 16 位地址构造指令族（`op = 0x1, 0x2, 0xB`，3 条）

| 助记符 | 英文全称 | 汇编语法 | 16 位二进制编码 (`[15:0]`) | `mask / match` | 机器码示例 (`指令字` / `文件小端字节`) | 功能说明 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`MOVI`** | Move Immediate (9-bit) | `MOVI Rd, #imm9` | `0001 dddi iiii iiii` | `0xF000 / 0x1000` | `MOVI R0, #0xF0` → `0x10F0` (`F0 10`) | rd = zero_ext(imm9) [0..511] / 加载 9 位无符号立即数 |
| **`ADDI`** | Add Signed Immediate (9-bit) | `ADDI Rd, #simm9` | `0010 dddi iiii iiii` | `0xF000 / 0x2000` | `ADDI R3, #-1` → `0x27FF` (`FF 27`) | rd = rd + sign_ext(simm9) [-256..+255] / 加 9 位有符号立即数 |
| **`MOVHI`** | Move High Byte Immediate | `MOVHI Rd, #imm8` | `1011 ddd0 iiii iiii` | `0xF100 / 0xB000` | `MOVHI R0, #0xEF` → `0xB0EF` (`EF B0`) | rd = (rd & 0x00FF) \| (imm8 << 8) / 加载高 8 位立即数 |

### 4.3 字节与半字访存指令族（`op = 0x3, 0x4, 0x6, 0x7`，4 条）

| 助记符 | 英文全称 | 汇编语法 | 16 位二进制编码 (`[15:0]`) | `mask / match` | 机器码示例 (`指令字` / `文件小端字节`) | 功能说明 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`LD`** | Load 16-bit Word | `LD Rd, [Rs±simm6]` | `0011 ddds ssoo oooo` | `0xF000 / 0x3000` | `LD R0, [R1+2]` → `0x3042` (`42 30`) | rd = *(uint16*)(rs + simm6) / 16 位字加载 |
| **`ST`** | Store 16-bit Word | `ST [Rd±simm6], Rs` | `0100 ddds ssoo oooo` | `0xF000 / 0x4000` | `ST [R1+2], R0` → `0x4202` (`02 42`) | *(uint16*)(rd + simm6) = rs / 16 位字存储 |
| **`LDB`** | Load 8-bit Unsigned Byte | `LDB Rd, [Rs±simm6]` | `0110 ddds ssoo oooo` | `0xF000 / 0x6000` | `LDB R0, [R1+2]` → `0x6042` (`42 60`) | rd = zero_ext(*(uint8*)(rs + simm6)) / 8 位无符号字节加载（AES/SHA 核心） |
| **`STB`** | Store 8-bit Byte | `STB [Rd±simm6], Rs` | `0111 ddds ssoo oooo` | `0xF000 / 0x7000` | `STB [R1+2], R0` → `0x7202` (`02 72`) | *(uint8*)(rd + simm6) = rs[7:0] / 8 位字节存储（AES/SHA 核心） |

### 4.4 栈操作、特殊寄存器传输与芯片安全原语族（`op = 0x5`，16 条）

| 助记符 | 英文全称 | 汇编语法 | 16 位二进制编码 (`[15:0]`) | `mask / match` | 机器码示例 (`指令字` / `文件小端字节`) | 功能说明 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`NOP`** | No Operation | `NOP` | `0101 0000 0000 0000` | `0xFFFF / 0x5000` | `NOP` → `0x5000` (`00 50`) | No operation / 空操作 |
| **`PUSH`** | Push Register to Stack | `PUSH Rs` | `0101 000s ss00 0001` | `0xFE3F / 0x5001` | `PUSH R4` → `0x5101` (`01 51`) | SP -= 2; *(uint16*)SP = rs / 压栈 |
| **`POP`** | Pop Register from Stack | `POP Rd` | `0101 ddd0 0000 0010` | `0xF1FF / 0x5002` | `POP R4` → `0x5802` (`02 58`) | rd = *(uint16*)SP; SP += 2 / 出栈 |
| **`RET`** | Return (PC = LR) | `RET` | `0101 0000 0000 0011` | `0xFFFF / 0x5003` | `RET` → `0x5003` (`03 50`) | PC = LR / 函数返回 |
| **`HALT`** | Halt Processor | `HALT` | `0101 0000 0000 0100` | `0xFFFF / 0x5004` | `HALT` → `0x5004` (`04 50`) | Halt processor cleanly / 停机指令 |
| **`ZEROIZE`** | Register & Flag Zeroize | `ZEROIZE` | `0101 0000 0000 0101` | `0xFFFF / 0x5005` | `ZEROIZE` → `0x5005` (`05 50`) | 清零 `R0-R7`、`HI` 与标志位（不自动擦除 SRAM/栈，需配合 `sram_scrub` 等软件清零） |
| **`MFHI`** | Move From HI Register | `MFHI Rd` | `0101 ddd0 0000 0110` | `0xF1FF / 0x5006` | `MFHI R4` → `0x5806` (`06 58`) | rd = HI / 读取乘法高位或密码辅助寄存器 HI |
| **`MTHI`** | Move To HI Register | `MTHI Rs` | `0101 000s ss00 0111` | `0xFE3F / 0x5007` | `MTHI R4` → `0x5107` (`07 51`) | HI = rs / 写入 HI 寄存器（供 MACU 累加入参） |
| **`MFLR`** | Move From Link Register (LR) | `MFLR Rd` | `0101 ddd0 0000 1000` | `0xF1FF / 0x5008` | `MFLR R4` → `0x5808` (`08 58`) | rd = LR / 读取返回地址寄存器 LR（供嵌套调用压栈） |
| **`MTLR`** | Move To Link Register (LR) | `MTLR Rs` | `0101 000s ss00 1001` | `0xFE3F / 0x5009` | `MTLR R4` → `0x5109` (`09 51`) | LR = rs / 恢复返回地址寄存器 LR |
| **`MFSP`** | Move From Stack Pointer (SP) | `MFSP Rd` | `0101 ddd0 0000 1010` | `0xF1FF / 0x500A` | `MFSP R4` → `0x580A` (`0A 58`) | rd = SP / 读取栈指针 SP（用于栈帧局部变量寻址） |
| **`MTSP`** | Move To Stack Pointer (SP) | `MTSP Rs` | `0101 000s ss00 1011` | `0xFE3F / 0x500B` | `MTSP R4` → `0x510B` (`0B 51`) | SP = rs / 设置栈指针 SP |
| **`TRNG`** | Random Source Interface Read | `TRNG Rd` | `0101 ddd0 0000 1100` | `0xF1FF / 0x500C` | `TRNG R4` → `0x580C` (`0C 58`) | 读取随机源接口 `hw_trng16()`（参考虚拟机中为带种子伪随机测试桩，非物理真随机源） |
| **`JALR`** | Jump And Link Register (Indirect Call) | `JALR Rs` | `0101 000s ss00 1101` | `0xFE3F / 0x500D` | `JALR R4` → `0x510D` (`0D 51`) | LR = inst_next; PC = rs / 寄存器间接函数调用 |
| **`SETC`** | Set Carry Flag (C=1) | `SETC` | `0101 0000 0000 1110` | `0xFFFF / 0x500E` | `SETC` → `0x500E` (`0E 50`) | C = 1 / 置位进位/条件交换标志 C |
| **`CLRC`** | Clear Carry Flag (C=0) | `CLRC` | `0101 0000 0000 1111` | `0xFFFF / 0x500F` | `CLRC` → `0x500F` (`0F 50`) | C = 0 / 清零进位标志 C（启动多精度 ADC/SBC 链前使用） |

### 4.5 PC 相对跳转与子程序调用指令族（`op = 0x8, 0x9, 0xA`，8 条）

| 助记符 | 英文全称 | 汇编语法 | 16 位二进制编码 (`[15:0]`) | `mask / match` | 机器码示例 (`指令字` / `文件小端字节`) | 功能说明 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`JMP`** | Unconditional Relative Jump | `JMP label (rel12)` | `1000 rrrr rrrr rrrr` | `0xF000 / 0x8000` | `JMP +0x0A (rel12=+4)` → `0x8004` (`04 80`) | PC = inst_next + rel12 * 2 / 无条件相对跳转（±4096B） |
| **`CALL`** | Direct Relative Subroutine Call | `CALL label (rel12)` | `1001 rrrr rrrr rrrr` | `0xF000 / 0x9000` | `CALL +0x0A (rel12=+4)` → `0x9004` (`04 90`) | LR = inst_next; PC = inst_next + rel12 * 2 / 相对子程序调用 |
| **`BEQ`** | Branch if Equal (Z==1) | `BEQ label (rel8)` | `1010 0000 rrrr rrrr` | `0xFF00 / 0xA000` | `BEQ -0x02 (rel8=-2)` → `0xA0FE` (`FE A0`) | Branch if Z == 1 (equal) / 相等跳转 |
| **`BNE`** | Branch if Not Equal (Z==0) | `BNE label (rel8)` | `1010 0001 rrrr rrrr` | `0xFF00 / 0xA100` | `BNE -0x02 (rel8=-2)` → `0xA1FE` (`FE A1`) | Branch if Z == 0 (not equal) / 不等跳转 |
| **`BCS`** | Branch if Carry/Borrow Set (C==1) | `BCS label (rel8)` | `1010 0010 rrrr rrrr` | `0xFF00 / 0xA200` | `BCS -0x02 (rel8=-2)` → `0xA2FE` (`FE A2`) | Branch if C == 1 (carry/unsigned <) / 有进位或无符号小于跳转 |
| **`BCC`** | Branch if Carry/Borrow Clear (C==0) | `BCC label (rel8)` | `1010 0011 rrrr rrrr` | `0xFF00 / 0xA300` | `BCC -0x02 (rel8=-2)` → `0xA3FE` (`FE A3`) | Branch if C == 0 (no carry/unsigned >=) / 无进位或无符号大于等于跳转 |
| **`BLT`** | Branch if Signed Less Than (N!=V) | `BLT label (rel8)` | `1010 0100 rrrr rrrr` | `0xFF00 / 0xA400` | `BLT -0x02 (rel8=-2)` → `0xA4FE` (`FE A4`) | Branch if N != V (signed <) / 有符号小于跳转 |
| **`BGE`** | Branch if Signed Greater/Equal (N==V) | `BGE label (rel8)` | `1010 0101 rrrr rrrr` | `0xFF00 / 0xA500` | `BGE -0x02 (rel8=-2)` → `0xA5FE` (`FE A5`) | Branch if N == V (signed >=) / 有符号大于等于跳转 |

### 4.6 立即数移位与循环右移指令族（`op = 0xC`，4 条）

| 助记符 | 英文全称 | 汇编语法 | 16 位二进制编码 (`[15:0]`) | `mask / match` | 机器码示例 (`指令字` / `文件小端字节`) | 功能说明 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`SHL`** | Shift Left Logical Immediate | `SHL Rd, #imm4` | `1100 ddd0 0000 iiii` | `0xF1F0 / 0xC000` | `SHL R2, #1` → `0xC401` (`01 C4`) | rd = rd << imm4 / 立即数逻辑左移 |
| **`SHR`** | Shift Right Logical Immediate | `SHR Rd, #imm4` | `1100 ddd0 0100 iiii` | `0xF1F0 / 0xC040` | `SHR R2, #1` → `0xC441` (`41 C4`) | rd = rd >> imm4 (logical, C = last bit shifted out if imm4>0) / 逻辑右移 |
| **`SAR`** | Shift Arithmetic Right Immediate | `SAR Rd, #imm4` | `1100 ddd0 1000 iiii` | `0xF1F0 / 0xC080` | `SAR R2, #1` → `0xC481` (`81 C4`) | rd = rd s>> imm4 (arithmetic) / 算术右移 |
| **`ROR`** | Rotate Right 16-bit Immediate | `ROR Rd, #imm4` | `1100 ddd0 1100 iiii` | `0xF1F0 / 0xC0C0` | `ROR R2, #1` → `0xC4C1` (`C1 C4`) | rd = rotr16(rd, imm4) / 16 位循环右移 |

### 4.7 专用硬件密码加速扩展指令族（`op = 0xE`，8 条）

| 助记符 | 英文全称 | 汇编语法 | 16 位二进制编码 (`[15:0]`) | `mask / match` | 机器码示例 (`指令字` / `文件小端字节`) | 功能说明 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`AESSBOX`** | Dual-Byte FIPS-197 AES Forward S-Box | `AESSBOX Rd, Rs` | `1110 ddds ss00 0000` | `0xF03F / 0xE000` | `AESSBOX R1, R2` → `0xE280` (`80 E2`) | rd = (SBOX[rs>>8]<<8) \| SBOX[rs&0xFF] / 双字节并行 FIPS-197 AES 正向 S 盒 |
| **`AESISBOX`** | Dual-Byte AES Inverse S-Box | `AESISBOX Rd, Rs` | `1110 ddds ss00 0001` | `0xF03F / 0xE001` | `AESISBOX R1, R2` → `0xE281` (`81 E2`) | rd = (ISBOX[rs>>8]<<8) \| ISBOX[rs&0xFF] / 双字节并行 AES 逆向 S 盒 |
| **`AESXTIME`** | Dual-Byte GF(2^8) xtime (*2 mod 0x11B) | `AESXTIME Rd, Rs` | `1110 ddds ss00 0010` | `0xF03F / 0xE002` | `AESXTIME R1, R2` → `0xE282` (`82 E2`) | Dual-byte GF(2^8) xtime (*2 mod 0x11B) / 双字节并行 AES MixColumns 乘 2 运算 |
| **`GFMUL`** | GF(2^8) Polynomial Multiply | `GFMUL Rd, Rs` | `1110 ddds ss00 0011` | `0xF03F / 0xE003` | `GFMUL R1, R2` → `0xE283` (`83 E2`) | rd = GF(2^8)_mul(rd[7:0], rs[7:0]) mod 0x11B / 有限域 GF(2^8) 乘法 |
| **`SHA256S0`** | SHA-256 Big Sigma0 (ROTR 2^13^22) | `SHA256S0 Rd, Rs` | `1110 ddds ss00 0100` | `0xF03F / 0xE004` | `SHA256S0 R1, R2` → `0xE284` (`84 E2`) | (rd, HI) = SHA256_Sigma0(rd:rs) = ROTR(2)^ROTR(13)^ROTR(22) / SHA-256 大写 Σ0 |
| **`SHA256S1`** | SHA-256 Big Sigma1 (ROTR 6^11^25) | `SHA256S1 Rd, Rs` | `1110 ddds ss00 0101` | `0xF03F / 0xE005` | `SHA256S1 R1, R2` → `0xE285` (`85 E2`) | (rd, HI) = SHA256_Sigma1(rd:rs) = ROTR(6)^ROTR(11)^ROTR(25) / SHA-256 大写 Σ1 |
| **`SHA256W0`** | SHA-256 Small sigma0 (ROTR 7^18^SHR 3) | `SHA256W0 Rd, Rs` | `1110 ddds ss00 0110` | `0xF03F / 0xE006` | `SHA256W0 R1, R2` → `0xE286` (`86 E2`) | (rd, HI) = SHA256_sigma0(rd:rs) = ROTR(7)^ROTR(18)^SHR(3) / SHA-256 消息扩展 σ0 |
| **`SHA256W1`** | SHA-256 Small sigma1 (ROTR 17^19^SHR 10) | `SHA256W1 Rd, Rs` | `1110 ddds ss00 0111` | `0xF03F / 0xE007` | `SHA256W1 R1, R2` → `0xE287` (`87 E2`) | (rd, HI) = SHA256_sigma1(rd:rs) = ROTR(17)^ROTR(19)^SHR(10) / SHA-256 消息扩展 σ1 |

---

## 5. 汇编器伪指令与数据段指令速查

| 写法 | 展开方式 / 含义 | 说明 |
| :--- | :--- | :--- |
| **`LI Rd, expr`** | 自动展开为两条指令：`MOVI Rd, #(val & 0xFF)` + `MOVHI Rd, #(val >> 8)` | 构造任意 16 位立即数、SRAM 地址或标签地址（要求 2 字节对齐） |
| **`.org 0xXXXX`** | 设置当前汇编位置指针（以 `0x00` 填充间隔） | 用于将数据表或入口定位到指定 ROM 地址 |
| **`.align N`** | 以 `0x00` 填充至当前地址满足 `pc % N == 0` | 在奇数长度 `.byte` 数据段后恢复 2 字节对齐（如 `.align 2`）再写指令或 `.word` |
| **`.word v1, v2, ...`** | 写入 16 位小端半字常量（要求当前地址 2 字节对齐，否则报错） | 如 SHA-256 常量 `K[0..63]`、RSA/ECDH 64 位大数 Limb |
| **`.byte b1, b2, ...`** | 写入精确数量的 8 位字节常量（**不自动填充**；后接代码/半字需显式 `.align 2`） | 如 AES-128 密钥、明文、`Rcon` 字节表 |
| **`label:` / `; 注释`** | 定义符号标签 / 行尾注释 | 支持前向与后向引用标签 |

---

## 6. 实战：手把手人工拆解 Ghidra / IDA 里的机器码

对着 Ghidra 或 IDA 的字节视图，只需要 3 步就能人工还原任意指令：

1. **示例一：文件字节 `08 58`（`demo.bin` 地址 `0x0454`，`bn_mul_mod` 入口）**
   - 小端拼成 16 位字：`0x5808` = `0101 1000 0000 1000`；
   - 查表：`op = 0101 (0x5)`，`subop = 1000 (0x8)` → **`MFLR Rd`**；
   - 提取 `rd = bits[11:9] = 100 (4)` → **`MFLR R4`**（把链接寄存器 `LR` 读入 `R4`）！
2. **示例二：文件字节 `01 51`（`demo.bin` 地址 `0x0456`）**
   - 小端拼成 16 位字：`0x5101` = `0101 0001 0000 0001`；
   - 查表：`op = 0101 (0x5)`，`subop = 0001 (0x1)` → **`PUSH Rs`**；
   - 提取 `rs = bits[8:6] = 100 (4)` → **`PUSH R4`**（把 `R4` 压栈）！
3. **示例三：文件字节 `F0 10`（`demo.bin` 地址 `0x0000`）**
   - 小端拼成 16 位字：`0x10F0` = `0001 0000 1111 0000`；
   - 查表：`op = 0001 (0x1)` → **`MOVI Rd, #imm9`**；
   - `rd = 000 (R0)`，`imm9 = 0 1111 0000 (0xF0)` → **`MOVI R0, #0xF0`**！
4. **示例四：文件字节 `00 E0`（AES 加密内循环 `AESSBOX`）**
   - 小端拼成 16 位字：`0xE000` = `1110 0000 0000 0000`；
   - 查表：`op = 1110 (0xE)`，`subop = 0000 (0x0)` → **`AESSBOX Rd, Rs`**；
   - `rd = 000 (R0)`，`rs = 000 (R0)` → **`AESSBOX R0, R0`**（对 `R0` 低/高两字节并行查 FIPS-197 AES S 盒）！
