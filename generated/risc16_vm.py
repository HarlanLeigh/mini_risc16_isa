#!/usr/bin/env python3
"""AUTO-GENERATED MiniRisc16 ISA v2.0 Instruction-Level Functional Reference VM.
自动生成的 MiniRisc16 ISA v2.0 指令级功能参考虚拟机（非周期精确硬件仿真器）。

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
            raise RuntimeError(f"Illegal instruction 0x{word:04X} at PC=0x{self.pc:04X}")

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
            raise RuntimeError(f"Unimplemented mnemonic in VM: {mnem}")

        self.pc = next_pc

    def run(self, max_steps: int = 5_000_000) -> int:
        """Run until HALT or max_steps / 持续运行直到遇到 HALT 指令或达到步数上限。"""
        while not self.halted and self.steps < max_steps:
            self.step()
        if not self.halted:
            raise RuntimeError(f"VM did not halt within {max_steps} steps (PC=0x{self.pc:04X})")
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
    print(f"[VM HALT] Executed {executed:,} instructions in {dt:.2f}s (PC=0x{vm.pc:04X})")
    print(f"  SRAM 0x8000 (AES-128) : {bytes(vm.mem[0x8000:0x8010]).hex()}")
    print(f"  SRAM 0x8020 (SHA-256) : {bytes(vm.mem[0x8020:0x8040]).hex()}")
    print(f"  SRAM 0x8060 (RSA Enc) : 0x{struct.unpack_from('<Q', vm.mem, 0x8060)[0]:016X}")
    print(f"  SRAM 0x8068 (RSA Dec) : 0x{struct.unpack_from('<Q', vm.mem, 0x8068)[0]:016X}")
    print(f"  SRAM 0x8080 (ECDH A)  : 0x{struct.unpack_from('<Q', vm.mem, 0x8080)[0]:016X}")
    print(f"  SRAM 0x8088 (ECDH B)  : 0x{struct.unpack_from('<Q', vm.mem, 0x8088)[0]:016X}")
    print(f"  SRAM 0x8090 (TRNG)    : 0x{struct.unpack_from('<H', vm.mem, 0x8090)[0]:04X}")
    print(f"  Post-ZEROIZE Regs     : R={vm.r}, HI={vm.hi}, Flags=(Z={vm.z},C={vm.c},N={vm.n},V={vm.v})")
