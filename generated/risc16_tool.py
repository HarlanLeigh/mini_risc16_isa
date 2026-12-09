#!/usr/bin/env python3
"""AUTO-GENERATED Standalone MiniRisc16 v2.0 Assembler & 2-Pass Disassembler.
自动生成的零依赖 MiniRisc16 v2.0 汇编器与两遍符号化反汇编器。

Supported Assembly Directives & Pseudo-ops / 支持的伪指令与数据段指令:
  - Labels       : `label_name:`
  - Comments     : `; ...`
  - Directives   : `.org 0xXXXX`, `.align N`, `.word v1, v2, ...`, `.byte b1, b2, ...`
  - Pseudo-op    : `LI rd, expr` -> expands to `MOVI rd, #(val&0xFF)` + `MOVHI rd, #(val>>8)`
                   (supports 16-bit hex/dec constants AND label addresses / 支持 16 位常量与标签地址)
"""
import json, re, struct, sys
from pathlib import Path

ISA = json.loads("{\"meta\": {\"name\": \"MiniRisc16\", \"version\": \"2.0\", \"id\": \"MiniRisc16:LE:16:default\", \"description\": \"MiniRisc16 v2.0 Secure-Element 16-bit Crypto-RISC ISA\", \"endian\": \"little\", \"insn_bits\": 16, \"insn_align\": 2, \"addr_bits\": 16, \"ida_proc_id\": 35350}, \"gprs\": [\"R0\", \"R1\", \"R2\", \"R3\", \"R4\", \"R5\", \"R6\", \"R7\"], \"fields\": {\"op\": {\"name\": \"op\", \"lo\": 12, \"hi\": 15, \"signed\": false}, \"rd\": {\"name\": \"rd\", \"lo\": 9, \"hi\": 11, \"signed\": false, \"is_reg\": true}, \"rs\": {\"name\": \"rs\", \"lo\": 6, \"hi\": 8, \"signed\": false, \"is_reg\": true}, \"sh_op\": {\"name\": \"sh_op\", \"lo\": 6, \"hi\": 8, \"signed\": false}, \"b4_5\": {\"name\": \"b4_5\", \"lo\": 4, \"hi\": 5, \"signed\": false}, \"b6_8\": {\"name\": \"b6_8\", \"lo\": 6, \"hi\": 8, \"signed\": false}, \"b9_11\": {\"name\": \"b9_11\", \"lo\": 9, \"hi\": 11, \"signed\": false}, \"b8_11\": {\"name\": \"b8_11\", \"lo\": 8, \"hi\": 11, \"signed\": false}, \"b4_11\": {\"name\": \"b4_11\", \"lo\": 4, \"hi\": 11, \"signed\": false}, \"b8\": {\"name\": \"b8\", \"lo\": 8, \"hi\": 8, \"signed\": false}, \"subop\": {\"name\": \"subop\", \"lo\": 0, \"hi\": 3, \"signed\": false}, \"imm4\": {\"name\": \"imm4\", \"lo\": 0, \"hi\": 3, \"signed\": false}, \"imm8\": {\"name\": \"imm8\", \"lo\": 0, \"hi\": 7, \"signed\": false}, \"imm9\": {\"name\": \"imm9\", \"lo\": 0, \"hi\": 8, \"signed\": false}, \"simm9\": {\"name\": \"simm9\", \"lo\": 0, \"hi\": 8, \"signed\": true}, \"simm6\": {\"name\": \"simm6\", \"lo\": 0, \"hi\": 5, \"signed\": true}, \"rel8\": {\"name\": \"rel8\", \"lo\": 0, \"hi\": 7, \"signed\": true, \"scale\": 2}, \"rel12\": {\"name\": \"rel12\", \"lo\": 0, \"hi\": 11, \"signed\": true, \"scale\": 2}}, \"ops\": [{\"mnem\": \"MOV\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 0, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 0}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = rs / \\u5bc4\\u5b58\\u5668\\u62f7\\u8d1d\"}, {\"mnem\": \"ADD\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 1, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 1}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = rd + rs (updates C,V,Z,N) / 16 \\u4f4d\\u52a0\\u6cd5\"}, {\"mnem\": \"SUB\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 2, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 2}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = rd - rs (C = unsigned borrow: rd < rs) / 16 \\u4f4d\\u51cf\\u6cd5\\uff08C \\u4e3a\\u65e0\\u7b26\\u53f7\\u501f\\u4f4d\\uff09\"}, {\"mnem\": \"AND\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 3, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 3}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = rd & rs / \\u6309\\u4f4d\\u4e0e\"}, {\"mnem\": \"OR\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 4, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 4}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = rd | rs / \\u6309\\u4f4d\\u6216\"}, {\"mnem\": \"XOR\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 5, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 5}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = rd ^ rs / \\u6309\\u4f4d\\u5f02\\u6216\\uff08AES AddRoundKey / SHA-256 \\u6838\\u5fc3\\uff09\"}, {\"mnem\": \"CMP\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 6, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 6}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"flags(rd - rs) without writing rd / \\u6bd4\\u8f83\\u5e76\\u66f4\\u65b0\\u6807\\u5fd7\\u4f4d\"}, {\"mnem\": \"ADC\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 7, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 7}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = rd + rs + C / \\u5e26\\u8fdb\\u4f4d\\u52a0\\u6cd5\\uff0832 \\u4f4d SHA-256 \\u4e0e\\u5927\\u6570 RSA/ECDH \\u6838\\u5fc3\\uff09\"}, {\"mnem\": \"SBC\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 8, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 8}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = rd - rs - C (C = borrow) / \\u5e26\\u501f\\u4f4d\\u51cf\\u6cd5\\uff08\\u5927\\u6570\\u6a21\\u7ea6\\u51cf\\u6838\\u5fc3\\uff09\"}, {\"mnem\": \"MULU\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 9, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 9}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"(HI, rd) = uint16(rd) * uint16(rs) / \\u65e0\\u7b26\\u53f7 16x16->32 \\u4f4d\\u4e58\\u6cd5\\uff08RSA/ECDH \\u6838\\u5fc3\\uff09\"}, {\"mnem\": \"MACU\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 10, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 10}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"(HI, rd) = uint16(rd) * uint16(rs) + uint16(HI) / \\u65e0\\u7b26\\u53f7\\u4e58\\u52a0\\uff08\\u5927\\u6570\\u5185\\u5c42\\u5faa\\u73af\\u6838\\u5fc3\\uff09\"}, {\"mnem\": \"NOT\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 11, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 11}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = ~rs / \\u6309\\u4f4d\\u53d6\\u53cd\\uff08SHA-256 Ch \\u51fd\\u6570\\u6240\\u9700\\uff09\"}, {\"mnem\": \"BSWAP\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 12, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 12}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = swap_bytes(rs) / 16 \\u4f4d\\u9ad8\\u4f4e\\u5b57\\u8282\\u4ea4\\u6362\\uff08\\u5927\\u7aef SHA-256 \\u8f6c\\u6362\\uff09\"}, {\"mnem\": \"CSWAP\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 13, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 13}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"Branchless architectural swap(rd, rs) if C != 0 (hardware timing requires RTL verification) / \\u65e0\\u5206\\u652f\\u6761\\u4ef6\\u4ea4\\u6362\\uff08\\u6307\\u4ee4\\u7ea7\\u8bed\\u4e49\\u5efa\\u6a21\\uff09\"}, {\"mnem\": \"SHLR\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 14, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 14}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = rd << (rs & 15) / \\u5bc4\\u5b58\\u5668\\u63a7\\u5236\\u903b\\u8f91\\u5de6\\u79fb\"}, {\"mnem\": \"SHRR\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 15, \"fixed\": {\"op\": 0, \"b4_5\": 0, \"subop\": 15}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = rd >> (rs & 15) (logical) / \\u5bc4\\u5b58\\u5668\\u63a7\\u5236\\u903b\\u8f91\\u53f3\\u79fb\"}, {\"mnem\": \"MOVI\", \"fmt\": \"RI_U9\", \"mask\": 61440, \"match\": 4096, \"fixed\": {\"op\": 1}, \"flow\": \"normal\", \"fields\": [\"rd\", \"imm9\"], \"doc\": \"rd = zero_ext(imm9) [0..511] / \\u52a0\\u8f7d 9 \\u4f4d\\u65e0\\u7b26\\u53f7\\u7acb\\u5373\\u6570\"}, {\"mnem\": \"ADDI\", \"fmt\": \"RI_S9\", \"mask\": 61440, \"match\": 8192, \"fixed\": {\"op\": 2}, \"flow\": \"normal\", \"fields\": [\"rd\", \"simm9\"], \"doc\": \"rd = rd + sign_ext(simm9) [-256..+255] / \\u52a0 9 \\u4f4d\\u6709\\u7b26\\u53f7\\u7acb\\u5373\\u6570\"}, {\"mnem\": \"MOVHI\", \"fmt\": \"RI_HI8\", \"mask\": 61696, \"match\": 45056, \"fixed\": {\"op\": 11, \"b8\": 0}, \"flow\": \"normal\", \"fields\": [\"rd\", \"imm8\"], \"doc\": \"rd = (rd & 0x00FF) | (imm8 << 8) / \\u52a0\\u8f7d\\u9ad8 8 \\u4f4d\\u7acb\\u5373\\u6570\"}, {\"mnem\": \"LD\", \"fmt\": \"MEM_LD\", \"mask\": 61440, \"match\": 12288, \"fixed\": {\"op\": 3}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\", \"simm6\"], \"doc\": \"rd = *(uint16*)(rs + simm6) / 16 \\u4f4d\\u5b57\\u52a0\\u8f7d\"}, {\"mnem\": \"ST\", \"fmt\": \"MEM_ST\", \"mask\": 61440, \"match\": 16384, \"fixed\": {\"op\": 4}, \"flow\": \"normal\", \"fields\": [\"rd\", \"simm6\", \"rs\"], \"doc\": \"*(uint16*)(rd + simm6) = rs / 16 \\u4f4d\\u5b57\\u5b58\\u50a8\"}, {\"mnem\": \"LDB\", \"fmt\": \"MEM_LD\", \"mask\": 61440, \"match\": 24576, \"fixed\": {\"op\": 6}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\", \"simm6\"], \"doc\": \"rd = zero_ext(*(uint8*)(rs + simm6)) / 8 \\u4f4d\\u65e0\\u7b26\\u53f7\\u5b57\\u8282\\u52a0\\u8f7d\\uff08AES/SHA \\u6838\\u5fc3\\uff09\"}, {\"mnem\": \"STB\", \"fmt\": \"MEM_ST\", \"mask\": 61440, \"match\": 28672, \"fixed\": {\"op\": 7}, \"flow\": \"normal\", \"fields\": [\"rd\", \"simm6\", \"rs\"], \"doc\": \"*(uint8*)(rd + simm6) = rs[7:0] / 8 \\u4f4d\\u5b57\\u8282\\u5b58\\u50a8\\uff08AES/SHA \\u6838\\u5fc3\\uff09\"}, {\"mnem\": \"NOP\", \"fmt\": \"NONE\", \"mask\": 65535, \"match\": 20480, \"fixed\": {\"op\": 5, \"b4_11\": 0, \"subop\": 0}, \"flow\": \"normal\", \"fields\": [], \"doc\": \"No operation / \\u7a7a\\u64cd\\u4f5c\"}, {\"mnem\": \"PUSH\", \"fmt\": \"R_SRC\", \"mask\": 65087, \"match\": 20481, \"fixed\": {\"op\": 5, \"b9_11\": 0, \"b4_5\": 0, \"subop\": 1}, \"flow\": \"normal\", \"fields\": [\"rs\"], \"doc\": \"SP -= 2; *(uint16*)SP = rs / \\u538b\\u6808\"}, {\"mnem\": \"POP\", \"fmt\": \"R_DST\", \"mask\": 61951, \"match\": 20482, \"fixed\": {\"op\": 5, \"b6_8\": 0, \"b4_5\": 0, \"subop\": 2}, \"flow\": \"normal\", \"fields\": [\"rd\"], \"doc\": \"rd = *(uint16*)SP; SP += 2 / \\u51fa\\u6808\"}, {\"mnem\": \"RET\", \"fmt\": \"NONE\", \"mask\": 65535, \"match\": 20483, \"fixed\": {\"op\": 5, \"b4_11\": 0, \"subop\": 3}, \"flow\": \"ret\", \"fields\": [], \"doc\": \"PC = LR / \\u51fd\\u6570\\u8fd4\\u56de\"}, {\"mnem\": \"HALT\", \"fmt\": \"NONE\", \"mask\": 65535, \"match\": 20484, \"fixed\": {\"op\": 5, \"b4_11\": 0, \"subop\": 4}, \"flow\": \"ret\", \"fields\": [], \"doc\": \"Halt processor cleanly / \\u505c\\u673a\\u6307\\u4ee4\"}, {\"mnem\": \"ZEROIZE\", \"fmt\": \"NONE\", \"mask\": 65535, \"match\": 20485, \"fixed\": {\"op\": 5, \"b4_11\": 0, \"subop\": 5}, \"flow\": \"normal\", \"fields\": [], \"doc\": \"Clear R0-R7, HI & flags (registers only; does NOT scrub SRAM/stack) / \\u6e05\\u96f6\\u5bc4\\u5b58\\u5668\\u4e0e\\u6807\\u5fd7\\u4f4d\\uff08\\u4e0d\\u542b SRAM \\u4e0e\\u6808\\uff0c\\u9700\\u914d\\u5408\\u8f6f\\u4ef6\\u64e6\\u9664\\uff09\"}, {\"mnem\": \"MFHI\", \"fmt\": \"R_DST\", \"mask\": 61951, \"match\": 20486, \"fixed\": {\"op\": 5, \"b6_8\": 0, \"b4_5\": 0, \"subop\": 6}, \"flow\": \"normal\", \"fields\": [\"rd\"], \"doc\": \"rd = HI / \\u8bfb\\u53d6\\u4e58\\u6cd5\\u9ad8\\u4f4d\\u6216\\u5bc6\\u7801\\u8f85\\u52a9\\u5bc4\\u5b58\\u5668 HI\"}, {\"mnem\": \"MTHI\", \"fmt\": \"R_SRC\", \"mask\": 65087, \"match\": 20487, \"fixed\": {\"op\": 5, \"b9_11\": 0, \"b4_5\": 0, \"subop\": 7}, \"flow\": \"normal\", \"fields\": [\"rs\"], \"doc\": \"HI = rs / \\u5199\\u5165 HI \\u5bc4\\u5b58\\u5668\\uff08\\u4f9b MACU \\u7d2f\\u52a0\\u5165\\u53c2\\uff09\"}, {\"mnem\": \"MFLR\", \"fmt\": \"R_DST\", \"mask\": 61951, \"match\": 20488, \"fixed\": {\"op\": 5, \"b6_8\": 0, \"b4_5\": 0, \"subop\": 8}, \"flow\": \"normal\", \"fields\": [\"rd\"], \"doc\": \"rd = LR / \\u8bfb\\u53d6\\u8fd4\\u56de\\u5730\\u5740\\u5bc4\\u5b58\\u5668 LR\\uff08\\u4f9b\\u5d4c\\u5957\\u8c03\\u7528\\u538b\\u6808\\uff09\"}, {\"mnem\": \"MTLR\", \"fmt\": \"R_SRC\", \"mask\": 65087, \"match\": 20489, \"fixed\": {\"op\": 5, \"b9_11\": 0, \"b4_5\": 0, \"subop\": 9}, \"flow\": \"normal\", \"fields\": [\"rs\"], \"doc\": \"LR = rs / \\u6062\\u590d\\u8fd4\\u56de\\u5730\\u5740\\u5bc4\\u5b58\\u5668 LR\"}, {\"mnem\": \"MFSP\", \"fmt\": \"R_DST\", \"mask\": 61951, \"match\": 20490, \"fixed\": {\"op\": 5, \"b6_8\": 0, \"b4_5\": 0, \"subop\": 10}, \"flow\": \"normal\", \"fields\": [\"rd\"], \"doc\": \"rd = SP / \\u8bfb\\u53d6\\u6808\\u6307\\u9488 SP\\uff08\\u7528\\u4e8e\\u6808\\u5e27\\u5c40\\u90e8\\u53d8\\u91cf\\u5bfb\\u5740\\uff09\"}, {\"mnem\": \"MTSP\", \"fmt\": \"R_SRC\", \"mask\": 65087, \"match\": 20491, \"fixed\": {\"op\": 5, \"b9_11\": 0, \"b4_5\": 0, \"subop\": 11}, \"flow\": \"normal\", \"fields\": [\"rs\"], \"doc\": \"SP = rs / \\u8bbe\\u7f6e\\u6808\\u6307\\u9488 SP\"}, {\"mnem\": \"TRNG\", \"fmt\": \"R_DST\", \"mask\": 61951, \"match\": 20492, \"fixed\": {\"op\": 5, \"b6_8\": 0, \"b4_5\": 0, \"subop\": 12}, \"flow\": \"normal\", \"fields\": [\"rd\"], \"doc\": \"rd = hw_trng16() (architectural TRNG op; seeded PRNG stub in reference VM) / \\u8bfb\\u53d6\\u968f\\u673a\\u6e90\\u63a5\\u53e3\\uff08\\u53c2\\u8003\\u865a\\u62df\\u673a\\u4e2d\\u4e3a\\u786e\\u5b9a\\u6027\\u6d4b\\u8bd5\\u4f2a\\u968f\\u673a\\u6869\\uff09\"}, {\"mnem\": \"JALR\", \"fmt\": \"R_SRC\", \"mask\": 65087, \"match\": 20493, \"fixed\": {\"op\": 5, \"b9_11\": 0, \"b4_5\": 0, \"subop\": 13}, \"flow\": \"call\", \"fields\": [\"rs\"], \"doc\": \"LR = inst_next; PC = rs / \\u5bc4\\u5b58\\u5668\\u95f4\\u63a5\\u51fd\\u6570\\u8c03\\u7528\"}, {\"mnem\": \"SETC\", \"fmt\": \"NONE\", \"mask\": 65535, \"match\": 20494, \"fixed\": {\"op\": 5, \"b4_11\": 0, \"subop\": 14}, \"flow\": \"normal\", \"fields\": [], \"doc\": \"C = 1 / \\u7f6e\\u4f4d\\u8fdb\\u4f4d/\\u6761\\u4ef6\\u4ea4\\u6362\\u6807\\u5fd7 C\"}, {\"mnem\": \"CLRC\", \"fmt\": \"NONE\", \"mask\": 65535, \"match\": 20495, \"fixed\": {\"op\": 5, \"b4_11\": 0, \"subop\": 15}, \"flow\": \"normal\", \"fields\": [], \"doc\": \"C = 0 / \\u6e05\\u96f6\\u8fdb\\u4f4d\\u6807\\u5fd7 C\\uff08\\u542f\\u52a8\\u591a\\u7cbe\\u5ea6 ADC/SBC \\u94fe\\u524d\\u4f7f\\u7528\\uff09\"}, {\"mnem\": \"JMP\", \"fmt\": \"REL12\", \"mask\": 61440, \"match\": 32768, \"fixed\": {\"op\": 8}, \"flow\": \"branch\", \"fields\": [\"rel12\"], \"doc\": \"PC = inst_next + rel12 * 2 / \\u65e0\\u6761\\u4ef6\\u76f8\\u5bf9\\u8df3\\u8f6c\\uff08\\u00b14096B\\uff09\"}, {\"mnem\": \"CALL\", \"fmt\": \"REL12\", \"mask\": 61440, \"match\": 36864, \"fixed\": {\"op\": 9}, \"flow\": \"call\", \"fields\": [\"rel12\"], \"doc\": \"LR = inst_next; PC = inst_next + rel12 * 2 / \\u76f8\\u5bf9\\u5b50\\u7a0b\\u5e8f\\u8c03\\u7528\"}, {\"mnem\": \"BEQ\", \"fmt\": \"REL8\", \"mask\": 65280, \"match\": 40960, \"fixed\": {\"op\": 10, \"b8_11\": 0}, \"flow\": \"cond\", \"fields\": [\"rel8\"], \"doc\": \"Branch if Z == 1 (equal) / \\u76f8\\u7b49\\u8df3\\u8f6c\"}, {\"mnem\": \"BNE\", \"fmt\": \"REL8\", \"mask\": 65280, \"match\": 41216, \"fixed\": {\"op\": 10, \"b8_11\": 1}, \"flow\": \"cond\", \"fields\": [\"rel8\"], \"doc\": \"Branch if Z == 0 (not equal) / \\u4e0d\\u7b49\\u8df3\\u8f6c\"}, {\"mnem\": \"BCS\", \"fmt\": \"REL8\", \"mask\": 65280, \"match\": 41472, \"fixed\": {\"op\": 10, \"b8_11\": 2}, \"flow\": \"cond\", \"fields\": [\"rel8\"], \"doc\": \"Branch if C == 1 (carry/unsigned <) / \\u6709\\u8fdb\\u4f4d\\u6216\\u65e0\\u7b26\\u53f7\\u5c0f\\u4e8e\\u8df3\\u8f6c\"}, {\"mnem\": \"BCC\", \"fmt\": \"REL8\", \"mask\": 65280, \"match\": 41728, \"fixed\": {\"op\": 10, \"b8_11\": 3}, \"flow\": \"cond\", \"fields\": [\"rel8\"], \"doc\": \"Branch if C == 0 (no carry/unsigned >=) / \\u65e0\\u8fdb\\u4f4d\\u6216\\u65e0\\u7b26\\u53f7\\u5927\\u4e8e\\u7b49\\u4e8e\\u8df3\\u8f6c\"}, {\"mnem\": \"BLT\", \"fmt\": \"REL8\", \"mask\": 65280, \"match\": 41984, \"fixed\": {\"op\": 10, \"b8_11\": 4}, \"flow\": \"cond\", \"fields\": [\"rel8\"], \"doc\": \"Branch if N != V (signed <) / \\u6709\\u7b26\\u53f7\\u5c0f\\u4e8e\\u8df3\\u8f6c\"}, {\"mnem\": \"BGE\", \"fmt\": \"REL8\", \"mask\": 65280, \"match\": 42240, \"fixed\": {\"op\": 10, \"b8_11\": 5}, \"flow\": \"cond\", \"fields\": [\"rel8\"], \"doc\": \"Branch if N == V (signed >=) / \\u6709\\u7b26\\u53f7\\u5927\\u4e8e\\u7b49\\u4e8e\\u8df3\\u8f6c\"}, {\"mnem\": \"SHL\", \"fmt\": \"RI_SH4\", \"mask\": 61936, \"match\": 49152, \"fixed\": {\"op\": 12, \"sh_op\": 0, \"b4_5\": 0}, \"flow\": \"normal\", \"fields\": [\"rd\", \"imm4\"], \"doc\": \"rd = rd << imm4 / \\u7acb\\u5373\\u6570\\u903b\\u8f91\\u5de6\\u79fb\"}, {\"mnem\": \"SHR\", \"fmt\": \"RI_SH4\", \"mask\": 61936, \"match\": 49216, \"fixed\": {\"op\": 12, \"sh_op\": 1, \"b4_5\": 0}, \"flow\": \"normal\", \"fields\": [\"rd\", \"imm4\"], \"doc\": \"rd = rd >> imm4 (logical, C = last bit shifted out if imm4>0) / \\u903b\\u8f91\\u53f3\\u79fb\"}, {\"mnem\": \"SAR\", \"fmt\": \"RI_SH4\", \"mask\": 61936, \"match\": 49280, \"fixed\": {\"op\": 12, \"sh_op\": 2, \"b4_5\": 0}, \"flow\": \"normal\", \"fields\": [\"rd\", \"imm4\"], \"doc\": \"rd = rd s>> imm4 (arithmetic) / \\u7b97\\u672f\\u53f3\\u79fb\"}, {\"mnem\": \"ROR\", \"fmt\": \"RI_SH4\", \"mask\": 61936, \"match\": 49344, \"fixed\": {\"op\": 12, \"sh_op\": 3, \"b4_5\": 0}, \"flow\": \"normal\", \"fields\": [\"rd\", \"imm4\"], \"doc\": \"rd = rotr16(rd, imm4) / 16 \\u4f4d\\u5faa\\u73af\\u53f3\\u79fb\"}, {\"mnem\": \"AESSBOX\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 57344, \"fixed\": {\"op\": 14, \"b4_5\": 0, \"subop\": 0}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = (SBOX[rs>>8]<<8) | SBOX[rs&0xFF] / \\u53cc\\u5b57\\u8282\\u5e76\\u884c FIPS-197 AES \\u6b63\\u5411 S \\u76d2\"}, {\"mnem\": \"AESISBOX\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 57345, \"fixed\": {\"op\": 14, \"b4_5\": 0, \"subop\": 1}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = (ISBOX[rs>>8]<<8) | ISBOX[rs&0xFF] / \\u53cc\\u5b57\\u8282\\u5e76\\u884c AES \\u9006\\u5411 S \\u76d2\"}, {\"mnem\": \"AESXTIME\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 57346, \"fixed\": {\"op\": 14, \"b4_5\": 0, \"subop\": 2}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"Dual-byte GF(2^8) xtime (*2 mod 0x11B) / \\u53cc\\u5b57\\u8282\\u5e76\\u884c AES MixColumns \\u4e58 2 \\u8fd0\\u7b97\"}, {\"mnem\": \"GFMUL\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 57347, \"fixed\": {\"op\": 14, \"b4_5\": 0, \"subop\": 3}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"rd = GF(2^8)_mul(rd[7:0], rs[7:0]) mod 0x11B / \\u6709\\u9650\\u57df GF(2^8) \\u4e58\\u6cd5\"}, {\"mnem\": \"SHA256S0\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 57348, \"fixed\": {\"op\": 14, \"b4_5\": 0, \"subop\": 4}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"(rd, HI) = SHA256_Sigma0(rd:rs) = ROTR(2)^ROTR(13)^ROTR(22) / SHA-256 \\u5927\\u5199 \\u03a30\"}, {\"mnem\": \"SHA256S1\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 57349, \"fixed\": {\"op\": 14, \"b4_5\": 0, \"subop\": 5}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"(rd, HI) = SHA256_Sigma1(rd:rs) = ROTR(6)^ROTR(11)^ROTR(25) / SHA-256 \\u5927\\u5199 \\u03a31\"}, {\"mnem\": \"SHA256W0\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 57350, \"fixed\": {\"op\": 14, \"b4_5\": 0, \"subop\": 6}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"(rd, HI) = SHA256_sigma0(rd:rs) = ROTR(7)^ROTR(18)^SHR(3) / SHA-256 \\u6d88\\u606f\\u6269\\u5c55 \\u03c30\"}, {\"mnem\": \"SHA256W1\", \"fmt\": \"RR\", \"mask\": 61503, \"match\": 57351, \"fixed\": {\"op\": 14, \"b4_5\": 0, \"subop\": 7}, \"flow\": \"normal\", \"fields\": [\"rd\", \"rs\"], \"doc\": \"(rd, HI) = SHA256_sigma1(rd:rs) = ROTR(17)^ROTR(19)^SHR(10) / SHA-256 \\u6d88\\u606f\\u6269\\u5c55 \\u03c31\"}]}")
FIELDS = ISA["fields"]
GPRS = ISA["gprs"]
GPR_IDX = {name: i for i, name in enumerate(GPRS)}
OPS = ISA["ops"]
OPS_BY_MNEM = {o["mnem"]: o for o in OPS}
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
            vals = {}
            for fname in op["fields"]:
                f = FIELDS[fname]
                raw = _bits(word, f["lo"], f["hi"])
                w = f["hi"] - f["lo"] + 1
                vals[fname] = _signed(raw, w) if f.get("signed") else raw
            target = None
            if op["fmt"] in ("REL12", "REL8"):
                rf = "rel12" if op["fmt"] == "REL12" else "rel8"
                target = (pc + 2 + vals[rf] * 2) & ADDR_MASK
            return {
                "pc": pc, "word": word, "size": 2,
                "mnem": op["mnem"], "fmt": op["fmt"], "flow": op["flow"],
                "vals": vals, "target": target,
            }
    return None


def format_insn(ins, labels=None) -> str:
    """Format a decoded instruction dict into canonical assembly syntax.
    将解码后的指令对象格式化为规范汇编文本（带符号标签解析）。"""
    if ins is None:
        return ".word ???"
    labels = labels or {}
    mnem, fmt, v = ins["mnem"], ins["fmt"], ins["vals"]
    if fmt == "NONE":
        return mnem
    if fmt == "RR":
        return f"{mnem} {GPRS[v['rd']]}, {GPRS[v['rs']]}"
    if fmt == "RI_U9":
        return f"{mnem} {GPRS[v['rd']]}, #0x{v['imm9']:X}"
    if fmt == "RI_S9":
        return f"{mnem} {GPRS[v['rd']]}, #{v['simm9']}"
    if fmt == "RI_HI8":
        return f"{mnem} {GPRS[v['rd']]}, #0x{v['imm8']:02X}"
    if fmt == "RI_SH4":
        return f"{mnem} {GPRS[v['rd']]}, #{v['imm4']}"
    if fmt == "MEM_LD":
        s = v["simm6"]
        return f"{mnem} {GPRS[v['rd']]}, [{GPRS[v['rs']]}{s:+d}]" if s else f"{mnem} {GPRS[v['rd']]}, [{GPRS[v['rs']]}]"
    if fmt == "MEM_ST":
        s = v["simm6"]
        return f"{mnem} [{GPRS[v['rd']]}{s:+d}], {GPRS[v['rs']]}" if s else f"{mnem} [{GPRS[v['rd']]}], {GPRS[v['rs']]}"
    if fmt == "R_SRC":
        return f"{mnem} {GPRS[v['rs']]}"
    if fmt == "R_DST":
        return f"{mnem} {GPRS[v['rd']]}"
    if fmt in ("REL12", "REL8"):
        t = ins["target"]
        sym = labels.get(t, f"0x{t:04X}")
        return f"{mnem} {sym}"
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
    labels = dict(init_labels or {})
    for off in range(0, len(data) - 1, 2):
        pc = (base_pc + off) & ADDR_MASK
        word = struct.unpack_from("<H", data, off)[0]
        ins = decode_word(word, pc) if off < code_limit else None
        decoded.append((pc, word, ins))
        if ins and ins["target"] is not None:
            t = ins["target"]
            if t not in labels:
                labels[t] = f"sub_{t:04X}" if ins["flow"] == "call" else f"L_{t:04X}"
    lines = []
    for pc, word, ins in decoded:
        if pc in labels:
            lines.append(f"{labels[pc]}:")
        txt = format_insn(ins, labels) if ins else f".word 0x{word:04X}"
        lines.append(f"  {pc:04X}: {word:04X}    {txt}")
    # Preserve trailing odd byte explicitly instead of silently dropping it
    # 若二进制总长度为奇数，显式将末尾 1 字节输出为 .byte 0xXX，避免静默丢弃
    if len(data) & 1:
        tail_off = len(data) - 1
        tail_pc = (base_pc + tail_off) & ADDR_MASK
        tail_b = data[tail_off]
        if tail_pc in labels:
            lines.append(f"{labels[tail_pc]}:")
        lines.append(f"  {tail_pc:04X}: {tail_b:02X}      .byte 0x{tail_b:02X}")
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
                raise ValueError(f"Unaligned branch target 0x{vals['target']:04X} from 0x{pc:04X}")
            val = diff // 2
        else:
            val = vals[fname]
        if f.get("signed"):
            lo_b, hi_b = -(1 << (w - 1)), (1 << (w - 1)) - 1
            if not (lo_b <= val <= hi_b):
                raise ValueError(f"{mnem} @0x{pc:04X}: {fname}={val} out of signed range [{lo_b}, {hi_b}]")
            raw = val & ((1 << w) - 1)
        else:
            if not (0 <= val < (1 << w)):
                raise ValueError(f"{mnem} @0x{pc:04X}: {fname}={val} out of unsigned range [0, {(1<<w)-1}]")
            raw = val
        word |= (raw << f["lo"])
    return word & 0xFFFF


def _eval_expr(expr: str, labels: dict) -> int:
    """Evaluate a constant or label (+/- offset) expression / 解析常量或标签加减偏移表达式。"""
    s = expr.strip().lstrip("#")
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*([+-]\s*(?:0x[0-9a-fA-F]+|\d+))?$", s)
    if m and m.group(1) in labels:
        base = labels[m.group(1)]
        off = int(m.group(2).replace(" ", ""), 0) if m.group(2) else 0
        return (base + off) & 0xFFFF
    return int(s, 0) & 0xFFFF


def assemble_with_symbols(src: str, base_pc: int = 0):
    """2-pass assembler returning (binary_bytes, symbol_table).
    两遍汇编器，返回 (二进制字节流, 符号地址表)。"""
    items = []
    labels = {}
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
                raise ValueError(f"Line {line_no}: .org 0x{new_pc:04X} < current pc 0x{pc:04X}")
            items.append((pc, ".PAD", new_pc - pc, line_no))
            pc = new_pc
        elif mnem == ".ALIGN":
            align = int(arg_str, 0)
            if align <= 0:
                raise ValueError(f"Line {line_no}: .align must be positive, got {align}")
            pad = (-pc) % align
            if pad:
                items.append((pc, ".PAD", pad, line_no))
                pc = (pc + pad) & ADDR_MASK
        elif mnem == ".WORD":
            if pc & 1:
                raise ValueError(f"Line {line_no}: .word at unaligned odd address 0x{pc:04X}; add `.align 2` first")
            toks = [t.strip() for t in arg_str.split(",") if t.strip()]
            items.append((pc, ".WORD", toks, line_no))
            pc = (pc + 2 * len(toks)) & ADDR_MASK
        elif mnem == ".BYTE":
            toks = [t.strip() for t in arg_str.split(",") if t.strip()]
            items.append((pc, ".BYTE", toks, line_no))
            pc = (pc + len(toks)) & ADDR_MASK
        elif mnem == "LI":
            if pc & 1:
                raise ValueError(f"Line {line_no}: instruction LI at unaligned odd address 0x{pc:04X}; add `.align 2` first")
            # Pseudo-instruction: expands to 2 words (MOVI + MOVHI) / 伪指令展开为 2 条原生指令
            items.append((pc, "LI", arg_str, line_no))
            pc = (pc + 4) & ADDR_MASK
        else:
            if pc & 1:
                raise ValueError(f"Line {line_no}: instruction {mnem} at unaligned odd address 0x{pc:04X}; add `.align 2` first")
            items.append((pc, mnem, arg_str, line_no))
            pc = (pc + 2) & ADDR_MASK

    # Pass 2: encode machine words / 第二遍：回填符号并编码机器字
    out = bytearray()
    for pc, mnem, arg, line_no in items:
        if mnem == ".PAD":
            out.extend(b"\x00" * arg)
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
            out += struct.pack("<H", encode_insn("MOVI",  {"rd": rd, "imm9": val & 0xFF}, pc))
            out += struct.pack("<H", encode_insn("MOVHI", {"rd": rd, "imm8": (val >> 8) & 0xFF}, (pc + 2) & ADDR_MASK))
        else:
            op = OPS_BY_MNEM[mnem]
            fmt = op["fmt"]
            vals = {}
            if fmt == "NONE":
                pass
            elif fmt == "RR":
                a, b = [x.strip().upper() for x in arg.split(",")]
                vals = {"rd": GPR_IDX[a], "rs": GPR_IDX[b]}
            elif fmt == "RI_U9":
                a, b = [x.strip() for x in arg.split(",")]
                vals = {"rd": GPR_IDX[a.upper()], "imm9": int(b.lstrip("#"), 0)}
            elif fmt == "RI_S9":
                a, b = [x.strip() for x in arg.split(",")]
                vals = {"rd": GPR_IDX[a.upper()], "simm9": int(b.lstrip("#"), 0)}
            elif fmt == "RI_HI8":
                a, b = [x.strip() for x in arg.split(",")]
                vals = {"rd": GPR_IDX[a.upper()], "imm8": int(b.lstrip("#"), 0)}
            elif fmt == "RI_SH4":
                a, b = [x.strip() for x in arg.split(",")]
                vals = {"rd": GPR_IDX[a.upper()], "imm4": int(b.lstrip("#"), 0)}
            elif fmt == "MEM_LD":
                m = re.match(r"^([Rr]\d)\s*,\s*\[\s*([Rr]\d)\s*([+-]\s*(?:0x[0-9a-fA-F]+|\d+))?\s*\]$", arg)
                if not m:
                    raise ValueError(f"Line {line_no}: bad {mnem} syntax: {arg!r}")
                off = int(m.group(3).replace(" ", ""), 0) if m.group(3) else 0
                vals = {"rd": GPR_IDX[m.group(1).upper()], "rs": GPR_IDX[m.group(2).upper()], "simm6": off}
            elif fmt == "MEM_ST":
                m = re.match(r"^\[\s*([Rr]\d)\s*([+-]\s*(?:0x[0-9a-fA-F]+|\d+))?\s*\]\s*,\s*([Rr]\d)$", arg)
                if not m:
                    raise ValueError(f"Line {line_no}: bad {mnem} syntax: {arg!r}")
                off = int(m.group(2).replace(" ", ""), 0) if m.group(2) else 0
                vals = {"rd": GPR_IDX[m.group(1).upper()], "rs": GPR_IDX[m.group(3).upper()], "simm6": off}
            elif fmt == "R_SRC":
                vals = {"rs": GPR_IDX[arg.upper()]}
            elif fmt == "R_DST":
                vals = {"rd": GPR_IDX[arg.upper()]}
            elif fmt in ("REL12", "REL8"):
                vals = {"target": _eval_expr(arg, labels)}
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
        print("\n".join(lines))
    else:
        print("Usage: python risc16_tool.py disasm <file.bin> [base_pc] [code_end]")
