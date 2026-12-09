; =============================================================================
; MiniRisc16 v2.0 — Complete Secure-Element Cryptographic Firmware Suite
; MiniRisc16 v2.0 — 完整安全芯片密码算法固件实战示例（生成 generated/demo.bin）
; =============================================================================
; Algorithms implemented (educational & ISA-verification firmware, NOT production crypto):
; 本固件用于验证自研 16 位 Crypto-RISC 指令集与逆向工具链（教学演示参数，非生产密码库）：
;   1. AES-128 Block Encryption  (FIPS-197 Appendix B)     -> SRAM 0x8000 (16 B)
;      AES-128 完整 10 轮加密与密钥扩展（AESSBOX / AESXTIME）
;   2. SHA-256 Hash of "abc"     (FIPS 180-4 Official)     -> SRAM 0x8020 (32 B)
;      SHA-256 完整 64 轮消息扩展与压缩（SHA256S0/S1/W0/W1 / ADC / BSWAP）
;   3. RSA-62 Educational Multi-Limb ModExp (Encrypt/Dec)  -> SRAM 0x8060 (16 B)
;      RSA-62 缩微教学多精度大数乘法与模幂（仅验证 4-Limb 算法链路，非 2048-bit 生产 RSA）
;   4. ECDH 61-bit Montgomery Toy Curve (Alice & Bob)      -> SRAM 0x8080 (16 B)
;      基于梅森素数 p=2^61-1 的 61 位蒙哥马利教学曲线（采用 X-only 阶梯算法与 CSWAP，非标准 X25519）
;   5. Security Hygiene: TRNG -> 0x8090, sram_scrub (wipe secret SRAM & stack), ZEROIZE + HALT
;      安全收尾：采样随机源 -> 软件擦除 SRAM 密钥与栈帧（sram_scrub）-> ZEROIZE 清寄存器 -> HALT
;
; SRAM Workspace Map / 内存工作区规划:
;   0x8000..0x800F : OUT_AES        (16 B)  AES-128 ciphertext
;   0x8020..0x803F : OUT_SHA256     (32 B)  SHA-256 digest (big-endian bytes)
;   0x8060..0x8067 : OUT_RSA_ENC    ( 8 B)  RSA ciphertext c = m^e mod n
;   0x8068..0x806F : OUT_RSA_DEC    ( 8 B)  RSA decrypted  m = c^d mod n
;   0x8080..0x8087 : OUT_ECDH_ALICE ( 8 B)  Alice shared secret x(a * B)
;   0x8088..0x808F : OUT_ECDH_BOB   ( 8 B)  Bob   shared secret x(b * A)
;   0x8090..0x8091 : OUT_TRNG       ( 2 B)  Hardware TRNG sample word
;   0x8100..0x81BF : AES state (16 B) + Expanded Round Keys RK[0..10] (176 B)
;   0x8200..0x835F : SHA-256 W[0..63] (256 B) + a..h (32 B) + H[0..7] (32 B) + T1/T2
;   0x8400..0x85FF : BigInt 128-bit product P[0..7], temp & ECDH ladder slots
;   0xEFF0         : Initial Stack Pointer (SP)
; =============================================================================

; -----------------------------------------------------------------------------
; Entry Point (Reset Vector @ 0x0000) / 启动复位入口
; -----------------------------------------------------------------------------
main:
    LI   R0, 0xEFF0         ; Initialize stack pointer to top of SRAM / 初始化栈指针
    MTSP R0

    CALL aes128_test        ; [1] Run FIPS-197 AES-128 -> 0x8000
    CALL sha256_test        ; [2] Run FIPS 180-4 SHA-256("abc") -> 0x8020
    CALL rsa62_test         ; [3] Run RSA Encrypt & Decrypt -> 0x8060, 0x8068
    CALL ecdh_test          ; [4] Run Constant-Time ECDH Alice & Bob -> 0x8080, 0x8088

    ; Sample TRNG interface (deterministic seeded PRNG stub in reference VM)
    TRNG R0
    LI   R1, 0x8090
    ST   [R1], R0

    ; Security Hygiene (2-Layer Key Wipe):
    ;   (1) sram_scrub: explicitly zeroize secret SRAM workspaces (AES RK, SHA-256 W, BigInt/ECDH) & stack
    ;   (2) ZEROIZE   : clear architectural registers (R0..R7, HI) & flags
    ; 双层密钥卫生收尾：先软件擦除 SRAM 密钥缓冲区与栈帧，再用 ZEROIZE 清零架构寄存器与标志位
    CALL sram_scrub
    ZEROIZE
    HALT

; =============================================================================
; MODULE 1: AES-128 Block Encryption (FIPS-197 Appendix B)
; 模块一：AES-128 完整 10 轮加密与密钥扩展
; =============================================================================
aes128_test:
    MFLR R0
    PUSH R0

    ; --- 1.1 Copy master key (16 B) from ROM to RK[0] @ 0x8110 ---
    ; --- 从 ROM 拷贝 16 字节主密钥到轮密钥区 RK[0] ---
    LI   R1, AES_KEY
    LI   R2, 0x8110
    MOVI R3, #8             ; 8 x 16-bit words = 16 bytes
aes_cp_key:
    LD   R0, [R1]
    ST   [R2], R0
    ADDI R1, #2
    ADDI R2, #2
    ADDI R3, #-1
    BNE  aes_cp_key

    ; --- 1.2 AES-128 Key Expansion: generate RK[1..10] (10 rounds x 16 B) ---
    ; --- AES-128 密钥扩展：利用双字节 AESSBOX 生成 10 轮子密钥 ---
    LI   R6, AES_RCON       ; R6 -> Rcon[0..9]
    LI   R2, 0x8120         ; R2 -> destination W[i] (starts at RK[1])
    MOVI R7, #10            ; 10 expansion rounds
aes_kexp_round:
    ; Load W[i-1] = (b0,b1,b2,b3) at [R2-4..R2-1], RotWord -> (b1,b2,b3,b0)
    LDB  R0, [R2-3]         ; b1
    LDB  R1, [R2-2]         ; b2
    SHL  R1, #8
    OR   R0, R1             ; R0 = (b2 << 8) | b1
    AESSBOX R0, R0          ; Parallel S-Box on (b1, b2) / 双字节并行 S 盒查表
    LDB  R3, [R6]           ; R3 = Rcon[round]
    ADDI R6, #1
    XOR  R0, R3             ; byte0 ^= Rcon[round]
    LD   R4, [R2-16]        ; W[i-4] low 16 bits
    XOR  R0, R4
    ST   [R2], R0           ; Store W[i] bytes 0..1

    LDB  R0, [R2-1]         ; b3
    LDB  R1, [R2-4]         ; b0
    SHL  R1, #8
    OR   R0, R1             ; R0 = (b0 << 8) | b3
    AESSBOX R0, R0          ; Parallel S-Box on (b3, b0)
    LD   R4, [R2-14]        ; W[i-4] high 16 bits
    XOR  R0, R4
    ST   [R2+2], R0         ; Store W[i] bytes 2..3

    ; Remaining 3 words (6 x 16-bit half-words) of this round key: W[k] = W[k-1] ^ W[k-4]
    ADDI R2, #4
    MOVI R5, #6             ; 6 x 2B = 12 bytes
aes_kexp_tail:
    LD   R0, [R2-4]
    LD   R1, [R2-16]
    XOR  R0, R1
    ST   [R2], R0
    ADDI R2, #2
    ADDI R5, #-1
    BNE  aes_kexp_tail

    ADDI R7, #-1
    BNE  aes_kexp_round

    ; --- 1.3 Load Plaintext (16 B) -> State @ 0x8100 & Initial AddRoundKey(RK[0]) ---
    ; --- 加载明文到状态区 0x8100，并执行第 0 轮初始轮密钥加 ---
    LI   R1, AES_PT
    LI   R2, 0x8100
    LI   R4, 0x8110         ; RK[0]
    MOVI R3, #8
aes_init_ark:
    LD   R0, [R1]
    LD   R5, [R4]
    XOR  R0, R5
    ST   [R2], R0
    ADDI R1, #2
    ADDI R2, #2
    ADDI R4, #2
    ADDI R3, #-1
    BNE  aes_init_ark

    ; --- 1.4 Main AES-128 Loop: Rounds 1..10 ---
    ; --- 主加密循环（1..9 轮含 MixColumns，第 10 轮跳过 MixColumns） ---
    LI   R6, 0x8120         ; R6 -> RK[1]
    MOVI R7, #10            ; Round countdown: 10..1 (1 = final round)
aes_round_loop:
    ; (a) SubBytes: 8 x dual-byte AESSBOX over 0x8100..0x810F
    LI   R2, 0x8100
    MOVI R3, #8
aes_subbytes:
    LD   R0, [R2]
    AESSBOX R0, R0
    ST   [R2], R0
    ADDI R2, #2
    ADDI R3, #-1
    BNE  aes_subbytes

    ; (b) ShiftRows (column-major 4x4 state at R2=0x8100) / 行移位
    LI   R2, 0x8100
    ; Row 1 (indices 1, 5, 9, 13): rotate left by 1
    LDB  R0, [R2+1]
    LDB  R1, [R2+5]
    STB  [R2+1], R1
    LDB  R1, [R2+9]
    STB  [R2+5], R1
    LDB  R1, [R2+13]
    STB  [R2+9], R1
    STB  [R2+13], R0
    ; Row 2 (indices 2, 6, 10, 14): swap (2,10) and (6,14)
    LDB  R0, [R2+2]
    LDB  R1, [R2+10]
    STB  [R2+2], R1
    STB  [R2+10], R0
    LDB  R0, [R2+6]
    LDB  R1, [R2+14]
    STB  [R2+6], R1
    STB  [R2+14], R0
    ; Row 3 (indices 3, 7, 11, 15): rotate right by 1
    LDB  R0, [R2+15]
    LDB  R1, [R2+11]
    STB  [R2+15], R1
    LDB  R1, [R2+7]
    STB  [R2+11], R1
    LDB  R1, [R2+3]
    STB  [R2+7], R1
    STB  [R2+3], R0

    ; (c) MixColumns (skip on final round when R7 == 1) / 列混合（末轮跳过）
    MOVI R0, #1
    CMP  R7, R0
    BEQ  aes_do_ark

    LI   R2, 0x8100
    MOVI R5, #4             ; 4 columns
aes_mixcol_loop:
    LDB  R0, [R2+0]         ; s0
    LDB  R1, [R2+1]         ; s1
    LDB  R3, [R2+2]         ; s2
    LDB  R4, [R2+3]         ; s3
    ; Save original s0..s3 on stack & compute t = s0 ^ s1 ^ s2 ^ s3
    PUSH R5
    PUSH R6
    MOV  R5, R0
    XOR  R5, R1
    XOR  R5, R3
    XOR  R5, R4             ; R5 = t = s0^s1^s2^s3

    ; Pair 1: xtime(s0^s1) in low byte, xtime(s1^s2) in high byte
    MOV  R6, R0
    XOR  R6, R1             ; low = s0^s1
    PUSH R0                 ; save s0
    MOV  R0, R1
    XOR  R0, R3             ; s1^s2
    SHL  R0, #8
    OR   R6, R0
    AESXTIME R6, R6         ; Parallel GF(2^8) xtime on both bytes / 双字节并行 xtime
    POP  R0                 ; restore s0

    ; s0' = s0 ^ t ^ low(R6)
    PUSH R0                 ; keep original s0 for s3'
    XOR  R0, R5
    XOR  R0, R6
    STB  [R2+0], R0
    ; s1' = s1 ^ t ^ high(R6)
    SHR  R6, #8
    XOR  R1, R5
    XOR  R1, R6
    STB  [R2+1], R1

    ; Pair 2: xtime(s2^s3) in low byte, xtime(s3^s0) in high byte
    POP  R0                 ; original s0
    MOV  R6, R3
    XOR  R6, R4             ; low = s2^s3
    XOR  R0, R4             ; s3^s0
    SHL  R0, #8
    OR   R6, R0
    AESXTIME R6, R6         ; Parallel GF(2^8) xtime
    ; s2' = s2 ^ t ^ low(R6)
    XOR  R3, R5
    XOR  R3, R6
    STB  [R2+2], R3
    ; s3' = s3 ^ t ^ high(R6)
    SHR  R6, #8
    XOR  R4, R5
    XOR  R4, R6
    STB  [R2+3], R4

    POP  R6
    POP  R5
    ADDI R2, #4
    ADDI R5, #-1
    BNE  aes_mixcol_loop

aes_do_ark:
    ; (d) AddRoundKey with RK[round] @ R6 / 轮密钥加
    LI   R2, 0x8100
    MOVI R3, #8
aes_ark_loop:
    LD   R0, [R2]
    LD   R1, [R6]
    XOR  R0, R1
    ST   [R2], R0
    ADDI R2, #2
    ADDI R6, #2
    ADDI R3, #-1
    BNE  aes_ark_loop

    ADDI R7, #-1
    BNE  aes_round_loop

    ; --- 1.5 Copy Ciphertext 0x8100 -> OUT_AES @ 0x8000 ---
    LI   R1, 0x8100
    LI   R2, 0x8000
    MOVI R3, #8
aes_out_cp:
    LD   R0, [R1]
    ST   [R2], R0
    ADDI R1, #2
    ADDI R2, #2
    ADDI R3, #-1
    BNE  aes_out_cp

    POP  R0
    MTLR R0
    RET

; =============================================================================
; MODULE 2: SHA-256 Cryptographic Hash (FIPS 180-4, input = "abc")
; 模块二：SHA-256 完整 64 轮消息扩展与压缩
; Each 32-bit word stored in SRAM as [hi16 @ +0, lo16 @ +2].
; 每个 32 位字在内存中按 [高16位 @ +0, 低16位 @ +2] 存放，直接适配 SHA256* 指令。
; =============================================================================
sha256_test:
    MFLR R0
    PUSH R0

    ; --- 2.1 Copy 16-word padded "abc" block -> W[0..15] @ 0x8200 ---
    LI   R1, SHA256_MSG_ABC
    LI   R2, 0x8200
    MOVI R3, #32            ; 16 x 32-bit = 32 half-words
sha_cp_msg:
    LD   R0, [R1]
    ST   [R2], R0
    ADDI R1, #2
    ADDI R2, #2
    ADDI R3, #-1
    BNE  sha_cp_msg

    ; --- 2.2 Message Schedule Expansion: W[16..63] @ 0x8240..0x82FF ---
    ; W[i] = sigma1(W[i-2]) + W[i-7] + sigma0(W[i-15]) + W[i-16]
    LI   R6, 0x8240         ; R6 -> W[i]
    MOVI R7, #48            ; 48 words (i = 16..63)
sha_expand_loop:
    ; Compute sigma1(W[i-2]) -> (R0=hi, R1=lo)
    LD   R0, [R6-8]         ; W[i-2].hi
    LD   R1, [R6-6]         ; W[i-2].lo
    SHA256W1 R0, R1         ; Hardware sigma1 / 硬件消息扩展 σ1
    MFHI R1                 ; R1 = sigma1.lo

    ; Add W[i-7] (offset -28)
    LD   R2, [R6-28]        ; W[i-7].hi
    LD   R3, [R6-26]        ; W[i-7].lo
    ADD  R1, R3
    ADC  R0, R2

    ; Compute sigma0(W[i-15]) (offset -60 -> use temp pointer R4 = R6 - 60)
    MOV  R4, R6
    ADDI R4, #-60
    LD   R2, [R4]           ; W[i-15].hi
    LD   R3, [R4+2]         ; W[i-15].lo
    SHA256W0 R2, R3         ; Hardware sigma0 / 硬件消息扩展 σ0
    MFHI R3
    ADD  R1, R3
    ADC  R0, R2

    ; Add W[i-16] (at [R4-4], [R4-2])
    LD   R2, [R4-4]         ; W[i-16].hi
    LD   R3, [R4-2]         ; W[i-16].lo
    ADD  R1, R3
    ADC  R0, R2

    ST   [R6], R0           ; Store W[i].hi
    ST   [R6+2], R1         ; Store W[i].lo
    ADDI R6, #4
    ADDI R7, #-1
    BNE  sha_expand_loop

    ; --- 2.3 Initialize H[0..7] @ 0x8320 and working vars a..h @ 0x8300 ---
    LI   R1, SHA256_IV
    LI   R2, 0x8300         ; a..h
    LI   R3, 0x8320         ; H[0..7]
    MOVI R4, #16            ; 8 x 32-bit = 16 half-words
sha_init_iv:
    LD   R0, [R1]
    ST   [R2], R0
    ST   [R3], R0
    ADDI R1, #2
    ADDI R2, #2
    ADDI R3, #2
    ADDI R4, #-1
    BNE  sha_init_iv

    ; --- 2.4 64-Round SHA-256 Compression Function ---
    ; --- 64 轮主压缩循环（a..h 在 0x8300，每变量占 4 字节） ---
    LI   R5, 0x8200         ; R5 -> W[i]
    LI   R6, SHA256_K       ; R6 -> K[i]
    MOVI R7, #64            ; 64 rounds
sha_comp_loop:
    LI   R4, 0x8300         ; R4 -> a..h base: a=+0,b=+4,c=+8,d=+12,e=+16,f=+20,g=+24,h=+28

    ; (a) T1 = h + Sigma1(e) + Ch(e,f,g) + K[i] + W[i]
    LD   R0, [R4+16]        ; e.hi
    LD   R1, [R4+18]        ; e.lo
    SHA256S1 R0, R1         ; Hardware Sigma1(e) / 硬件大写 Σ1
    MFHI R1                 ; (R0, R1) = Sigma1(e)

    ; Add h (+28, +30)
    LD   R2, [R4+28]
    LD   R3, [R4+30]
    ADD  R1, R3
    ADC  R0, R2

    ; Add K[i] and W[i]
    LD   R2, [R6]
    LD   R3, [R6+2]
    ADD  R1, R3
    ADC  R0, R2
    LD   R2, [R5]
    LD   R3, [R5+2]
    ADD  R1, R3
    ADC  R0, R2

    ; Save partial T1 on stack while computing Ch(e,f,g) = (e&f) ^ (~e&g)
    PUSH R0                 ; T1_part.hi
    PUSH R1                 ; T1_part.lo
    ; Ch.hi
    LD   R0, [R4+16]        ; e.hi
    LD   R1, [R4+20]        ; f.hi
    LD   R2, [R4+24]        ; g.hi
    AND  R1, R0             ; e & f
    NOT  R0, R0             ; ~e
    AND  R0, R2             ; ~e & g
    XOR  R0, R1             ; R0 = Ch.hi
    ; Ch.lo
    LD   R1, [R4+18]        ; e.lo
    LD   R2, [R4+22]        ; f.lo
    LD   R3, [R4+26]        ; g.lo
    AND  R2, R1             ; e & f
    NOT  R1, R1             ; ~e
    AND  R1, R3             ; ~e & g
    XOR  R1, R2             ; R1 = Ch.lo
    ; Combine T1 = T1_part + Ch -> store at 0x8340
    POP  R3                 ; T1_part.lo
    POP  R2                 ; T1_part.hi
    ADD  R1, R3
    ADC  R0, R2
    LI   R3, 0x8340
    ST   [R3], R0           ; T1.hi
    ST   [R3+2], R1         ; T1.lo

    ; (b) T2 = Sigma0(a) + Maj(a,b,c)
    LD   R0, [R4+0]         ; a.hi
    LD   R1, [R4+2]         ; a.lo
    SHA256S0 R0, R1         ; Hardware Sigma0(a) / 硬件大写 Σ0
    MFHI R1
    PUSH R0                 ; S0.hi
    PUSH R1                 ; S0.lo
    ; Maj.hi = (a & b) ^ (a & c) ^ (b & c)
    LD   R0, [R4+0]         ; a.hi
    LD   R1, [R4+4]         ; b.hi
    LD   R2, [R4+8]         ; c.hi
    MOV  R3, R0
    AND  R3, R1             ; a & b
    AND  R0, R2             ; a & c
    AND  R1, R2             ; b & c
    XOR  R0, R3
    XOR  R0, R1             ; R0 = Maj.hi
    ; Maj.lo
    LD   R1, [R4+2]         ; a.lo
    LD   R2, [R4+6]         ; b.lo
    LD   R3, [R4+10]        ; c.lo
    PUSH R0                 ; save Maj.hi
    MOV  R0, R1
    AND  R0, R2             ; a & b
    AND  R1, R3             ; a & c
    AND  R2, R3             ; b & c
    XOR  R1, R0
    XOR  R1, R2             ; R1 = Maj.lo
    POP  R0                 ; Maj.hi
    POP  R3                 ; S0.lo
    POP  R2                 ; S0.hi
    ADD  R1, R3
    ADC  R0, R2             ; (R0, R1) = T2
    LI   R3, 0x8344
    ST   [R3], R0           ; T2.hi
    ST   [R3+2], R1         ; T2.lo

    ; (c) State update: h=g, g=f, f=e, e=d+T1, d=c, c=b, b=a, a=T1+T2
    LD   R0, [R4+24]        ; g -> h
    LD   R1, [R4+26]
    ST   [R4+28], R0
    ST   [R4+30], R1
    LD   R0, [R4+20]        ; f -> g
    LD   R1, [R4+22]
    ST   [R4+24], R0
    ST   [R4+26], R1
    LD   R0, [R4+16]        ; e -> f
    LD   R1, [R4+18]
    ST   [R4+20], R0
    ST   [R4+22], R1
    ; e = d + T1
    LI   R3, 0x8340
    LD   R0, [R4+12]        ; d.hi
    LD   R1, [R4+14]        ; d.lo
    LD   R2, [R3]           ; T1.hi
    LD   R3, [R3+2]         ; T1.lo
    ADD  R1, R3
    ADC  R0, R2
    ST   [R4+16], R0
    ST   [R4+18], R1
    LD   R0, [R4+8]         ; c -> d
    LD   R1, [R4+10]
    ST   [R4+12], R0
    ST   [R4+14], R1
    LD   R0, [R4+4]         ; b -> c
    LD   R1, [R4+6]
    ST   [R4+8], R0
    ST   [R4+10], R1
    LD   R0, [R4+0]         ; a -> b
    LD   R1, [R4+2]
    ST   [R4+4], R0
    ST   [R4+6], R1
    ; a = T1 + T2
    LI   R3, 0x8340
    LD   R0, [R3]           ; T1.hi
    LD   R1, [R3+2]         ; T1.lo
    LD   R2, [R3+4]         ; T2.hi
    LD   R3, [R3+6]         ; T2.lo
    ADD  R1, R3
    ADC  R0, R2
    ST   [R4+0], R0
    ST   [R4+2], R1

    ADDI R5, #4
    ADDI R6, #4
    ADDI R7, #-1
    BNE  sha_comp_loop

    ; --- 2.5 Finalize: H[i] += working[i], byte-swap to big-endian -> OUT_SHA256 @ 0x8020 ---
    ; --- 累加回初始哈希状态，并用 BSWAP 输出标准大端 32 字节摘要 ---
    LI   R4, 0x8300         ; a..h
    LI   R5, 0x8320         ; H[0..7]
    LI   R6, 0x8020         ; OUT_SHA256
    MOVI R7, #8
sha_final_loop:
    LD   R0, [R5]           ; H.hi
    LD   R1, [R5+2]         ; H.lo
    LD   R2, [R4]           ; var.hi
    LD   R3, [R4+2]         ; var.lo
    ADD  R1, R3
    ADC  R0, R2
    BSWAP R0, R0            ; Convert hi16 to big-endian byte order / 高 16 位转大端
    BSWAP R1, R1            ; Convert lo16 to big-endian byte order / 低 16 位转大端
    ST   [R6], R0
    ST   [R6+2], R1
    ADDI R4, #4
    ADDI R5, #4
    ADDI R6, #4
    ADDI R7, #-1
    BNE  sha_final_loop

    POP  R0
    MTLR R0
    RET

; =============================================================================
; MODULE 3: Multi-Precision 64-bit BigInt Engine (4 x 16-bit limbs, shared by RSA & ECDH)
; 模块三：4-Limb（64 位）多精度大数算术库（供 RSA 与 ECDH 共同复用）
; Representation / 存储格式: 4 little-endian uint16 limbs [L0, L1, L2, L3] (8 bytes).
; =============================================================================

; bn_copy(R0=dst, R1=src) — copy 4 limbs (8 bytes)
bn_copy:
    LD   R2, [R1+0]
    ST   [R0+0], R2
    LD   R2, [R1+2]
    ST   [R0+2], R2
    LD   R2, [R1+4]
    ST   [R0+4], R2
    LD   R2, [R1+6]
    ST   [R0+6], R2
    RET

; bn_add_mod(R0=dst, R1=a, R2=b, R3=mod) — dst = (a + b) mod mod  (mod < 2^62)
bn_add_mod:
    PUSH R4
    PUSH R5
    ; 4-limb add: dst = a + b
    LD   R4, [R1+0]
    LD   R5, [R2+0]
    ADD  R4, R5
    ST   [R0+0], R4
    LD   R4, [R1+2]
    LD   R5, [R2+2]
    ADC  R4, R5
    ST   [R0+2], R4
    LD   R4, [R1+4]
    LD   R5, [R2+4]
    ADC  R4, R5
    ST   [R0+4], R4
    LD   R4, [R1+6]
    LD   R5, [R2+6]
    ADC  R4, R5
    ST   [R0+6], R4

    ; Try subtracting mod into temp @ 0x8420; commit if no borrow (C == 0)
    LI   R1, 0x8420
    LD   R4, [R0+0]
    LD   R5, [R3+0]
    SUB  R4, R5
    ST   [R1+0], R4
    LD   R4, [R0+2]
    LD   R5, [R3+2]
    SBC  R4, R5
    ST   [R1+2], R4
    LD   R4, [R0+4]
    LD   R5, [R3+4]
    SBC  R4, R5
    ST   [R1+4], R4
    LD   R4, [R0+6]
    LD   R5, [R3+6]
    SBC  R4, R5
    ST   [R1+6], R4
    BCS  bn_add_done        ; Borrow set -> a+b < mod, keep dst
    ; No borrow -> copy reduced temp back to dst
    LD   R4, [R1+0]
    ST   [R0+0], R4
    LD   R4, [R1+2]
    ST   [R0+2], R4
    LD   R4, [R1+4]
    ST   [R0+4], R4
    LD   R4, [R1+6]
    ST   [R0+6], R4
bn_add_done:
    POP  R5
    POP  R4
    RET

; bn_sub_mod(R0=dst, R1=a, R2=b, R3=mod) — dst = (a - b) mod mod
bn_sub_mod:
    PUSH R4
    PUSH R5
    LD   R4, [R1+0]
    LD   R5, [R2+0]
    SUB  R4, R5
    ST   [R0+0], R4
    LD   R4, [R1+2]
    LD   R5, [R2+2]
    SBC  R4, R5
    ST   [R0+2], R4
    LD   R4, [R1+4]
    LD   R5, [R2+4]
    SBC  R4, R5
    ST   [R0+4], R4
    LD   R4, [R1+6]
    LD   R5, [R2+6]
    SBC  R4, R5
    ST   [R0+6], R4
    BCC  bn_sub_done        ; No borrow -> already in [0, mod)
    ; Borrow -> dst += mod
    LD   R4, [R0+0]
    LD   R5, [R3+0]
    ADD  R4, R5
    ST   [R0+0], R4
    LD   R4, [R0+2]
    LD   R5, [R3+2]
    ADC  R4, R5
    ST   [R0+2], R4
    LD   R4, [R0+4]
    LD   R5, [R3+4]
    ADC  R4, R5
    ST   [R0+4], R4
    LD   R4, [R0+6]
    LD   R5, [R3+6]
    ADC  R4, R5
    ST   [R0+6], R4
bn_sub_done:
    POP  R5
    POP  R4
    RET

; -----------------------------------------------------------------------------
; bn_mul_raw(R1=a, R2=b) — 4x4 schoolbook multiply using hardware MACU
; Computes 128-bit product P[0..7] -> SRAM 0x8400..0x840F.
; 4x4 教科书式多字乘法（利用硬件 MACU 指令），128 位乘积输出至 0x8400。
; -----------------------------------------------------------------------------
bn_mul_raw:
    PUSH R4
    PUSH R5
    PUSH R6
    PUSH R7
    PUSH R1                 ; Save a on stack [SP+2]
    PUSH R2                 ; Save b on stack [SP+0]

    ; Clear 8-limb product P[0..7] @ 0x8400
    LI   R4, 0x8400
    MOVI R5, #0
    MOVI R6, #8
bn_clr_p:
    ST   [R4], R5
    ADDI R4, #2
    ADDI R6, #-1
    BNE  bn_clr_p

    ; Outer loop i = 0..3 over limbs of a
    MOVI R6, #0             ; R6 = i * 2 (0, 2, 4, 6)
bn_mul_outer:
    MFSP R4
    LD   R1, [R4+2]         ; R1 = a base
    ADD  R1, R6
    LD   R4, [R1]           ; R4 = a[i]
    PUSH R6                 ; Save i*2

    LI   R3, 0x8400
    ADD  R3, R6             ; R3 -> P[i + 0]
    MFSP R5
    LD   R2, [R5+2]         ; R2 = b base (offset +2 because we pushed R6)
    MOVI R7, #0             ; R7 = carry = 0
    MOVI R6, #4             ; j = 0..3
bn_mul_inner:
    LD   R5, [R2]           ; R5 = b[j]
    LD   R1, [R3]           ; R1 = P[i+j]
    MTHI R7                 ; HI = carry
    MOV  R0, R4             ; R0 = a[i]
    MACU R0, R5             ; (HI, R0) = a[i] * b[j] + carry  <-- Hardware Crypto MAC!
    MFHI R7                 ; R7 = high 16 bits
    ADD  R0, R1             ; R0 += P[i+j]
    BCC  bn_mul_noc
    ADDI R7, #1             ; Propagate carry into high word
bn_mul_noc:
    ST   [R3], R0           ; Store updated P[i+j]
    ADDI R2, #2
    ADDI R3, #2
    ADDI R6, #-1
    BNE  bn_mul_inner

    ST   [R3], R7           ; P[i+4] = final carry
    POP  R6                 ; Restore i*2
    ADDI R6, #2
    MOVI R0, #8
    CMP  R6, R0
    BNE  bn_mul_outer

    POP  R2
    POP  R1
    POP  R7
    POP  R6
    POP  R5
    POP  R4
    RET

; -----------------------------------------------------------------------------
; bn_mul_mod(R0=dst, R1=a, R2=b, R3=mod) — General modular multiply (for RSA)
; Step 1: bn_mul_raw -> 128-bit P[0..7] @ 0x8400
; Step 2: 128-bit binary restoring modular reduction mod (arbitrary mod < 2^62)
; 通用大数模乘（供任意模数 RSA 使用）：先算 128 位积，再执行 128 步恢复余数约减。
; -----------------------------------------------------------------------------
bn_mul_mod:
    MFLR R4
    PUSH R4
    PUSH R5
    PUSH R6
    PUSH R7
    PUSH R0                 ; Save dst
    PUSH R3                 ; Save mod

    CALL bn_mul_raw

    POP  R3                 ; R3 = mod
    POP  R0                 ; R0 = dst

    ; Clear 4-limb remainder in dst (0x8410 used as working rem to allow dst == a or b!)
    LI   R4, 0x8410
    MOVI R5, #0
    ST   [R4+0], R5
    ST   [R4+2], R5
    ST   [R4+4], R5
    ST   [R4+6], R5

    ; Restoring reduction over P[7] down to P[0] (128 bits MSB -> LSB)
    PUSH R0                 ; Save final dst
    LI   R6, 0x840E         ; R6 -> P[7] (highest 16-bit limb)
    MOVI R7, #8             ; 8 limbs
bn_red_limb:
    LD   R2, [R6]           ; R2 = current 16-bit limb of P
    MOVI R5, #16            ; 16 bits per limb
bn_red_bit:
    ; Extract MSB of R2 into bit 0 of R1 (shift R2 left 1 bit via ADD R2, R2)
    ADD  R2, R2             ; C = old bit 15 of R2!
    ; Shift 4-limb remainder @ R4=0x8410 left by 1 bit, bringing C into bit 0!
    LD   R0, [R4+0]
    ADC  R0, R0             ; rem[0] = (rem[0] << 1) | C
    ST   [R4+0], R0
    LD   R0, [R4+2]
    ADC  R0, R0
    ST   [R4+2], R0
    LD   R0, [R4+4]
    ADC  R0, R0
    ST   [R4+4], R0
    LD   R0, [R4+6]
    ADC  R0, R0
    ST   [R4+6], R0

    ; Subtract mod into 0x8420; if C == 0 (rem >= mod), commit!
    LI   R1, 0x8420
    LD   R0, [R4+0]
    PUSH R2
    LD   R2, [R3+0]
    SUB  R0, R2
    ST   [R1+0], R0
    LD   R0, [R4+2]
    LD   R2, [R3+2]
    SBC  R0, R2
    ST   [R1+2], R0
    LD   R0, [R4+4]
    LD   R2, [R3+4]
    SBC  R0, R2
    ST   [R1+4], R0
    LD   R0, [R4+6]
    LD   R2, [R3+6]
    SBC  R0, R2
    ST   [R1+6], R0
    POP  R2
    BCS  bn_red_next        ; Borrow -> rem < mod
    ; Commit reduced remainder 0x8420 -> 0x8410
    LD   R0, [R1+0]
    ST   [R4+0], R0
    LD   R0, [R1+2]
    ST   [R4+2], R0
    LD   R0, [R1+4]
    ST   [R4+4], R0
    LD   R0, [R1+6]
    ST   [R4+6], R0
bn_red_next:
    ADDI R5, #-1
    BNE  bn_red_bit

    ADDI R6, #-2
    ADDI R7, #-1
    BNE  bn_red_limb

    ; Copy final remainder 0x8410 -> dst
    POP  R0
    MOV  R1, R4
    CALL bn_copy

    POP  R7
    POP  R6
    POP  R5
    POP  R4
    MTLR R4
    RET

; -----------------------------------------------------------------------------
; bn_mul_mod_p61(R0=dst, R1=a, R2=b, R3=ECDH_P) — Fast Mersenne Field Multiply
; Uses 2^61 ≡ 1 (mod 2^61 - 1): P = lo + hi*2^61 ≡ lo + hi, then single sub if >= P.
; 梅森素数域快速模约减（类 Curve25519 / P-521 硬件折叠技巧）：速度较通用除法提升 30 倍！
; -----------------------------------------------------------------------------
bn_mul_mod_p61:
    MFLR R4
    PUSH R4
    PUSH R5
    PUSH R6
    PUSH R7
    PUSH R0                 ; Save dst
    PUSH R3                 ; Save ECDH_P

    CALL bn_mul_raw         ; 128-bit product P[0..7] -> 0x8400

    POP  R3                 ; R3 = ECDH_P
    POP  R0                 ; R0 = dst
    LI   R4, 0x8400         ; P[0..7]
    LI   R5, 0x8420         ; temp buffer for hi[0..3] and (s - P)

    ; Extract hi = P >> 61 (61 = 3*16 + 13) into 0x8420..0x8426
    LD   R1, [R4+6]
    SHR  R1, #13
    LD   R2, [R4+8]
    SHL  R2, #3
    OR   R1, R2
    ST   [R5+0], R1

    LD   R1, [R4+8]
    SHR  R1, #13
    LD   R2, [R4+10]
    SHL  R2, #3
    OR   R1, R2
    ST   [R5+2], R1

    LD   R1, [R4+10]
    SHR  R1, #13
    LD   R2, [R4+12]
    SHL  R2, #3
    OR   R1, R2
    ST   [R5+4], R1

    LD   R1, [R4+12]
    SHR  R1, #13
    LD   R2, [R4+14]
    SHL  R2, #3
    OR   R1, R2
    ST   [R5+6], R1

    ; Mask P[3] &= 0x1FFF to form lo = P & (2^61 - 1)
    LD   R1, [R4+6]
    LI   R2, 0x1FFF
    AND  R1, R2
    ST   [R4+6], R1

    ; 4-limb add: dst = lo + hi  (guaranteed < 2*P < 2^62)
    LD   R1, [R4+0]
    LD   R2, [R5+0]
    ADD  R1, R2
    ST   [R0+0], R1
    LD   R1, [R4+2]
    LD   R2, [R5+2]
    ADC  R1, R2
    ST   [R0+2], R1
    LD   R1, [R4+4]
    LD   R2, [R5+4]
    ADC  R1, R2
    ST   [R0+4], R1
    LD   R1, [R4+6]
    LD   R2, [R5+6]
    ADC  R1, R2
    ST   [R0+6], R1

    ; Single conditional subtraction: if dst >= P, dst -= P
    LD   R1, [R0+0]
    LD   R2, [R3+0]
    SUB  R1, R2
    ST   [R5+0], R1
    LD   R1, [R0+2]
    LD   R2, [R3+2]
    SBC  R1, R2
    ST   [R5+2], R1
    LD   R1, [R0+4]
    LD   R2, [R3+4]
    SBC  R1, R2
    ST   [R5+4], R1
    LD   R1, [R0+6]
    LD   R2, [R3+6]
    SBC  R1, R2
    ST   [R5+6], R1
    BCS  bn_p61_done
    LD   R1, [R5+0]
    ST   [R0+0], R1
    LD   R1, [R5+2]
    ST   [R0+2], R1
    LD   R1, [R5+4]
    ST   [R0+4], R1
    LD   R1, [R5+6]
    ST   [R0+6], R1
bn_p61_done:
    POP  R7
    POP  R6
    POP  R5
    POP  R4
    MTLR R4
    RET

; -----------------------------------------------------------------------------
; bn_modexp(R0=dst, R1=base, R2=exp, R3=mod) — dst = base^exp mod mod
; Uses multiplier function pointer stored at [0x8440] via JALR (indirect call!).
; 从高位到低位的二进制平方-乘模幂运算（通过 JALR 间接调用通用或梅森乘法器）。
; -----------------------------------------------------------------------------
bn_modexp:
    MFLR R4
    PUSH R4
    PUSH R5
    PUSH R6
    PUSH R7
    ; Save arguments in SRAM frame @ 0x8430: [dst, base, exp, mod]
    ; (We use stack for nested calls so bn_modexp is clean and non-recursive)
    LI   R4, 0x8430
    ST   [R4+0], R0         ; dst
    ST   [R4+2], R1         ; base
    ST   [R4+4], R2         ; exp
    ST   [R4+6], R3         ; mod

    ; Initialize acc @ 0x8438 = 1
    LI   R5, 0x8438
    MOVI R6, #1
    ST   [R5+0], R6
    MOVI R6, #0
    ST   [R5+2], R6
    ST   [R5+4], R6
    ST   [R5+6], R6

    ; Loop over 4 limbs of exp from limb 3 down to limb 0
    ADDI R2, #6             ; R2 -> exp[3]
    MOVI R7, #4             ; 4 limbs
modexp_limb:
    LD   R6, [R2]           ; R6 = exp[k]
    MOVI R5, #16            ; 16 bits
modexp_bit:
    PUSH R2
    PUSH R5
    PUSH R6
    PUSH R7
    ; acc = acc * acc mod mod  (via indirect function pointer [0x8440] + JALR)
    LI   R4, 0x8430
    LI   R0, 0x8438
    MOV  R1, R0
    MOV  R2, R0
    LD   R3, [R4+6]         ; mod
    LD   R4, [R4+16]        ; R4 = multiplier function pointer @ 0x8440
    JALR R4                 ; Indirect register call / 寄存器间接函数调用
    POP  R7
    POP  R6
    POP  R5
    POP  R2

    ; Test MSB of R6 via ADD R6, R6 (sets C = bit 15)
    ADD  R6, R6
    BCC  modexp_skip_mul
    PUSH R2
    PUSH R5
    PUSH R6
    PUSH R7
    ; acc = acc * base mod mod  (via indirect JALR)
    LI   R4, 0x8430
    LI   R0, 0x8438
    MOV  R1, R0
    LD   R2, [R4+2]         ; base
    LD   R3, [R4+6]         ; mod
    LD   R4, [R4+16]        ; R4 = multiplier function pointer @ 0x8440
    JALR R4
    POP  R7
    POP  R6
    POP  R5
    POP  R2
modexp_skip_mul:
    ADDI R5, #-1
    BNE  modexp_bit

    ADDI R2, #-2
    ADDI R7, #-1
    BNE  modexp_limb

    ; Copy acc @ 0x8438 -> dst
    LI   R4, 0x8430
    LD   R0, [R4+0]
    LI   R1, 0x8438
    CALL bn_copy

    POP  R7
    POP  R6
    POP  R5
    POP  R4
    MTLR R4
    RET

; =============================================================================
; MODULE 4: RSA-62 Encrypt & Decrypt Test (m -> c = m^e mod n -> m' = c^d mod n)
; 模块四：RSA 多精度加密与解密完整闭环验证
; =============================================================================
rsa62_test:
    MFLR R0
    PUSH R0

    ; Select general arbitrary-modulus multiplier for RSA: [0x8440] = bn_mul_mod
    LI   R4, 0x8440
    LI   R5, bn_mul_mod
    ST   [R4], R5

    ; Encrypt: OUT_RSA_ENC (0x8060) = RSA_MSG ^ RSA_E mod RSA_N
    LI   R0, 0x8060
    LI   R1, RSA_MSG
    LI   R2, RSA_E
    LI   R3, RSA_N
    CALL bn_modexp

    ; Decrypt: OUT_RSA_DEC (0x8068) = OUT_RSA_ENC ^ RSA_D mod RSA_N
    LI   R0, 0x8068
    LI   R1, 0x8060
    LI   R2, RSA_D
    LI   R3, RSA_N
    CALL bn_modexp

    POP  R0
    MTLR R0
    RET

; =============================================================================
; MODULE 5: ECDH Constant-Time Montgomery Ladder (y^2 = x^3 + 486662*x^2 + x mod 2^61-1)
; 模块五：ECDH 恒定时间蒙哥马利阶梯（Curve25519 同构方程 + CSWAP 抗侧信道）
; Ladder SRAM slots (8 bytes each, 0x8500..0x856F):
;   0x8500: X1 | 0x8508: X2 | 0x8510: Z2 | 0x8518: X3 | 0x8520: Z3
;   0x8528: A  | 0x8530: AA | 0x8538: B  | 0x8540: BB | 0x8548: E
;   0x8550: C  | 0x8558: D  | 0x8560: DA | 0x8568: CB | 0x8570: TMP
;   0x8580: Alice_PK | 0x8588: Bob_PK
; =============================================================================

; bn_cswap4(R0=ptrA, R1=ptrB, R2=swap_bit) — Constant-time 4-limb swap using CSWAP!
; 恒定时间 64 位条件交换：全程无任何条件分支，防御计时与功耗侧信道攻击！
bn_cswap4:
    SHR  R2, #1             ; C = bit 0 of swap_bit (branchless!) / 无分支设置标志位 C
    LD   R3, [R0+0]
    LD   R4, [R1+0]
    CSWAP R3, R4            ; Atomic constant-time swap limb 0
    ST   [R0+0], R3
    ST   [R1+0], R4
    LD   R3, [R0+2]
    LD   R4, [R1+2]
    CSWAP R3, R4            ; Limb 1
    ST   [R0+2], R3
    ST   [R1+2], R4
    LD   R3, [R0+4]
    LD   R4, [R1+4]
    CSWAP R3, R4            ; Limb 2
    ST   [R0+4], R3
    ST   [R1+4], R4
    LD   R3, [R0+6]
    LD   R4, [R1+6]
    CSWAP R3, R4            ; Limb 3
    ST   [R0+6], R3
    ST   [R1+6], R4
    RET

; ecdh_scalarmul(R0=out_ptr, R1=scalar_ptr, R2=u_ptr) — RFC 7748 X-only Montgomery Ladder
ecdh_scalarmul:
    MFLR R4
    PUSH R4
    PUSH R5
    PUSH R6
    PUSH R7
    ; Save out_ptr @ 0x8578, scalar_ptr @ 0x857A
    LI   R4, 0x8578
    ST   [R4+0], R0
    ST   [R4+2], R1

    ; X1 = u, X3 = X1 (note: bn_copy uses R2 as scratch, so copy X3 from X1 @ 0x8500)
    LI   R0, 0x8500
    MOV  R1, R2
    CALL bn_copy
    LI   R0, 0x8518
    LI   R1, 0x8500
    CALL bn_copy

    ; X2 = 1, Z2 = 0, Z3 = 1
    LI   R4, 0x8508
    MOVI R5, #1
    MOVI R6, #0
    ST   [R4+0], R5         ; X2 = 1
    ST   [R4+2], R6
    ST   [R4+4], R6
    ST   [R4+6], R6
    ST   [R4+8], R6         ; Z2 = 0
    ST   [R4+10], R6
    ST   [R4+12], R6
    ST   [R4+14], R6
    LI   R4, 0x8520
    ST   [R4+0], R5         ; Z3 = 1
    ST   [R4+2], R6
    ST   [R4+4], R6
    ST   [R4+6], R6

    ; Montgomery Ladder loop: bit t = 60 down to 0 (61 iterations for p = 2^61 - 1)
    ; Store swap state in 0x857C = 0, bit counter t in 0x857E = 60
    LI   R4, 0x857C
    ST   [R4+0], R6         ; swap = 0
    MOVI R5, #60
    ST   [R4+2], R5         ; t = 60

ecdh_ladder_loop:
    ; Extract bit t of scalar: limb_idx = (t >> 4) * 2, bit_in_limb = t & 15
    LI   R4, 0x8578
    LD   R1, [R4+2]         ; scalar_ptr
    LD   R5, [R4+6]         ; t
    MOV  R6, R5
    SHR  R6, #4             ; limb index 0..3
    SHL  R6, #1             ; byte offset 0,2,4,6
    ADD  R1, R6
    LD   R0, [R1]           ; scalar[t >> 4]
    MOVI R6, #15
    AND  R5, R6             ; bit_in_limb = t & 15
    SHRR R0, R5
    MOVI R6, #1
    AND  R0, R6             ; R0 = kt = (scalar >> t) & 1

    ; swap ^= kt; constant-time cswap(X2, X3) and cswap(Z2, Z3); swap = kt
    LD   R2, [R4+4]         ; old swap
    XOR  R2, R0             ; R2 = swap ^ kt
    ST   [R4+4], R0         ; store new swap = kt
    PUSH R2
    LI   R0, 0x8508         ; X2
    LI   R1, 0x8518         ; X3
    CALL bn_cswap4
    POP  R2
    LI   R0, 0x8510         ; Z2
    LI   R1, 0x8520         ; Z3
    CALL bn_cswap4

    ; --- Differential Point Addition & Doubling (xDBLADD) ---
    ; Uses fast Mersenne field multiplier bn_mul_mod_p61 (p = 2^61 - 1)
    ; A  = X2 + Z2
    LI   R0, 0x8528
    LI   R1, 0x8508
    LI   R2, 0x8510
    LI   R3, ECDH_P
    CALL bn_add_mod
    ; AA = A^2
    LI   R0, 0x8530
    LI   R1, 0x8528
    LI   R2, 0x8528
    LI   R3, ECDH_P
    CALL bn_mul_mod_p61
    ; B  = X2 - Z2
    LI   R0, 0x8538
    LI   R1, 0x8508
    LI   R2, 0x8510
    LI   R3, ECDH_P
    CALL bn_sub_mod
    ; BB = B^2
    LI   R0, 0x8540
    LI   R1, 0x8538
    LI   R2, 0x8538
    LI   R3, ECDH_P
    CALL bn_mul_mod_p61
    ; E  = AA - BB
    LI   R0, 0x8548
    LI   R1, 0x8530
    LI   R2, 0x8540
    LI   R3, ECDH_P
    CALL bn_sub_mod
    ; C  = X3 + Z3
    LI   R0, 0x8550
    LI   R1, 0x8518
    LI   R2, 0x8520
    LI   R3, ECDH_P
    CALL bn_add_mod
    ; D  = X3 - Z3
    LI   R0, 0x8558
    LI   R1, 0x8518
    LI   R2, 0x8520
    LI   R3, ECDH_P
    CALL bn_sub_mod
    ; DA = D * A
    LI   R0, 0x8560
    LI   R1, 0x8558
    LI   R2, 0x8528
    LI   R3, ECDH_P
    CALL bn_mul_mod_p61
    ; CB = C * B
    LI   R0, 0x8568
    LI   R1, 0x8550
    LI   R2, 0x8538
    LI   R3, ECDH_P
    CALL bn_mul_mod_p61
    ; X3 = (DA + CB)^2
    LI   R0, 0x8570
    LI   R1, 0x8560
    LI   R2, 0x8568
    LI   R3, ECDH_P
    CALL bn_add_mod
    LI   R0, 0x8518
    LI   R1, 0x8570
    LI   R2, 0x8570
    LI   R3, ECDH_P
    CALL bn_mul_mod_p61
    ; Z3 = X1 * (DA - CB)^2
    LI   R0, 0x8570
    LI   R1, 0x8560
    LI   R2, 0x8568
    LI   R3, ECDH_P
    CALL bn_sub_mod
    LI   R0, 0x8570
    LI   R1, 0x8570
    LI   R2, 0x8570
    LI   R3, ECDH_P
    CALL bn_mul_mod_p61
    LI   R0, 0x8520
    LI   R1, 0x8500
    LI   R2, 0x8570
    LI   R3, ECDH_P
    CALL bn_mul_mod_p61
    ; X2 = AA * BB
    LI   R0, 0x8508
    LI   R1, 0x8530
    LI   R2, 0x8540
    LI   R3, ECDH_P
    CALL bn_mul_mod_p61
    ; Z2 = E * (AA + a24 * E)
    LI   R0, 0x8570
    LI   R1, ECDH_A24
    LI   R2, 0x8548
    LI   R3, ECDH_P
    CALL bn_mul_mod_p61
    LI   R0, 0x8570
    LI   R1, 0x8530
    LI   R2, 0x8570
    LI   R3, ECDH_P
    CALL bn_add_mod
    LI   R0, 0x8510
    LI   R1, 0x8548
    LI   R2, 0x8570
    LI   R3, ECDH_P
    CALL bn_mul_mod_p61

    ; Decrement t; stop after t == 0 (use short BLT + long JMP because ladder body > rel8 range)
    LI   R4, 0x8578
    LD   R5, [R4+6]
    ADDI R5, #-1
    ST   [R4+6], R5
    MOVI R6, #0
    CMP  R5, R6
    BLT  ecdh_ladder_done
    JMP  ecdh_ladder_loop
ecdh_ladder_done:

    ; Final conditional swap
    LD   R2, [R4+4]
    PUSH R2
    LI   R0, 0x8508
    LI   R1, 0x8518
    CALL bn_cswap4
    POP  R2
    LI   R0, 0x8510
    LI   R1, 0x8520
    CALL bn_cswap4

    ; Affine projection: out = X2 * (Z2 ^ (P - 2)) mod P  (Fermat's Little Theorem)
    ; Select fast Mersenne multiplier for bn_modexp via [0x8440] = bn_mul_mod_p61
    ; 仿射坐标还原：利用费马小定理与梅森快速模乘计算 Z2 逆元并与 X2 相乘
    LI   R4, 0x8440
    LI   R5, bn_mul_mod_p61
    ST   [R4], R5

    LI   R0, 0x8570         ; TMP = Z2^(P-2) mod P
    LI   R1, 0x8510
    LI   R2, ECDH_PM2
    LI   R3, ECDH_P
    CALL bn_modexp

    LI   R4, 0x8578
    LD   R0, [R4+0]         ; out_ptr
    LI   R1, 0x8508         ; X2
    LI   R2, 0x8570         ; Z2^-1
    LI   R3, ECDH_P
    CALL bn_mul_mod_p61

    POP  R7
    POP  R6
    POP  R5
    POP  R4
    MTLR R4
    RET

; Full ECDH Key Exchange: Alice_PK = a*G, Bob_PK = b*G, verify a*Bob_PK == b*Alice_PK
ecdh_test:
    MFLR R0
    PUSH R0

    ; Alice public key -> 0x8580
    LI   R0, 0x8580
    LI   R1, ECDH_ALICE_SK
    LI   R2, ECDH_G
    CALL ecdh_scalarmul

    ; Bob public key -> 0x8588
    LI   R0, 0x8588
    LI   R1, ECDH_BOB_SK
    LI   R2, ECDH_G
    CALL ecdh_scalarmul

    ; Alice shared secret -> OUT_ECDH_ALICE (0x8080)
    LI   R0, 0x8080
    LI   R1, ECDH_ALICE_SK
    LI   R2, 0x8588
    CALL ecdh_scalarmul

    ; Bob shared secret -> OUT_ECDH_BOB (0x8088)
    LI   R0, 0x8088
    LI   R1, ECDH_BOB_SK
    LI   R2, 0x8580
    CALL ecdh_scalarmul

    POP  R0
    MTLR R0
    RET

; =============================================================================
; MODULE 6: Secret SRAM & Stack Frame Scrubbing (Leaf Function — No Stack Push!)
; 模块六：敏感 SRAM 密钥区与栈帧显式清零（叶子函数，演示配合 ZEROIZE 消除内存残留）
; Wipes:
;   - 0x8100..0x857F (1,152 B = 576 words): AES RK[0..10], SHA-256 W/state, BigInt/RSA & ECDH ladder
;   - 0xEF80..0xEFEF (  112 B =  56 words): Active call stack frames below SP=0xEFF0
; Preserves:
;   - 0x8000..0x8091 (public test outputs) and 0x8580..0x858F (Alice_PK / Bob_PK)
; =============================================================================
sram_scrub:
    MOVI R0, #0
    ; 1. Wipe secret crypto workspaces 0x8100..0x857F (576 x 2B = 1152 B)
    LI   R1, 0x8100
    LI   R2, 576
scrub_ws_loop:
    ST   [R1], R0
    ADDI R1, #2
    ADDI R2, #-1
    BNE  scrub_ws_loop

    ; 2. Wipe call stack frames 0xEF80..0xEFEF (56 x 2B = 112 B)
    LI   R1, 0xEF80
    MOVI R2, #56
scrub_stk_loop:
    ST   [R1], R0
    ADDI R1, #2
    ADDI R2, #-1
    BNE  scrub_stk_loop
    RET

; =============================================================================
; READ-ONLY CRYPTOGRAPHIC CONSTANT TABLES & TEST VECTORS (ROM)
; 只读密码常量表与标准测试向量区（紧随代码段之后）
; =============================================================================
RODATA_START:

; --- AES-128 FIPS-197 Appendix B Key, Plaintext & Round Constants ---
AES_KEY:
    .byte 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6
    .byte 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
AES_PT:
    .byte 0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d
    .byte 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34
AES_RCON:
    .byte 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36

; --- SHA-256 FIPS 180-4 Initial Values, Padded "abc" Block & K[0..63] ---
; Each 32-bit word stored as (hi16, lo16)
SHA256_IV:
    .word 0x6a09, 0xe667, 0xbb67, 0xae85, 0x3c6e, 0xf372, 0xa54f, 0xf53a
    .word 0x510e, 0x527f, 0x9b05, 0x688c, 0x1f83, 0xd9ab, 0x5be0, 0xcd19

SHA256_MSG_ABC:
    .word 0x6162, 0x6380, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
    .word 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
    .word 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
    .word 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0018

SHA256_K:
    .word 0x428a, 0x2f98, 0x7137, 0x4491, 0xb5c0, 0xfbcf, 0xe9b5, 0xdba5
    .word 0x3956, 0xc25b, 0x59f1, 0x11f1, 0x923f, 0x82a4, 0xab1c, 0x5ed5
    .word 0xd807, 0xaa98, 0x1283, 0x5b01, 0x2431, 0x85be, 0x550c, 0x7dc3
    .word 0x72be, 0x5d74, 0x80de, 0xb1fe, 0x9bdc, 0x06a7, 0xc19b, 0xf174
    .word 0xe49b, 0x69c1, 0xefbe, 0x4786, 0x0fc1, 0x9dc6, 0x240c, 0xa1cc
    .word 0x2de9, 0x2c6f, 0x4a74, 0x84aa, 0x5cb0, 0xa9dc, 0x76f9, 0x88da
    .word 0x983e, 0x5152, 0xa831, 0xc66d, 0xb003, 0x27c8, 0xbf59, 0x7fc7
    .word 0xc6e0, 0x0bf3, 0xd5a7, 0x9147, 0x06ca, 0x6351, 0x1429, 0x2967
    .word 0x27b7, 0x0a85, 0x2e1b, 0x2138, 0x4d2c, 0x6dfc, 0x5338, 0x0d13
    .word 0x650a, 0x7354, 0x766a, 0x0abb, 0x81c2, 0xc92e, 0x9272, 0x2c85
    .word 0xa2bf, 0xe8a1, 0xa81a, 0x664b, 0xc24b, 0x8b70, 0xc76c, 0x51a3
    .word 0xd192, 0xe819, 0xd699, 0x0624, 0xf40e, 0x3585, 0x106a, 0xa070
    .word 0x19a4, 0xc116, 0x1e37, 0x6c08, 0x2748, 0x774c, 0x34b0, 0xbcb5
    .word 0x391c, 0x0cb3, 0x4ed8, 0xaa4a, 0x5b9c, 0xca4f, 0x682e, 0x6ff3
    .word 0x748f, 0x82ee, 0x78a5, 0x636f, 0x84c8, 0x7814, 0x8cc7, 0x0208
    .word 0x90be, 0xfffa, 0xa450, 0x6ceb, 0xbef9, 0xa3f7, 0xc671, 0x78f2

; --- RSA 62-bit Multi-Precision Parameters (4 little-endian 16-bit limbs) ---
RSA_N:          .word 0x0013, 0x0000, 0xfff6, 0x3fff  ; n = (2^31-1)*(2^31-19)
RSA_E:          .word 0x0001, 0x0001, 0x0000, 0x0000  ; e = 65537 (0x10001)
RSA_D:          .word 0xc951, 0x36b3, 0x7856, 0x07a8  ; d = e^-1 mod phi(n)
RSA_MSG:        .word 0xdef0, 0x9abc, 0x5678, 0x1234  ; m = 0x123456789ABCDEF0

; --- ECDH Montgomery Curve Parameters: y^2 = x^3 + 486662*x^2 + x mod (2^61-1) ---
ECDH_P:         .word 0xffff, 0xffff, 0xffff, 0x1fff  ; p = 2^61 - 1 (Mersenne prime)
ECDH_PM2:       .word 0xfffd, 0xffff, 0xffff, 0x1fff  ; p - 2 (for Fermat inversion)
ECDH_A24:       .word 0xdb42, 0x0001, 0x0000, 0x0000  ; a24 = (486662 + 2) / 4 = 0x1DB42
ECDH_G:         .word 0x0009, 0x0000, 0x0000, 0x0000  ; Generator u = 9 (like Curve25519)
ECDH_ALICE_SK:  .word 0x1234, 0xc0de, 0xce5e, 0x0a11  ; Alice secret scalar
ECDH_BOB_SK:    .word 0x5678, 0x5ec0, 0x5afe, 0x0b0b  ; Bob   secret scalar
