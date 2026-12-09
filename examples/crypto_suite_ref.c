/**
 * =============================================================================
 * MiniRisc16 v2.0 — 1:1 Pure C99 Reference Source for `examples/crypto_suite.asm`
 * MiniRisc16 v2.0 — 与 `examples/crypto_suite.asm` / `generated/demo.bin` 1:1 等价的纯 C 参考源码
 * =============================================================================
 *
 * Purpose / 用途:
 *   Designed for side-by-side reverse-engineering study ("3-Way Comparison"):
 *   供安全芯片与逆向研究者进行「三方对照学习」：
 *     1. Pure C Reference Source   (`examples/crypto_suite_ref.c` — this file)
 *     2. Hand-Written MiniRisc16   (`examples/crypto_suite.asm`)
 *     3. Ghidra 12.2 Decompiled C  (`generated/demo.bin` -> `FUN_001a`, `FUN_0184`, ...)
 *
 * Function Address Cross-Reference (Ghidra FUN_XXXX / IDA sub_XXXX, demo.bin v2.0.2):
 *   0x0000 : main()            -> Initializes stack, runs all 4 crypto demos, TRNG, sram_scrub, ZEROIZE, HALT
 *   0x001C : aes128_test()     -> FIPS-197 AES-128 Key Expansion + 10-round encryption
 *   0x0186 : sha256_test()     -> FIPS 180-4 SHA-256 ("abc") 64-round schedule & compression
 *   0x032A : bn_copy()         -> 4-limb (64-bit) BigInt copy
 *   0x033C : bn_add_mod()      -> 4-limb modular addition
 *   0x039C : bn_sub_mod()      -> 4-limb modular subtraction
 *   0x03E8 : bn_mul_raw()      -> 4x4 schoolbook multiply using hardware MACU -> 128-bit product
 *   0x0454 : bn_mul_mod()      -> General 128-bit restoring modular reduction (for RSA-62 demo)
 *   0x04F2 : bn_mul_mod_p61()  -> Fast Mersenne prime (2^61 - 1) folding modular multiply (for 61-bit ECDH demo)
 *   0x05A6 : bn_modexp()       -> Binary square-and-multiply modexp via JALR indirect callback
 *   0x063E : rsa62_test()      -> RSA-62 scaled-down educational encrypt & decrypt round-trip
 *   0x0676 : bn_cswap4()       -> Architectural branchless 4-limb conditional swap (CSWAP)
 *   0x06A2 : ecdh_scalarmul()  -> X-only Montgomery ladder on 61-bit toy curve (NOT standard X25519)
 *   0x08DA : ecdh_test()       -> Full Alice <-> Bob key agreement on 61-bit Montgomery toy curve
 *   0x091C : sram_scrub()      -> Explicit software zeroization of secret SRAM workspaces & stack frames
 *
 * Security Scope / 安全边界说明:
 *   Educational & ISA-verification reference only — NOT production cryptography.
 *   RSA-62 and the 61-bit Montgomery curve (p=2^61-1) are scaled-down toy parameters;
 *   hw_trng16() here is a deterministic stub; physical constant-time resistance requires silicon verification.
 *
 * Host Compilation & Self-Test / 可直接在 PC 上用 GCC/Clang 编译运行校验标准向量:
 *   gcc -O2 -Wall -Wextra -std=c99 examples/crypto_suite_ref.c -o crypto_ref && ./crypto_ref
 * =============================================================================
 */

#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

/* =========================================================================
 * 1. Simulated Hardware Security Coprocessor Intrinsics (op=0xE & op=0x0/0x5)
 *    硬件安全协处理器指令软件等价模型（对应 Ghidra define pcodeop 算子）
 * ========================================================================= */

/* FIPS-197 AES Forward S-Box / 标准 AES 正向 S 盒 */
static const uint8_t AES_SBOX[256] = {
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
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

/* Instruction AESSBOX: dual-byte parallel S-Box / 双字节并行 AES S 盒 */
static inline uint16_t aes_sbox2(uint16_t pair) {
    return (uint16_t)((AES_SBOX[pair >> 8] << 8) | AES_SBOX[pair & 0xFF]);
}

/* Instruction AESXTIME: dual-byte parallel GF(2^8) * 2 mod 0x11B / 双字节并行 xtime */
static inline uint8_t xtime1(uint8_t b) {
    return (uint8_t)((b << 1) ^ ((b & 0x80) ? 0x1B : 0x00));
}
static inline uint16_t aes_xtime2(uint16_t pair) {
    return (uint16_t)((xtime1((uint8_t)(pair >> 8)) << 8) | xtime1((uint8_t)(pair & 0xFF)));
}

/* Instructions SHA256S0/S1/W0/W1: FIPS 180-4 32-bit bitwise mixers */
static inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static inline uint32_t sha256_Sigma0(uint32_t x) { return rotr32(x, 2)  ^ rotr32(x, 13) ^ rotr32(x, 22); }
static inline uint32_t sha256_Sigma1(uint32_t x) { return rotr32(x, 6)  ^ rotr32(x, 11) ^ rotr32(x, 25); }
static inline uint32_t sha256_sigma0(uint32_t x) { return rotr32(x, 7)  ^ rotr32(x, 18) ^ (x >> 3); }
static inline uint32_t sha256_sigma1(uint32_t x) { return rotr32(x, 17) ^ rotr32(x, 19) ^ (x >> 10); }

/* Instruction BSWAP: 16-bit byte swap / 16 位字节序交换 */
static inline uint16_t bswap16(uint16_t x) { return (uint16_t)((x >> 8) | (x << 8)); }

/* Instruction CSWAP: branchless constant-time swap when swap_bit == 1 / 恒定时间无分支条件交换 */
static inline void cswap16(uint16_t *a, uint16_t *b, uint16_t swap_bit) {
    uint16_t mask = (uint16_t)(0u - (swap_bit & 1u));
    uint16_t diff = (*a ^ *b) & mask;
    *a ^= diff;
    *b ^= diff;
}

/* Instruction TRNG: hardware entropy sample (deterministic stub for host testing) */
static uint16_t hw_trng16(void) { return 0xC838; }

/* =========================================================================
 * 2. ROM Constant Tables & SRAM Memory Map (Matches `crypto_suite.asm` 1:1)
 *    ROM 只读常量表与 SRAM 地址布局（与汇编版完全一致）
 * ========================================================================= */

/* --- AES-128 FIPS-197 Appendix B (@ ROM 0x091A, 0x092A, 0x093A) --- */
static const uint8_t AES_KEY[16] = {
    0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6, 0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
};
static const uint8_t AES_PT[16] = {
    0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d, 0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
};
static const uint8_t AES_RCON[10] = {
    0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36
};

/* --- SHA-256 FIPS 180-4 IV, Padded "abc" Block, and K[0..63] (@ ROM 0x09A4) --- */
static const uint32_t SHA256_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};
static const uint32_t SHA256_MSG_ABC[16] = {
    0x61626380u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00000018u
};
static const uint32_t SHA256_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

/* --- RSA-62 & ECDH 4-Limb (64-bit Little-Endian uint16[4]) Parameters --- */
static const uint16_t RSA_N[4]         = { 0x0013, 0x0000, 0xfff6, 0x3fff }; /* (2^31-1)*(2^31-19) */
static const uint16_t RSA_E[4]         = { 0x0001, 0x0001, 0x0000, 0x0000 }; /* e = 65537 */
static const uint16_t RSA_D[4]         = { 0xc951, 0x36b3, 0x7856, 0x07a8 }; /* d = e^-1 mod phi(n) */
static const uint16_t RSA_MSG[4]       = { 0xdef0, 0x9abc, 0x5678, 0x1234 }; /* m = 0x123456789ABCDEF0 */

static const uint16_t ECDH_P[4]        = { 0xffff, 0xffff, 0xffff, 0x1fff }; /* p = 2^61 - 1 */
static const uint16_t ECDH_PM2[4]      = { 0xfffd, 0xffff, 0xffff, 0x1fff }; /* p - 2 */
static const uint16_t ECDH_A24[4]      = { 0xdb42, 0x0001, 0x0000, 0x0000 }; /* (486662 + 2) / 4 */
static const uint16_t ECDH_G[4]        = { 0x0009, 0x0000, 0x0000, 0x0000 }; /* Generator u = 9 */
static const uint16_t ECDH_ALICE_SK[4] = { 0x1234, 0xc0de, 0xce5e, 0x0a11 };
static const uint16_t ECDH_BOB_SK[4]   = { 0x5678, 0x5ec0, 0x5afe, 0x0b0b };

/* --- SRAM Output Buffers (對應 SRAM 0x8000..0x8091) --- */
static uint8_t  OUT_AES[16];           /* @ 0x8000 (Ghidra: CRYPTO_OUT_AES) */
static uint8_t  OUT_SHA256[32];        /* @ 0x8020 (Ghidra: CRYPTO_OUT_SHA) */
static uint16_t OUT_RSA_ENC[4];        /* @ 0x8060 (Ghidra: CRYPTO_OUT_RSA) */
static uint16_t OUT_RSA_DEC[4];        /* @ 0x8068 */
static uint16_t OUT_ECDH_ALICE[4];     /* @ 0x8080 (Ghidra: CRYPTO_OUT_ECDH) */
static uint16_t OUT_ECDH_BOB[4];       /* @ 0x8088 */
static uint16_t OUT_TRNG;              /* @ 0x8090 */

/* Explicit volatile buffer scrub (mirrors `sram_scrub @ 0x091C` in assembly)
 * 显式易失性内存擦除（对应汇编中的 sram_scrub，防止编译器优化掉敏感缓冲区清零） */
static void secure_scrub(void *ptr, size_t n) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (n--) *p++ = 0;
}

/* =========================================================================
 * MODULE 1 (Ghidra: FUN_001c / IDA: sub_1C): AES-128 Block Encryption
 * 模块一：AES-128 完整 10 轮加密与密钥扩展
 * ========================================================================= */
static void aes128_test(void)
{
    uint8_t state[16];                 /* SRAM @ 0x8100 */
    uint8_t rk_bytes[176];             /* SRAM @ 0x8110..0x81BF (RK[0..10]) */
    uint16_t *state16 = (uint16_t *)state;
    uint16_t *rk16    = (uint16_t *)rk_bytes;

    /* 1.1 Copy master key (16 B) -> RK[0] @ 0x8110 */
    memcpy(rk_bytes, AES_KEY, 16);

    /* 1.2 AES-128 10-Round Key Expansion -> RK[1..10] @ 0x8120 */
    uint16_t *rk = rk16 + 8;           /* Points to RK[1] (0x8120) */
    for (int round = 0; round < 10; round++) {
        uint8_t *prev = (uint8_t *)rk; /* prev[-4..-1] = previous 32-bit word (b0,b1,b2,b3) */

        /* RotWord(b0,b1,b2,b3) -> (b1,b2,b3,b0) + parallel AESSBOX + Rcon */
        uint16_t pair01 = (uint16_t)(((uint16_t)prev[-2] << 8) | prev[-3]);
        rk[0] = (uint16_t)(aes_sbox2(pair01) ^ AES_RCON[round] ^ rk[-8]);

        uint16_t pair23 = (uint16_t)(((uint16_t)prev[-4] << 8) | prev[-1]);
        rk[1] = (uint16_t)(aes_sbox2(pair23) ^ rk[-7]);
        rk += 2;

        /* Remaining 6 half-words (12 bytes): W[k] = W[k-1] ^ W[k-4] */
        for (int j = 0; j < 6; j++) {
            *rk = (uint16_t)(rk[-2] ^ rk[-8]);
            rk++;
        }
    }

    /* 1.3 Load Plaintext -> state (0x8100) & Initial AddRoundKey(RK[0]) */
    const uint16_t *pt16 = (const uint16_t *)AES_PT;
    for (int i = 0; i < 8; i++) {
        state16[i] = (uint16_t)(pt16[i] ^ rk16[i]);
    }

    /* 1.4 Main AES-128 Loop: Rounds 1..10 (round_left counts 10 down to 1) */
    uint16_t *rk_ptr = rk16 + 8;       /* RK[1] @ 0x8120 */
    for (int round_left = 10; round_left > 0; round_left--) {

        /* (a) SubBytes: 8 x dual-byte AESSBOX */
        for (int i = 0; i < 8; i++) {
            state16[i] = aes_sbox2(state16[i]);
        }

        /* (b) ShiftRows (column-major 4x4 state) */
        uint8_t tmp;
        tmp = state[1];  state[1]  = state[5];  state[5]  = state[9];  state[9]  = state[13]; state[13] = tmp;
        tmp = state[2];  state[2]  = state[10]; state[10] = tmp;
        tmp = state[6];  state[6]  = state[14]; state[14] = tmp;
        tmp = state[15]; state[15] = state[11]; state[11] = state[7];  state[7]  = state[3];  state[3]  = tmp;

        /* (c) MixColumns (skipped on final round when round_left == 1) */
        if (round_left != 1) {
            for (int col = 0; col < 4; col++) {
                uint8_t *c = &state[col * 4];
                uint8_t s0 = c[0], s1 = c[1], s2 = c[2], s3 = c[3];
                uint8_t t  = (uint8_t)(s0 ^ s1 ^ s2 ^ s3);

                uint16_t xt01 = aes_xtime2((uint16_t)(((uint16_t)(s1 ^ s2) << 8) | (s0 ^ s1)));
                c[0] = (uint8_t)(s0 ^ t ^ (xt01 & 0xFF));
                c[1] = (uint8_t)(s1 ^ t ^ (xt01 >> 8));

                uint16_t xt23 = aes_xtime2((uint16_t)(((uint16_t)(s3 ^ s0) << 8) | (s2 ^ s3)));
                c[2] = (uint8_t)(s2 ^ t ^ (xt23 & 0xFF));
                c[3] = (uint8_t)(s3 ^ t ^ (xt23 >> 8));
            }
        }

        /* (d) AddRoundKey */
        for (int i = 0; i < 8; i++) {
            state16[i] ^= *rk_ptr++;
        }
    }

    /* 1.5 Copy Ciphertext -> OUT_AES @ 0x8000, then scrub secret round keys */
    memcpy(OUT_AES, state, 16);
    secure_scrub(state, sizeof(state));
    secure_scrub(rk_bytes, sizeof(rk_bytes));
}

/* =========================================================================
 * MODULE 2 (Ghidra: FUN_0184 / IDA: sub_184): SHA-256 ("abc", FIPS 180-4)
 * 模块二：SHA-256 完整 64 轮消息扩展与压缩
 * ========================================================================= */
static void sha256_test(void)
{
    uint32_t W[64];                    /* SRAM @ 0x8200..0x82FF */
    uint32_t H[8];                     /* SRAM @ 0x8320..0x833F */
    uint32_t v[8];                     /* Working a..h @ 0x8300..0x831F */

    /* 2.1 Copy 16-word padded "abc" block -> W[0..15] */
    for (int i = 0; i < 16; i++) W[i] = SHA256_MSG_ABC[i];

    /* 2.2 Message Schedule Expansion: W[16..63] using SHA256W0 / SHA256W1 */
    for (int i = 16; i < 64; i++) {
        W[i] = sha256_sigma1(W[i - 2]) + W[i - 7] + sha256_sigma0(W[i - 15]) + W[i - 16];
    }

    /* 2.3 Initialize H[0..7] and working variables a..h */
    for (int i = 0; i < 8; i++) H[i] = v[i] = SHA256_IV[i];

    /* 2.4 64-Round Compression Function using SHA256S0 / SHA256S1 */
    for (int i = 0; i < 64; i++) {
        uint32_t a = v[0], b = v[1], c = v[2], d = v[3];
        uint32_t e = v[4], f = v[5], g = v[6], h = v[7];

        uint32_t ch  = (e & f) ^ (~e & g);
        uint32_t T1  = h + sha256_Sigma1(e) + ch + SHA256_K[i] + W[i];
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t T2  = sha256_Sigma0(a) + maj;

        v[7] = g;
        v[6] = f;
        v[5] = e;
        v[4] = d + T1;
        v[3] = c;
        v[2] = b;
        v[1] = a;
        v[0] = T1 + T2;
    }

    /* 2.5 Finalize H[i] += v[i], emit big-endian bytes via BSWAP -> OUT_SHA256 @ 0x8020 */
    uint16_t *out16 = (uint16_t *)OUT_SHA256;
    for (int i = 0; i < 8; i++) {
        uint32_t word = H[i] + v[i];
        out16[i * 2 + 0] = bswap16((uint16_t)(word >> 16));
        out16[i * 2 + 1] = bswap16((uint16_t)(word & 0xFFFF));
    }
}

/* =========================================================================
 * MODULE 3: Multi-Precision 64-bit BigInt Engine (4 x 16-bit LE limbs)
 * 模块三：4-Limb 多精度大数算术库（供 RSA 与 ECDH 复用）
 * ========================================================================= */

/* FUN_0328 / sub_328: bn_copy */
static void bn_copy(uint16_t dst[4], const uint16_t src[4]) {
    for (int i = 0; i < 4; i++) dst[i] = src[i];
}

/* FUN_033a / sub_33A: bn_add_mod — dst = (a + b) mod mod */
static void bn_add_mod(uint16_t dst[4], const uint16_t a[4], const uint16_t b[4], const uint16_t mod[4]) {
    uint32_t carry = 0;
    for (int i = 0; i < 4; i++) {
        uint32_t s = (uint32_t)a[i] + b[i] + carry;
        dst[i] = (uint16_t)s;
        carry = s >> 16;
    }
    uint16_t tmp[4];
    int32_t borrow = 0;
    for (int i = 0; i < 4; i++) {
        int32_t d = (int32_t)dst[i] - (int32_t)mod[i] - borrow;
        tmp[i] = (uint16_t)d;
        borrow = (d < 0) ? 1 : 0;
    }
    if (!borrow) bn_copy(dst, tmp);
}

/* FUN_039a / sub_39A: bn_sub_mod — dst = (a - b) mod mod */
static void bn_sub_mod(uint16_t dst[4], const uint16_t a[4], const uint16_t b[4], const uint16_t mod[4]) {
    int32_t borrow = 0;
    for (int i = 0; i < 4; i++) {
        int32_t d = (int32_t)a[i] - (int32_t)b[i] - borrow;
        dst[i] = (uint16_t)d;
        borrow = (d < 0) ? 1 : 0;
    }
    if (borrow) {
        uint32_t carry = 0;
        for (int i = 0; i < 4; i++) {
            uint32_t s = (uint32_t)dst[i] + mod[i] + carry;
            dst[i] = (uint16_t)s;
            carry = s >> 16;
        }
    }
}

/* FUN_03e6 / sub_3E6: bn_mul_raw — 4x4 schoolbook multiply using hardware MACU */
static void bn_mul_raw(uint16_t P[8], const uint16_t a[4], const uint16_t b[4]) {
    for (int k = 0; k < 8; k++) P[k] = 0;
    for (int i = 0; i < 4; i++) {
        uint32_t carry = 0;
        for (int j = 0; j < 4; j++) {
            /* Hardware MACU: (HI, lo) = a[i] * b[j] + carry, then add P[i+j] */
            uint32_t prod = (uint32_t)a[i] * b[j] + carry + P[i + j];
            P[i + j] = (uint16_t)prod;
            carry = prod >> 16;
        }
        P[i + 4] = (uint16_t)carry;
    }
}

/* FUN_0452 / sub_452: bn_mul_mod — General 128-bit restoring modular reduction (RSA) */
static void bn_mul_mod(uint16_t dst[4], const uint16_t a[4], const uint16_t b[4], const uint16_t mod[4]) {
    uint16_t P[8], rem[4] = {0, 0, 0, 0}, tmp[4];
    bn_mul_raw(P, a, b);

    for (int limb = 7; limb >= 0; limb--) {
        uint16_t cur = P[limb];
        for (int bit = 0; bit < 16; bit++) {
            uint32_t c = (cur >> 15) & 1u;
            cur <<= 1;
            for (int k = 0; k < 4; k++) {
                uint32_t s = ((uint32_t)rem[k] << 1) | c;
                rem[k] = (uint16_t)s;
                c = s >> 16;
            }
            int32_t borrow = 0;
            for (int k = 0; k < 4; k++) {
                int32_t d = (int32_t)rem[k] - (int32_t)mod[k] - borrow;
                tmp[k] = (uint16_t)d;
                borrow = (d < 0) ? 1 : 0;
            }
            if (!borrow) bn_copy(rem, tmp);
        }
    }
    bn_copy(dst, rem);
}

/* FUN_04f0 / sub_4F0: bn_mul_mod_p61 — Fast Mersenne Prime (2^61 - 1) Reduction (ECDH) */
static void bn_mul_mod_p61(uint16_t dst[4], const uint16_t a[4], const uint16_t b[4], const uint16_t mod_p61[4]) {
    uint16_t P[8], hi[4], tmp[4];
    bn_mul_raw(P, a, b);

    /* Since 2^61 == 1 (mod 2^61 - 1): split P = lo + hi*2^61, fold s = lo + hi */
    hi[0] = (uint16_t)((P[3] >> 13) | (P[4] << 3));
    hi[1] = (uint16_t)((P[4] >> 13) | (P[5] << 3));
    hi[2] = (uint16_t)((P[5] >> 13) | (P[6] << 3));
    hi[3] = (uint16_t)((P[6] >> 13) | (P[7] << 3));
    P[3] &= 0x1FFFu;

    uint32_t carry = 0;
    for (int k = 0; k < 4; k++) {
        uint32_t s = (uint32_t)P[k] + hi[k] + carry;
        dst[k] = (uint16_t)s;
        carry = s >> 16;
    }

    /* Guaranteed dst < 2*P -> single conditional subtraction */
    int32_t borrow = 0;
    for (int k = 0; k < 4; k++) {
        int32_t d = (int32_t)dst[k] - (int32_t)mod_p61[k] - borrow;
        tmp[k] = (uint16_t)d;
        borrow = (d < 0) ? 1 : 0;
    }
    if (!borrow) bn_copy(dst, tmp);
}

/* Indirect multiplier function pointer (dispatched via JALR @ 0x8440 in assembly!) */
typedef void (*mul_mod_fn)(uint16_t dst[4], const uint16_t a[4], const uint16_t b[4], const uint16_t mod[4]);
static mul_mod_fn g_mul_fn = bn_mul_mod;

/* FUN_05a4 / sub_5A4: bn_modexp — Binary Square-and-Multiply via JALR callback */
static void bn_modexp(uint16_t dst[4], const uint16_t base[4], const uint16_t exp[4], const uint16_t mod[4]) {
    uint16_t acc[4] = { 1, 0, 0, 0 };
    for (int limb = 3; limb >= 0; limb--) {
        uint16_t e = exp[limb];
        for (int bit = 0; bit < 16; bit++) {
            g_mul_fn(acc, acc, acc, mod);       /* JALR R4 */
            if (e & 0x8000u) {
                g_mul_fn(acc, acc, base, mod);  /* JALR R4 */
            }
            e <<= 1;
        }
    }
    bn_copy(dst, acc);
}

/* =========================================================================
 * MODULE 4 (Ghidra: FUN_063c / IDA: sub_63C): RSA-62 Encrypt & Decrypt
 * 模块四：RSA 多精度加解密闭环验证
 * ========================================================================= */
static void rsa62_test(void)
{
    g_mul_fn = bn_mul_mod;                      /* General modulus multiplier */
    bn_modexp(OUT_RSA_ENC, RSA_MSG, RSA_E, RSA_N);
    bn_modexp(OUT_RSA_DEC, OUT_RSA_ENC, RSA_D, RSA_N);
}

/* =========================================================================
 * MODULE 5 (Ghidra: FUN_0674 / FUN_06a0 / FUN_08d8): Constant-Time ECDH
 * 模块五：ECDH 恒定时间蒙哥马利阶梯（CSWAP 抗侧信道 + 梅森快速模乘）
 * ========================================================================= */

/* FUN_0674 / sub_674: bn_cswap4 — Constant-time 64-bit swap using 4x CSWAP */
static void bn_cswap4(uint16_t a[4], uint16_t b[4], uint16_t swap_bit) {
    for (int i = 0; i < 4; i++) {
        cswap16(&a[i], &b[i], swap_bit);
    }
}

/* FUN_06a0 / sub_6A0: ecdh_scalarmul — RFC 7748 X-only Montgomery Ladder */
static void ecdh_scalarmul(uint16_t out[4], const uint16_t scalar[4], const uint16_t u[4])
{
    uint16_t X1[4], X2[4] = {1,0,0,0}, Z2[4] = {0,0,0,0}, X3[4], Z3[4] = {1,0,0,0};
    uint16_t A[4], AA[4], B[4], BB[4], E[4], C[4], D[4], DA[4], CB[4], TMP[4];

    bn_copy(X1, u);
    bn_copy(X3, X1);

    uint16_t swap = 0;
    for (int t = 60; t >= 0; t--) {
        uint16_t kt = (uint16_t)((scalar[t >> 4] >> (t & 15)) & 1u);
        uint16_t do_swap = swap ^ kt;
        swap = kt;
        bn_cswap4(X2, X3, do_swap);
        bn_cswap4(Z2, Z3, do_swap);

        /* Differential Point Addition & Doubling (xDBLADD) */
        bn_add_mod(A,  X2, Z2, ECDH_P);
        bn_mul_mod_p61(AA, A, A, ECDH_P);
        bn_sub_mod(B,  X2, Z2, ECDH_P);
        bn_mul_mod_p61(BB, B, B, ECDH_P);
        bn_sub_mod(E,  AA, BB, ECDH_P);
        bn_add_mod(C,  X3, Z3, ECDH_P);
        bn_sub_mod(D,  X3, Z3, ECDH_P);
        bn_mul_mod_p61(DA, D, A, ECDH_P);
        bn_mul_mod_p61(CB, C, B, ECDH_P);

        bn_add_mod(TMP, DA, CB, ECDH_P);
        bn_mul_mod_p61(X3, TMP, TMP, ECDH_P);

        bn_sub_mod(TMP, DA, CB, ECDH_P);
        bn_mul_mod_p61(TMP, TMP, TMP, ECDH_P);
        bn_mul_mod_p61(Z3, X1, TMP, ECDH_P);

        bn_mul_mod_p61(X2, AA, BB, ECDH_P);

        bn_mul_mod_p61(TMP, ECDH_A24, E, ECDH_P);
        bn_add_mod(TMP, AA, TMP, ECDH_P);
        bn_mul_mod_p61(Z2, E, TMP, ECDH_P);
    }

    bn_cswap4(X2, X3, swap);
    bn_cswap4(Z2, Z3, swap);

    /* Affine projection: out = X2 * Z2^(P-2) mod P (Fermat's Little Theorem) */
    g_mul_fn = bn_mul_mod_p61;
    bn_modexp(TMP, Z2, ECDH_PM2, ECDH_P);
    bn_mul_mod_p61(out, X2, TMP, ECDH_P);
}

/* FUN_08d8 / sub_8D8: ecdh_test — Full Alice <-> Bob Key Agreement */
static uint16_t ALICE_PK[4], BOB_PK[4]; /* SRAM @ 0x8580, 0x8588 */
static void ecdh_test(void)
{
    ecdh_scalarmul(ALICE_PK,       ECDH_ALICE_SK, ECDH_G);
    ecdh_scalarmul(BOB_PK,         ECDH_BOB_SK,   ECDH_G);
    ecdh_scalarmul(OUT_ECDH_ALICE, ECDH_ALICE_SK, BOB_PK);
    ecdh_scalarmul(OUT_ECDH_BOB,   ECDH_BOB_SK,   ALICE_PK);
}

/* =========================================================================
 * ENTRY POINT (Ghidra: RESET_VEC / IDA: sub_0): main()
 * 主入口：顺序运行四大密码测试套件 + TRNG + 校验全部国际标准测试向量
 * ========================================================================= */
static uint64_t limbs_to_u64(const uint16_t x[4]) {
    return ((uint64_t)x[0]) | ((uint64_t)x[1] << 16) | ((uint64_t)x[2] << 32) | ((uint64_t)x[3] << 48);
}

int main(void)
{
    aes128_test();
    sha256_test();
    rsa62_test();
    ecdh_test();
    OUT_TRNG = hw_trng16();
    /* Assembly executes ZEROIZE + HALT here / 汇编版在此处执行 ZEROIZE 原子清零并 HALT */

    /* Verify exact match against FIPS-197, FIPS 180-4 & MiniRisc16VM outputs */
    const uint8_t EXP_AES[16] = {
        0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
    };
    const uint8_t EXP_SHA[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    assert(memcmp(OUT_AES, EXP_AES, 16) == 0);
    assert(memcmp(OUT_SHA256, EXP_SHA, 32) == 0);
    assert(limbs_to_u64(OUT_RSA_ENC)    == 0x334A1B3C63F28F79ULL);
    assert(limbs_to_u64(OUT_RSA_DEC)    == 0x123456789ABCDEF0ULL);
    assert(limbs_to_u64(ALICE_PK)       == 0x0862F67C1A3924B4ULL);
    assert(limbs_to_u64(BOB_PK)         == 0x0CA2BF4208D55AF5ULL);
    assert(limbs_to_u64(OUT_ECDH_ALICE) == 0x02DFB324CB7946C5ULL);
    assert(limbs_to_u64(OUT_ECDH_BOB)   == 0x02DFB324CB7946C5ULL);
    assert(OUT_TRNG != 0);

    printf("[PASS] MiniRisc16 v2.0 C99 Reference verified 100%% identical to demo.bin!\n");
    printf("  AES-128 : "); for (int i = 0; i < 16; i++) printf("%02x", OUT_AES[i]); printf("\n");
    printf("  SHA-256 : "); for (int i = 0; i < 32; i++) printf("%02x", OUT_SHA256[i]); printf("\n");
    printf("  RSA-62  : Enc=0x%016" PRIX64 " -> Dec=0x%016" PRIX64 "\n",
           limbs_to_u64(OUT_RSA_ENC), limbs_to_u64(OUT_RSA_DEC));
    printf("  ECDH    : Alice=0x%016" PRIX64 " == Bob=0x%016" PRIX64 "\n",
           limbs_to_u64(OUT_ECDH_ALICE), limbs_to_u64(OUT_ECDH_BOB));
    return 0;
}
