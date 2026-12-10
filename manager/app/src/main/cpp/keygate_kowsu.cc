#include "keygate_kowsu.h"
#include "keygate_kowsu_flavors.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <unistd.h>

namespace {

static bool g_unlocked = false;
static int64_t g_expiry = 0;

// ---------------------------------------------------------------------------
// Minimal SHA-256 (for HWID derivation)
// ---------------------------------------------------------------------------
struct Sha256Ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

static void sha256_transform(Sha256Ctx *ctx, const uint8_t data[64]) {
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };
    uint32_t m[64];
    for (int i = 0, j = 0; i < 16; ++i, j += 4) {
        m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16) |
               ((uint32_t)data[j + 2] << 8) | ((uint32_t)data[j + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k[i] + m[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(Sha256Ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

static void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(Sha256Ctx *ctx, uint8_t hash[32]) {
    size_t i = ctx->datalen;
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    ctx->bitlen += ctx->datalen * 8;
    ctx->data[63] = (uint8_t)(ctx->bitlen);
    ctx->data[62] = (uint8_t)(ctx->bitlen >> 8);
    ctx->data[61] = (uint8_t)(ctx->bitlen >> 16);
    ctx->data[60] = (uint8_t)(ctx->bitlen >> 24);
    ctx->data[59] = (uint8_t)(ctx->bitlen >> 32);
    ctx->data[58] = (uint8_t)(ctx->bitlen >> 40);
    ctx->data[57] = (uint8_t)(ctx->bitlen >> 48);
    ctx->data[56] = (uint8_t)(ctx->bitlen >> 56);
    sha256_transform(ctx, ctx->data);
    for (int j = 0; j < 8; ++j) {
        hash[j * 4 + 0] = (uint8_t)((ctx->state[j] >> 24) & 0xff);
        hash[j * 4 + 1] = (uint8_t)((ctx->state[j] >> 16) & 0xff);
        hash[j * 4 + 2] = (uint8_t)((ctx->state[j] >> 8) & 0xff);
        hash[j * 4 + 3] = (uint8_t)(ctx->state[j] & 0xff);
    }
}

// ---------------------------------------------------------------------------
// TweetNaCl-derived Ed25519 Verification + SHA-512 (zero external dependencies)
// ---------------------------------------------------------------------------
typedef int64_t gf[16];

static uint64_t dl64(const uint8_t *x) {
    uint64_t u = 0;
    for (int i = 0; i < 8; ++i) u = (u << 8) | x[i];
    return u;
}

static void ts64(uint8_t *x, uint64_t u) {
    for (int i = 7; i >= 0; --i) {
        x[i] = (uint8_t)(u & 0xff);
        u >>= 8;
    }
}

static inline uint64_t rotr64(uint64_t x, int c) {
    return (x >> c) | (x << (64 - c));
}

static void crypto_hashblocks_sha512(uint8_t *state, const uint8_t *m, size_t n) {
    static const uint64_t K[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
    };
    uint64_t z[8], a[8], w[16];
    for (int i = 0; i < 8; ++i) z[i] = dl64(state + 8 * i);
    while (n >= 128) {
        for (int i = 0; i < 8; ++i) a[i] = z[i];
        for (int i = 0; i < 80; ++i) {
            if (i < 16) {
                w[i] = dl64(m + 8 * i);
            } else {
                uint64_t s0 = rotr64(w[(i - 15) & 15], 1) ^ rotr64(w[(i - 15) & 15], 8) ^ (w[(i - 15) & 15] >> 7);
                uint64_t s1 = rotr64(w[(i - 2) & 15], 19) ^ rotr64(w[(i - 2) & 15], 61) ^ (w[(i - 2) & 15] >> 6);
                w[i & 15] = w[(i - 16) & 15] + s0 + w[(i - 7) & 15] + s1;
            }
            uint64_t S1 = rotr64(a[4], 14) ^ rotr64(a[4], 18) ^ rotr64(a[4], 41);
            uint64_t ch = (a[4] & a[5]) ^ ((~a[4]) & a[6]);
            uint64_t t1 = a[7] + S1 + ch + K[i] + w[i & 15];
            uint64_t S0 = rotr64(a[0], 28) ^ rotr64(a[0], 34) ^ rotr64(a[0], 39);
            uint64_t maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            uint64_t t2 = S0 + maj;
            a[7] = a[6]; a[6] = a[5]; a[5] = a[4]; a[4] = a[3] + t1;
            a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = t1 + t2;
        }
        for (int i = 0; i < 8; ++i) z[i] += a[i];
        m += 128;
        n -= 128;
    }
    for (int i = 0; i < 8; ++i) ts64(state + 8 * i, z[i]);
}

static void sha512_hash(uint8_t out[64], const uint8_t *m, size_t n) {
    static const uint8_t iv[64] = {
        0x6a,0x09,0xe6,0x67,0xf3,0xbc,0xc9,0x08, 0xbb,0x67,0xae,0x85,0x84,0xca,0xa7,0x3b,
        0x3c,0x6e,0xf3,0x72,0xfe,0x94,0xf8,0x2b, 0xa5,0x4f,0xf5,0x3a,0x5f,0x1d,0x36,0xf1,
        0x51,0x0e,0x52,0x7f,0xad,0xe6,0x82,0xd1, 0x9b,0x05,0x68,0x8c,0x2b,0x3e,0x6c,0x1f,
        0x1f,0x83,0xd9,0xab,0xfb,0x41,0xbd,0x6b, 0x5b,0xe0,0xcd,0x19,0x13,0x7e,0x21,0x79
    };
    uint8_t h[64];
    memcpy(h, iv, 64);
    size_t orig_n = n;
    size_t full = (n / 128) * 128;
    if (full > 0) {
        crypto_hashblocks_sha512(h, m, full);
        m += full;
        n -= full;
    }
    uint8_t x[256];
    memset(x, 0, sizeof(x));
    if (n > 0) memcpy(x, m, n);
    x[n] = 0x80;
    size_t total = (n < 112) ? 128 : 256;
    uint64_t bits = (uint64_t)orig_n * 8ULL;
    x[total - 8] = (uint8_t)(bits >> 56);
    x[total - 7] = (uint8_t)(bits >> 48);
    x[total - 6] = (uint8_t)(bits >> 40);
    x[total - 5] = (uint8_t)(bits >> 32);
    x[total - 4] = (uint8_t)(bits >> 24);
    x[total - 3] = (uint8_t)(bits >> 16);
    x[total - 2] = (uint8_t)(bits >> 8);
    x[total - 1] = (uint8_t)(bits);
    crypto_hashblocks_sha512(h, x, total);
    memcpy(out, h, 64);
}

static int crypto_verify_32(const uint8_t *x, const uint8_t *y) {
    uint32_t d = 0;
    for (int i = 0; i < 32; ++i) d |= x[i] ^ y[i];
    return (1 & ((d - 1) >> 8)) - 1;
}

static void set25519(gf r, const gf a) {
    for (int i = 0; i < 16; ++i) r[i] = a[i];
}

static void car25519(gf o) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

static void sel25519(gf p, gf q, int b) {
    int64_t c = ~(b - 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t *o, const gf n) {
    gf m, t;
    for (int i = 0; i < 16; ++i) t[i] = n[i];
    car25519(t); car25519(t); car25519(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static int neq25519(const gf a, const gf b) {
    uint8_t c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    return crypto_verify_32(c, d);
}

static uint8_t par25519(const gf a) {
    uint8_t d[32];
    pack25519(d, a);
    return d[0] & 1;
}

static void unpack25519(gf o, const uint8_t *n) {
    for (int i = 0; i < 16; ++i) o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void A(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

static void Z(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

static void M(gf o, const gf a, const gf b) {
    int64_t t[31] = {0};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) t[i + j] += a[i] * b[j];
    }
    for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void S(gf o, const gf a) {
    M(o, a, a);
}

static void inv25519(gf o, const gf i) {
    gf c;
    for (int a = 0; a < 16; ++a) c[a] = i[a];
    for (int a = 253; a >= 0; --a) {
        S(c, c);
        if (a != 2 && a != 4) M(c, c, i);
    }
    for (int a = 0; a < 16; ++a) o[a] = c[a];
}

static void pow2523(gf o, const gf i) {
    gf c;
    for (int a = 0; a < 16; ++a) c[a] = i[a];
    for (int a = 250; a >= 0; --a) {
        S(c, c);
        if (a != 1) M(c, c, i);
    }
    for (int a = 0; a < 16; ++a) o[a] = c[a];
}

static const gf gf0 = {0};
static const gf gf1 = {1};
static const gf D = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                     0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203};
static const gf D2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                      0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406};
static const gf X = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                     0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169};
static const gf Y = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                     0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666};
static const gf I = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
                     0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};

static void add_pt(gf p[4], gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    Z(a, p[1], p[0]);
    Z(t, q[1], q[0]);
    M(a, a, t);
    A(b, p[0], p[1]);
    A(t, q[0], q[1]);
    M(b, b, t);
    M(c, p[3], q[3]);
    M(c, c, D2);
    M(d, p[2], q[2]);
    A(d, d, d);
    Z(e, b, a);
    Z(f, d, c);
    A(g, d, c);
    A(h, b, a);
    M(p[0], e, f);
    M(p[1], h, g);
    M(p[2], g, f);
    M(p[3], e, h);
}

static void cswap_pt(gf p[4], gf q[4], uint8_t b) {
    for (int i = 0; i < 4; ++i) sel25519(p[i], q[i], b);
}

static void pack_pt(uint8_t *r, gf p[4]) {
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    M(tx, p[0], zi);
    M(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= par25519(tx) << 7;
}

static void scalarmult_pt(gf p[4], gf q[4], const uint8_t *s) {
    set25519(p[0], gf0);
    set25519(p[1], gf1);
    set25519(p[2], gf1);
    set25519(p[3], gf0);
    for (int i = 255; i >= 0; --i) {
        uint8_t b = (s[i / 8] >> (i & 7)) & 1;
        cswap_pt(p, q, b);
        add_pt(q, p);
        add_pt(p, p);
        cswap_pt(p, q, b);
    }
}

static void scalarbase_pt(gf p[4], const uint8_t *s) {
    gf q[4];
    set25519(q[0], X);
    set25519(q[1], Y);
    set25519(q[2], gf1);
    M(q[3], X, Y);
    scalarmult_pt(p, q, s);
}

static int unpackneg_pt(gf r[4], const uint8_t p[32]) {
    gf t, chk, num, den, den2, den4, den6;
    set25519(r[2], gf1);
    unpack25519(r[1], p);
    S(num, r[1]);
    M(den, num, D);
    Z(num, num, r[2]);
    A(den, r[2], den);
    S(den2, den);
    S(den4, den2);
    M(den6, den4, den2);
    M(t, den6, num);
    M(t, t, den);
    pow2523(t, t);
    M(t, t, num);
    M(t, t, den);
    M(t, t, den);
    M(r[0], t, den);
    S(chk, r[0]);
    M(chk, chk, den);
    if (neq25519(chk, num)) M(r[0], r[0], I);
    S(chk, r[0]);
    M(chk, chk, den);
    if (neq25519(chk, num)) return -1;
    if (par25519(r[0]) == (p[31] >> 7)) Z(r[0], gf0, r[0]);
    M(r[3], r[0], r[1]);
    return 0;
}

static void modL(uint8_t *r, int64_t x[64]) {
    static const uint64_t L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10
    };
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        int j;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * (int64_t)L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[j] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * (int64_t)L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j) x[j] -= carry * (int64_t)L[j];
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static void reduce(uint8_t *r) {
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = (uint64_t)r[i];
    for (int i = 0; i < 64; ++i) r[i] = 0;
    modL(r, x);
}

static bool ed25519_verify(const uint8_t *msg, size_t msg_len, const uint8_t sig[64], const uint8_t pk[32]) {
    if (msg_len > 256) return false;
    gf p[4], q[4];
    if (unpackneg_pt(q, pk)) return false;

    uint8_t buf[512];
    memcpy(buf, sig, 32);
    memcpy(buf + 32, pk, 32);
    memcpy(buf + 64, msg, msg_len);

    uint8_t h[64];
    sha512_hash(h, buf, 64 + msg_len);
    reduce(h);

    scalarmult_pt(p, q, h);
    scalarbase_pt(q, sig + 32);
    add_pt(p, q);

    uint8_t t[32];
    pack_pt(t, p);
    return crypto_verify_32(sig, t) == 0;
}

// ---------------------------------------------------------------------------
// Base64URL decoder
// ---------------------------------------------------------------------------
static int b64url_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

static int b64url_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap) {
    uint32_t acc = 0;
    int bits = 0;
    size_t out_len = 0;
    for (size_t i = 0; i < in_len; ++i) {
        char c = in[i];
        if (c == '=') break;
        int v = b64url_val(c);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (out_len >= out_cap) return -1;
            out[out_len++] = (uint8_t)((acc >> bits) & 0xff);
        }
    }
    return (int)out_len;
}

static void get_public_key(uint8_t out_pk[32]) {
    for (int i = 0; i < 32; ++i) {
        out_pk[i] = kPubXored[i] ^ kPubMask[i];
    }
}

static int verify_token_internal(const char *android_id, const char *key_str, int64_t *out_expiry) {
    if (!key_str) return KEYGATE_ERR_INVALID_FORMAT;

    // Trim leading whitespace
    while (*key_str == ' ' || *key_str == '\n' || *key_str == '\r' || *key_str == '\t') {
        ++key_str;
    }

    const char *prefix = "KOWSUTY1.";
    if (strncmp(key_str, prefix, 9) != 0) {
        return KEYGATE_ERR_INVALID_FORMAT;
    }
    const char *p1 = key_str + 9;
    const char *dot = strchr(p1, '.');
    if (!dot || dot == p1) return KEYGATE_ERR_INVALID_FORMAT;
    size_t p1_len = (size_t)(dot - p1);

    const char *p2 = dot + 1;
    size_t p2_len = strlen(p2);
    while (p2_len > 0 && (p2[p2_len - 1] == ' ' || p2[p2_len - 1] == '\n' ||
                          p2[p2_len - 1] == '\r' || p2[p2_len - 1] == '\t')) {
        --p2_len;
    }
    if (p1_len > 256 || p2_len < 80 || p2_len > 128) return KEYGATE_ERR_INVALID_FORMAT;

    uint8_t payload[256];
    int payload_len = b64url_decode(p1, p1_len, payload, sizeof(payload) - 1);
    if (payload_len <= 0 || payload_len >= (int)sizeof(payload)) return KEYGATE_ERR_INVALID_FORMAT;
    payload[payload_len] = '\0';

    uint8_t sig[80];
    int sig_len = b64url_decode(p2, p2_len, sig, sizeof(sig));
    if (sig_len != 64) return KEYGATE_ERR_INVALID_FORMAT;

    uint8_t pk[32];
    get_public_key(pk);
    if (!ed25519_verify(payload, (size_t)payload_len, sig, pk)) {
        return KEYGATE_ERR_BAD_SIGNATURE;
    }

    // Parse payload: v2|<APP_ID>|<HWID>|<EXPIRY>|<NONCE>
    char copy[256];
    memcpy(copy, payload, (size_t)payload_len + 1);
    char *s_app = strchr(copy, '|');
    if (!s_app) return KEYGATE_ERR_INVALID_FORMAT;
    *s_app++ = '\0';
    if (strcmp(copy, "v1") != 0) return KEYGATE_ERR_INVALID_FORMAT;

    char *s_hwid = strchr(s_app, '|');
    if (!s_hwid) return KEYGATE_ERR_INVALID_FORMAT;
    *s_hwid++ = '\0';
    if (strcmp(s_app, kExpectedAppId) != 0) {
        return KEYGATE_ERR_APP_MISMATCH;
    }

    char *s_exp = strchr(s_hwid, '|');
    if (!s_exp) return KEYGATE_ERR_INVALID_FORMAT;
    *s_exp++ = '\0';

    char *s_nonce = strchr(s_exp, '|');
    if (!s_nonce) return KEYGATE_ERR_INVALID_FORMAT;
    *s_nonce++ = '\0';

    char local_hwid[32];
    keygate_compute_hwid(android_id, local_hwid, sizeof(local_hwid));
    if (strcmp(s_hwid, local_hwid) != 0) {
        return KEYGATE_ERR_HWID_MISMATCH;
    }

    char *endptr = nullptr;
    int64_t expiry = strtoll(s_exp, &endptr, 10);
    if (endptr == s_exp || *endptr != '\0' || expiry < 0) {
        return KEYGATE_ERR_INVALID_FORMAT;
    }
    if (expiry > 0) {
        int64_t now = (int64_t)time(nullptr);
        if (now > expiry) {
            return KEYGATE_ERR_EXPIRED;
        }
    }

    if (out_expiry) *out_expiry = expiry;
    return KEYGATE_OK;
}

static void build_license_path(const char *files_dir, char *out, size_t out_cap) {
    snprintf(out, out_cap, "%s/.kowsu_ty_license", files_dir ? files_dir : "");
}

}  // namespace

void keygate_compute_hwid(const char *android_id, char *out_hwid, int out_len) {
    if (!out_hwid || out_len < 24) return;
    Sha256Ctx ctx;
    sha256_init(&ctx);

    const char *salt = "KOWSU_TY_HWID_V1:";
    sha256_update(&ctx, (const uint8_t *)salt, strlen(salt));

    if (android_id && android_id[0]) {
        sha256_update(&ctx, (const uint8_t *)android_id, strlen(android_id));
    }

    const char *props[] = {
        "ro.product.board",
        "ro.hardware",
        "ro.product.device",
        "ro.product.manufacturer",
        "ro.product.model",
        "ro.bootloader",
    };
    char prop_val[PROP_VALUE_MAX];
    for (const char *prop : props) {
        memset(prop_val, 0, sizeof(prop_val));
        int len = __system_property_get(prop, prop_val);
        sha256_update(&ctx, (const uint8_t *)"|", 1);
        if (len > 0) {
            sha256_update(&ctx, (const uint8_t *)prop_val, (size_t)len);
        }
    }

    uint8_t digest[32];
    sha256_final(&ctx, digest);

    static const char hex[] = "0123456789ABCDEF";
    char raw[17];
    for (int i = 0; i < 8; ++i) {
        raw[i * 2 + 0] = hex[(digest[i] >> 4) & 0x0f];
        raw[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    raw[16] = '\0';

    snprintf(out_hwid, (size_t)out_len, "KTY-%.4s-%.4s-%.4s-%.4s",
             raw, raw + 4, raw + 8, raw + 12);
}

int keygate_init(const char *files_dir, const char *android_id) {
    g_unlocked = false;
    g_expiry = 0;
    if (!files_dir || !files_dir[0]) return KEYGATE_ERR_STORAGE;

    char path[512];
    build_license_path(files_dir, path, sizeof(path));
    FILE *f = fopen(path, "rb");
    if (!f) return KEYGATE_ERR_INVALID_FORMAT;

    char buf[512];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';

    int64_t exp = 0;
    int rc = verify_token_internal(android_id, buf, &exp);
    if (rc == KEYGATE_OK) {
        g_unlocked = true;
        g_expiry = exp;
    }
    return rc;
}

int keygate_unlock(const char *files_dir, const char *android_id, const char *key_str) {
    int64_t exp = 0;
    int rc = verify_token_internal(android_id, key_str, &exp);
    if (rc != KEYGATE_OK) {
        return rc;
    }

    if (files_dir && files_dir[0]) {
        char path[512];
        build_license_path(files_dir, path, sizeof(path));
        FILE *f = fopen(path, "wb");
        if (!f) return KEYGATE_ERR_STORAGE;
        while (*key_str == ' ' || *key_str == '\n' || *key_str == '\r' || *key_str == '\t') {
            ++key_str;
        }
        size_t len = strlen(key_str);
        while (len > 0 && (key_str[len - 1] == ' ' || key_str[len - 1] == '\n' ||
                           key_str[len - 1] == '\r' || key_str[len - 1] == '\t')) {
            --len;
        }
        fwrite(key_str, 1, len, f);
        fclose(f);
        chmod(path, 0600);
    }

    g_unlocked = true;
    g_expiry = exp;
    return KEYGATE_OK;
}

bool keygate_is_unlocked() {
    if (!g_unlocked) return false;
    if (g_expiry > 0 && (int64_t)time(nullptr) > g_expiry) {
        g_unlocked = false;
        return false;
    }
    return true;
}

int64_t keygate_get_expiry() {
    return g_expiry;
}

void keygate_clear(const char *files_dir) {
    g_unlocked = false;
    g_expiry = 0;
    if (files_dir && files_dir[0]) {
        char path[512];
        build_license_path(files_dir, path, sizeof(path));
        unlink(path);
    }
}
