/* Tess Freestanding / Libc-Optional Native Runtime (`TESS_RT_NO_LIBC`)
 *
 * Included/compiled only when `TESS_RT_NO_LIBC` is defined:
 *   - Freestanding memory/string primitives & 128-bit compiler builtins
 *   - Freestanding IEEE-754 f32/f64 math library (zero `libm`)
 *   - Linux (`x86_64` & `aarch64`) direct-syscall OS layer (`-nostdlib -static`)
 *   - Windows (`x86_64`) pure-Win32 `kernel32.dll`-only OS layer (`-nostdlib -lkernel32`)
 */
#ifdef TESS_RT_NO_LIBC

#ifndef TESS_RT_H
#include "tess_rt.h"
#endif

/* =========================================================================
 * Freestanding Memory & String Primitives
 * ========================================================================= */

#if defined(__GNUC__) || defined(__clang__)
typedef uint64_t __attribute__((__may_alias__)) tess_alias_u64;
#endif

void* memcpy(void* dst, const void* src, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
#if defined(__GNUC__) || defined(__clang__)
    if (n >= 16u && (((uintptr_t)d ^ (uintptr_t)s) & 7u) == 0u) {
        while (((uintptr_t)d & 7u) != 0u) {
            *d++ = *s++;
            n--;
        }
        tess_alias_u64* dw = (tess_alias_u64*)d;
        const tess_alias_u64* sw = (const tess_alias_u64*)s;
        while (n >= 32u) {
            dw[0] = sw[0];
            dw[1] = sw[1];
            dw[2] = sw[2];
            dw[3] = sw[3];
            dw += 4;
            sw += 4;
            n -= 32u;
        }
        while (n >= 8u) {
            *dw++ = *sw++;
            n -= 8u;
        }
        d = (uint8_t*)dw;
        s = (const uint8_t*)sw;
    }
#endif
    while (n--) *d++ = *s++;
    return dst;
}

void* memmove(void* dst, const void* src, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    if (d == s || n == 0u) return dst;
    if (d < s) {
#if defined(__GNUC__) || defined(__clang__)
        if (n >= 16u && (((uintptr_t)d ^ (uintptr_t)s) & 7u) == 0u) {
            while (((uintptr_t)d & 7u) != 0u) {
                *d++ = *s++;
                n--;
            }
            tess_alias_u64* dw = (tess_alias_u64*)d;
            const tess_alias_u64* sw = (const tess_alias_u64*)s;
            while (n >= 8u) {
                *dw++ = *sw++;
                n -= 8u;
            }
            d = (uint8_t*)dw;
            s = (const uint8_t*)sw;
        }
#endif
        while (n--) *d++ = *s++;
    } else {
        d += n;
        s += n;
#if defined(__GNUC__) || defined(__clang__)
        if (n >= 16u && (((uintptr_t)d ^ (uintptr_t)s) & 7u) == 0u) {
            while (((uintptr_t)d & 7u) != 0u) {
                *--d = *--s;
                n--;
            }
            tess_alias_u64* dw = (tess_alias_u64*)d;
            const tess_alias_u64* sw = (const tess_alias_u64*)s;
            while (n >= 8u) {
                *--dw = *--sw;
                n -= 8u;
            }
            d = (uint8_t*)dw;
            s = (const uint8_t*)sw;
        }
#endif
        while (n--) *--d = *--s;
    }
    return dst;
}

void* memset(void* dst, int c, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    uint8_t v = (uint8_t)c;
#if defined(__GNUC__) || defined(__clang__)
    if (n >= 16u) {
        while (((uintptr_t)d & 7u) != 0u) {
            *d++ = v;
            n--;
        }
        uint64_t w = (uint64_t)v * 0x0101010101010101ULL;
        tess_alias_u64* dw = (tess_alias_u64*)d;
        while (n >= 32u) {
            dw[0] = w;
            dw[1] = w;
            dw[2] = w;
            dw[3] = w;
            dw += 4;
            n -= 32u;
        }
        while (n >= 8u) {
            *dw++ = w;
            n -= 8u;
        }
        d = (uint8_t*)dw;
    }
#endif
    while (n--) *d++ = v;
    return dst;
}

int memcmp(const void* a, const void* b, size_t n) {
    const uint8_t* p = (const uint8_t*)a;
    const uint8_t* q = (const uint8_t*)b;
    for (size_t i = 0; i < n; i++) {
        if (p[i] != q[i]) return (int)p[i] - (int)q[i];
    }
    return 0;
}

void* memchr(const void* s, int c, size_t n) {
    const uint8_t* p = (const uint8_t*)s;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; i++) {
        if (p[i] == v) return (void*)(p + i);
    }
    return NULL;
}

size_t strlen(const char* s) {
    size_t n = 0u;
    if (!s) return 0u;
    while (s[n] != '\0') n++;
    return n;
}

int strcmp(const char* a, const char* b) {
    while (*a && (*a == *b)) {
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static TESS_UNUSED char* tess_nl_strchr(const char* s, int c) {
    char ch = (char)c;
    while (*s) {
        if (*s == ch) return (char*)s;
        s++;
    }
    return ch == '\0' ? (char*)s : NULL;
}

/* =========================================================================
 * Freestanding 128-bit & Bit Compiler Builtins (Zero libgcc / compiler-rt)
 * ========================================================================= */

int __popcountdi2(uint64_t x) {
    x -= (x >> 1) & 0x5555555555555555ULL;
    x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
    x = (x + (x >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
    return (int)((x * 0x0101010101010101ULL) >> 56);
}

int __popcountsi2(uint32_t x) {
    return __popcountdi2((uint64_t)x);
}

tess_u128 __udivmodti4(tess_u128 n, tess_u128 d, tess_u128* rem_out) {
    if (d == 0u) tess_trap();
    if (n < d) {
        if (rem_out) *rem_out = n;
        return 0u;
    }
    if (d == 1u) {
        if (rem_out) *rem_out = 0u;
        return n;
    }
    unsigned n_lz = (unsigned)tess_clz_u128(n, 128u);
    unsigned d_lz = (unsigned)tess_clz_u128(d, 128u);
    unsigned shift = d_lz - n_lz;
    tess_u128 q = 0u;
    tess_u128 r = n;
    tess_u128 ds = d << shift;
    for (unsigned i = 0u; i <= shift; i++) {
        q <<= 1;
        if (r >= ds) {
            r -= ds;
            q |= 1u;
        }
        ds >>= 1;
    }
    if (rem_out) *rem_out = r;
    return q;
}

tess_u128 __udivti3(tess_u128 n, tess_u128 d) {
    return __udivmodti4(n, d, NULL);
}

tess_u128 __umodti3(tess_u128 n, tess_u128 d) {
    tess_u128 r = 0u;
    (void)__udivmodti4(n, d, &r);
    return r;
}

tess_i128 __divti3(tess_i128 a, tess_i128 b) {
    int neg_a = a < 0;
    int neg_b = b < 0;
    tess_u128 ua = neg_a ? (tess_u128)0u - (tess_u128)a : (tess_u128)a;
    tess_u128 ub = neg_b ? (tess_u128)0u - (tess_u128)b : (tess_u128)b;
    tess_u128 uq = __udivmodti4(ua, ub, NULL);
    return (neg_a ^ neg_b) ? (tess_i128)((tess_u128)0u - uq) : (tess_i128)uq;
}

tess_i128 __modti3(tess_i128 a, tess_i128 b) {
    int neg_a = a < 0;
    int neg_b = b < 0;
    tess_u128 ua = neg_a ? (tess_u128)0u - (tess_u128)a : (tess_u128)a;
    tess_u128 ub = neg_b ? (tess_u128)0u - (tess_u128)b : (tess_u128)b;
    tess_u128 ur = 0u;
    (void)__udivmodti4(ua, ub, &ur);
    return neg_a ? (tess_i128)((tess_u128)0u - ur) : (tess_i128)ur;
}

double __floatuntidf(tess_u128 a) {
    if (a == 0u) return 0.0;
    unsigned lz = (unsigned)tess_clz_u128(a, 128u);
    unsigned exp = 127u - lz;
    uint64_t mant = 0u;
    if (exp <= 52u) {
        mant = (uint64_t)(a << (52u - exp));
    } else {
        unsigned sh = exp - 52u;
        uint64_t top = (uint64_t)(a >> sh);
        tess_u128 rem = a & (((tess_u128)1u << sh) - 1u);
        tess_u128 half = (tess_u128)1u << (sh - 1u);
        if (rem > half || (rem == half && (top & 1ULL))) top++;
        if (top >= (1ULL << 53)) {
            top >>= 1;
            exp++;
        }
        mant = top;
    }
    uint64_t bits = ((uint64_t)(exp + 1023u) << 52) | (mant & 0x000FFFFFFFFFFFFFULL);
    double out = 0.0;
    memcpy(&out, &bits, 8u);
    return out;
}

double __floattidf(tess_i128 a) {
    if (a == 0) return 0.0;
    if (a < 0) return -__floatuntidf((tess_u128)0u - (tess_u128)a);
    return __floatuntidf((tess_u128)a);
}

float __floatuntisf(tess_u128 a) {
    if (a == 0u) return 0.0f;
    unsigned lz = (unsigned)tess_clz_u128(a, 128u);
    unsigned exp = 127u - lz;
    uint32_t mant = 0u;
    if (exp <= 23u) {
        mant = (uint32_t)(a << (23u - exp));
    } else {
        unsigned sh = exp - 23u;
        uint32_t top = (uint32_t)(a >> sh);
        tess_u128 rem = a & (((tess_u128)1u << sh) - 1u);
        tess_u128 half = (tess_u128)1u << (sh - 1u);
        if (rem > half || (rem == half && (top & 1u))) top++;
        if (top >= (1u << 24)) {
            top >>= 1;
            exp++;
        }
        mant = top;
    }
    uint32_t bits = ((uint32_t)(exp + 127u) << 23) | (mant & 0x007FFFFFu);
    float out = 0.0f;
    memcpy(&out, &bits, 4u);
    return out;
}

float __floattisf(tess_i128 a) {
    if (a == 0) return 0.0f;
    if (a < 0) return -__floatuntisf((tess_u128)0u - (tess_u128)a);
    return __floatuntisf((tess_u128)a);
}

tess_u128 __fixunsdfti(double a) {
    uint64_t fb = 0u;
    memcpy(&fb, &a, 8u);
    if ((fb >> 63) != 0u) return 0u;
    int exp = (int)((fb >> 52) & 0x7FFu) - 1023;
    if (exp < 0) return 0u;
    if (exp >= 128) return ~(tess_u128)0u;
    uint64_t mant = (fb & 0x000FFFFFFFFFFFFFULL) | (1ULL << 52);
    return (exp >= 52) ? ((tess_u128)mant << (unsigned)(exp - 52)) : ((tess_u128)mant >> (unsigned)(52 - exp));
}

tess_i128 __fixdfti(double a) {
    uint64_t fb = 0u;
    memcpy(&fb, &a, 8u);
    int neg = (int)(fb >> 63);
    double ax = neg ? -a : a;
    tess_u128 mag = __fixunsdfti(ax);
    return neg ? (tess_i128)((tess_u128)0u - mag) : (tess_i128)mag;
}

tess_u128 __fixunssfti(float a) {
    return __fixunsdfti((double)a);
}

tess_i128 __fixsfti(float a) {
    return __fixdfti((double)a);
}

/* =========================================================================
 * Freestanding IEEE-754 f32 / f64 Math Library (Zero libm)
 * ========================================================================= */

static inline uint64_t tess_f64_bits(double x) {
    uint64_t u = 0u;
    memcpy(&u, &x, 8u);
    return u;
}

static inline double tess_f64_from_bits(uint64_t u) {
    double x = 0.0;
    memcpy(&x, &u, 8u);
    return x;
}

static inline uint32_t tess_f32_bits(float x) {
    uint32_t u = 0u;
    memcpy(&u, &x, 4u);
    return u;
}

static inline float tess_f32_from_bits(uint32_t u) {
    float x = 0.0f;
    memcpy(&x, &u, 4u);
    return x;
}

double fabs(double x) {
    return tess_f64_from_bits(tess_f64_bits(x) & 0x7FFFFFFFFFFFFFFFULL);
}

float fabsf(float x) {
    return tess_f32_from_bits(tess_f32_bits(x) & 0x7FFFFFFFu);
}

double trunc(double x) {
    uint64_t u = tess_f64_bits(x);
    int e = (int)((u >> 52) & 0x7FFu) - 1023;
    if (e >= 52) return x;
    if (e < 0) return tess_f64_from_bits(u & (1ULL << 63));
    uint64_t frac_mask = (1ULL << (52 - e)) - 1ULL;
    return tess_f64_from_bits(u & ~frac_mask);
}

float truncf(float x) {
    uint32_t u = tess_f32_bits(x);
    int e = (int)((u >> 23) & 0xFFu) - 127;
    if (e >= 23) return x;
    if (e < 0) return tess_f32_from_bits(u & (1u << 31));
    uint32_t frac_mask = (1u << (23 - e)) - 1u;
    return tess_f32_from_bits(u & ~frac_mask);
}

double floor(double x) {
    if (isnan(x) || isinf(x)) return x;
    double t = trunc(x);
    return (x < t) ? (t - 1.0) : t;
}

float floorf(float x) {
    if (isnan(x) || isinf(x)) return x;
    float t = truncf(x);
    return (x < t) ? (t - 1.0f) : t;
}

double ceil(double x) {
    if (isnan(x) || isinf(x)) return x;
    double t = trunc(x);
    return (x > t) ? (t + 1.0) : t;
}

float ceilf(float x) {
    if (isnan(x) || isinf(x)) return x;
    float t = truncf(x);
    return (x > t) ? (t + 1.0f) : t;
}

double round(double x) {
    if (isnan(x) || isinf(x)) return x;
    double t = trunc(x);
    double d = x - t;
    if (d >= 0.5) return t + 1.0;
    if (d <= -0.5) return t - 1.0;
    return t;
}

float roundf(float x) {
    if (isnan(x) || isinf(x)) return x;
    float t = truncf(x);
    float d = x - t;
    if (d >= 0.5f) return t + 1.0f;
    if (d <= -0.5f) return t - 1.0f;
    return t;
}

double fmin(double x, double y) {
    if (isnan(x)) return y;
    if (isnan(y)) return x;
    if (x == 0.0 && y == 0.0) return (tess_f64_bits(x) >> 63) ? x : y;
    return (x < y) ? x : y;
}

float fminf(float x, float y) {
    if (isnan(x)) return y;
    if (isnan(y)) return x;
    if (x == 0.0f && y == 0.0f) return (tess_f32_bits(x) >> 31) ? x : y;
    return (x < y) ? x : y;
}

double fmax(double x, double y) {
    if (isnan(x)) return y;
    if (isnan(y)) return x;
    if (x == 0.0 && y == 0.0) return (tess_f64_bits(x) >> 63) ? y : x;
    return (x > y) ? x : y;
}

float fmaxf(float x, float y) {
    if (isnan(x)) return y;
    if (isnan(y)) return x;
    if (x == 0.0f && y == 0.0f) return (tess_f32_bits(x) >> 31) ? y : x;
    return (x > y) ? x : y;
}

double sqrt(double x) {
#if defined(__x86_64__)
    double r;
    __asm__("sqrtsd %1, %0" : "=x"(r) : "x"(x));
    return r;
#elif defined(__aarch64__)
    double r;
    __asm__("fsqrt %d0, %d1" : "=w"(r) : "w"(x));
    return r;
#else
    if (isnan(x) || x == 0.0) return x;
    if (x < 0.0) return tess_f64_from_bits(0x7FF8000000000000ULL);
    if (isinf(x)) return x;
    uint64_t u = tess_f64_bits(x);
    uint64_t g = (u >> 1) + (0x3FF0000000000000ULL >> 1);
    double y = tess_f64_from_bits(g);
    for (int i = 0; i < 6; i++) y = 0.5 * (y + x / y);
    return y;
#endif
}

float sqrtf(float x) {
#if defined(__x86_64__)
    float r;
    __asm__("sqrtss %1, %0" : "=x"(r) : "x"(x));
    return r;
#elif defined(__aarch64__)
    float r;
    __asm__("fsqrt %s0, %s1" : "=w"(r) : "w"(x));
    return r;
#else
    return (float)sqrt((double)x);
#endif
}

double fmod(double x, double y) {
    uint64_t ux = tess_f64_bits(x);
    uint64_t uy = tess_f64_bits(y);
    uint64_t sx = ux & (1ULL << 63);
    int ex = (int)((ux >> 52) & 0x7FFu);
    int ey = (int)((uy >> 52) & 0x7FFu);
    ux &= 0x7FFFFFFFFFFFFFFFULL;
    uy &= 0x7FFFFFFFFFFFFFFFULL;
    if (uy == 0ULL || ex == 0x7FF || (ey == 0x7FF && (uy & 0x000FFFFFFFFFFFFFULL) != 0ULL)) {
        return tess_f64_from_bits(0x7FF8000000000000ULL);
    }
    if (ux <= uy) {
        if (ux == uy) return tess_f64_from_bits(sx);
        return x;
    }
    uint64_t mx, my;
    if (ex == 0) {
        int lz = __builtin_clzll(ux) - 11;
        mx = ux << lz;
        ex = 1 - lz;
    } else {
        mx = (ux & 0x000FFFFFFFFFFFFFULL) | (1ULL << 52);
    }
    if (ey == 0) {
        int lz = __builtin_clzll(uy) - 11;
        my = uy << lz;
        ey = 1 - lz;
    } else {
        my = (uy & 0x000FFFFFFFFFFFFFULL) | (1ULL << 52);
    }
    for (int d = ex - ey; d > 0; d--) {
        if (mx >= my) mx -= my;
        mx <<= 1;
    }
    if (mx >= my) mx -= my;
    if (mx == 0ULL) return tess_f64_from_bits(sx);
    while (mx < (1ULL << 52)) {
        mx <<= 1;
        ey--;
    }
    if (ey > 0) {
        return tess_f64_from_bits(sx | ((uint64_t)ey << 52) | (mx & 0x000FFFFFFFFFFFFFULL));
    }
    int shift = 1 - ey;
    if (shift >= 64) return tess_f64_from_bits(sx);
    return tess_f64_from_bits(sx | (mx >> shift));
}

float fmodf(float x, float y) {
    return (float)fmod((double)x, (double)y);
}

double fma(double a, double b, double c) {
    tess_f128 r = tess_f128_add(tess_f128_mul(tess_f128_from_f64(a), tess_f128_from_f64(b)), tess_f128_from_f64(c));
    return tess_f128_to_f64(r);
}

float fmaf(float a, float b, float c) {
    return (float)fma((double)a, (double)b, (double)c);
}

double exp(double x) {
    return tess_f128_to_f64(tess_f128_exp(tess_f128_from_f64(x)));
}

float expf(float x) {
    return (float)exp((double)x);
}

double exp2(double x) {
    return tess_f128_to_f64(tess_f128_exp2(tess_f128_from_f64(x)));
}

float exp2f(float x) {
    return (float)exp2((double)x);
}

double log(double x) {
    return tess_f128_to_f64(tess_f128_log(tess_f128_from_f64(x)));
}

float logf(float x) {
    return (float)log((double)x);
}

double log2(double x) {
    return tess_f128_to_f64(tess_f128_log2(tess_f128_from_f64(x)));
}

float log2f(float x) {
    return (float)log2((double)x);
}

double sin(double x) {
    return tess_f128_to_f64(tess_f128_sin(tess_f128_from_f64(x)));
}

float sinf(float x) {
    return (float)sin((double)x);
}

double cos(double x) {
    return tess_f128_to_f64(tess_f128_cos(tess_f128_from_f64(x)));
}

float cosf(float x) {
    return (float)cos((double)x);
}

double tan(double x) {
    return tess_f128_to_f64(tess_f128_tan(tess_f128_from_f64(x)));
}

float tanf(float x) {
    return (float)tan((double)x);
}

double pow(double x, double y) {
    return tess_f128_to_f64(tess_f128_pow(tess_f128_from_f64(x), tess_f128_from_f64(y)));
}

float powf(float x, float y) {
    return (float)pow((double)x, (double)y);
}

/* =========================================================================
 * Shared No-Libc Host State Helpers
 * ========================================================================= */

static int tess_rt_argc = 0;
static char** tess_rt_argv = NULL;

#if !(defined(_WIN32) && defined(TESS_RT_NO_LIBC))
TESS_RT_TLS uint64_t tess_rt_tls_tid = 0u;
#endif
static uint32_t tess_rt_main_claimed = 0u;
static uint64_t tess_rt_next_tid = 2u;

TESS_RT_API void tess_rt_set_args(int argc, char** argv) {
    tess_rt_argc = argc;
    tess_rt_argv = argv;
    if (tess_rt_tls_tid == 0u) {
        tess_rt_atomic_store_u32(&tess_rt_main_claimed, 1u, 2u);
        tess_rt_tls_tid = 1u;
    }
}

TESS_RT_API size_t tess_rt_args_count(void) {
    return (size_t)(tess_rt_argc > 1 ? tess_rt_argc - 1 : 0);
}

TESS_RT_API uint8_t* tess_rt_args_get(size_t idx, void* out_len) {
    size_t n = 0u;
    uint8_t* p = NULL;
    if (tess_rt_argc > 1 && idx < (size_t)(tess_rt_argc - 1) && tess_rt_argv && tess_rt_argv[idx + 1u]) {
        const char* s = tess_rt_argv[idx + 1u];
        p = (uint8_t*)s;
        n = strlen(s);
    }
    if (out_len) memcpy(out_len, &n, sizeof(n));
    return p;
}

TESS_RT_API uint8_t* tess_rt_argv0(void* out_len) {
    size_t n = 0u;
    uint8_t* p = NULL;
    if (tess_rt_argc > 0 && tess_rt_argv && tess_rt_argv[0]) {
        const char* s = tess_rt_argv[0];
        p = (uint8_t*)s;
        n = strlen(s);
    }
    if (out_len) memcpy(out_len, &n, sizeof(n));
    return p;
}

TESS_RT_API uint32_t tess_rt_host_os(void) {
#if defined(__APPLE__)
    return 2u;
#elif defined(_WIN32)
    return 3u;
#elif defined(__linux__)
    return 1u;
#else
    return 0u;
#endif
}

TESS_RT_API uint32_t tess_rt_host_arch(void) {
#if defined(__x86_64__) || defined(_M_X64)
    return 1u;
#elif defined(__aarch64__) || defined(_M_ARM64)
    return 2u;
#elif defined(__riscv) && (__riscv_xlen == 64)
    return 3u;
#else
    return 0u;
#endif
}

TESS_RT_API int64_t tess_rt_clock_now(void) {
    int64_t sec = 0;
    uint32_t nsec = 0u;
    tess_rt_clock_now_parts(&sec, &nsec);
    return (int64_t)((uint64_t)sec * 1000000000ULL + (uint64_t)nsec);
}

TESS_RT_API int64_t tess_rt_clock_wall_ns(void) {
    int64_t sec = 0;
    uint32_t nsec = 0u;
    tess_rt_clock_wall_parts(&sec, &nsec);
    return (int64_t)((uint64_t)sec * 1000000000ULL + (uint64_t)nsec);
}

TESS_RT_API uint64_t tess_rt_thread_current_id(void) {
    if (tess_rt_tls_tid == 0u) {
        uint32_t expected = 0u;
        if (tess_rt_atomic_cas_u32(&tess_rt_main_claimed, &expected, 1u, 3u, 0u)) {
            tess_rt_tls_tid = 1u;
        } else {
            tess_rt_tls_tid = tess_rt_atomic_rmw_u64(&tess_rt_next_tid, 0u, 1u, 0u);
        }
    }
    return tess_rt_tls_tid;
}

TESS_RT_API uint8_t tess_rt_thread_is_main(void) {
    return tess_rt_thread_current_id() == 1u ? 1u : 0u;
}

static TESS_UNUSED char* tess_nl_cstr(const uint8_t* ptr, size_t len) {
    if (len > 0u && ptr && memchr(ptr, 0, len) != NULL) return NULL;
    char* buf = (char*)tess_rt_alloc(len + 1u);
    if (!buf) tess_trap();
    if (len > 0u && ptr) memcpy(buf, ptr, len);
    buf[len] = '\0';
    return buf;
}

static TESS_UNUSED int tess_nl_parse_argv(const uint8_t* args_ptr, size_t args_len, char** out_copy, char*** out_argv) {
    if (args_len == 0u || !args_ptr) return 1;
    size_t argc = 0u;
    for (size_t i = 0u; i < args_len; i++) {
        if (args_ptr[i] == 0u) argc++;
    }
    if (argc == 0u) return 1;
    char* copy = (char*)tess_rt_alloc(args_len + 1u);
    if (!copy) return 1;
    memcpy(copy, args_ptr, args_len);
    copy[args_len] = '\0';
    char** argv = (char**)tess_rt_alloc((argc + 1u) * sizeof(char*));
    if (!argv) {
        tess_rt_free(copy);
        return 1;
    }
    size_t ai = 0u;
    char* cur = copy;
    for (size_t i = 0u; i < args_len && ai < argc; i++) {
        if (copy[i] == '\0') {
            argv[ai++] = cur;
            cur = copy + i + 1u;
        }
    }
    argv[ai] = NULL;
    *out_copy = copy;
    *out_argv = argv;
    return 0;
}

/* =========================================================================
 * LINUX DIRECT-SYSCALL OS LAYER (`x86_64` & `aarch64`, Zero Libc)
 * ========================================================================= */
#if defined(__linux__)

#if defined(__x86_64__)
#define TESS_SYS_read              0
#define TESS_SYS_write             1
#define TESS_SYS_close             3
#define TESS_SYS_fstat             5
#define TESS_SYS_mmap              9
#define TESS_SYS_mprotect          10
#define TESS_SYS_munmap            11
#define TESS_SYS_rt_sigaction      13
#define TESS_SYS_ioctl             16
#define TESS_SYS_sched_yield       24
#define TESS_SYS_nanosleep         35
#define TESS_SYS_clone             56
#define TESS_SYS_execve            59
#define TESS_SYS_exit              60
#define TESS_SYS_wait4             61
#define TESS_SYS_kill              62
#define TESS_SYS_fcntl             72
#define TESS_SYS_getcwd            79
#define TESS_SYS_chdir             80
#define TESS_SYS_arch_prctl        158
#define TESS_SYS_futex             202
#define TESS_SYS_sched_getaffinity 204
#define TESS_SYS_getdents64        217
#define TESS_SYS_clock_gettime     228
#define TESS_SYS_exit_group        231
#define TESS_SYS_epoll_ctl         233
#define TESS_SYS_openat            257
#define TESS_SYS_mkdirat           258
#define TESS_SYS_newfstatat        262
#define TESS_SYS_unlinkat          263
#define TESS_SYS_renameat          264
#define TESS_SYS_symlinkat         266
#define TESS_SYS_readlinkat        267
#define TESS_SYS_fchmodat          268
#define TESS_SYS_ppoll             271
#define TESS_SYS_epoll_pwait       281
#define TESS_SYS_epoll_create1     291
#define TESS_SYS_dup3              292
#define TESS_SYS_pipe2             293
#define TESS_O_DIRECTORY           0200000
#define TESS_ARCH_SET_FS           0x1002

static inline int64_t tess_sys0(int64_t n) {
    int64_t r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n) : "rcx", "r11", "memory");
    return r;
}
static inline int64_t tess_sys1(int64_t n, int64_t a1) {
    int64_t r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "memory");
    return r;
}
static inline int64_t tess_sys2(int64_t n, int64_t a1, int64_t a2) {
    int64_t r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return r;
}
static inline int64_t tess_sys3(int64_t n, int64_t a1, int64_t a2, int64_t a3) {
    int64_t r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return r;
}
static inline int64_t tess_sys4(int64_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4) {
    int64_t r;
    register int64_t r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
static inline int64_t tess_sys5(int64_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5) {
    int64_t r;
    register int64_t r10 __asm__("r10") = a4;
    register int64_t r8 __asm__("r8") = a5;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
    return r;
}
static inline int64_t tess_sys6(int64_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6) {
    int64_t r;
    register int64_t r10 __asm__("r10") = a4;
    register int64_t r8 __asm__("r8") = a5;
    register int64_t r9 __asm__("r9") = a6;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}

typedef struct tess_kstat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    uint32_t __pad0;
    uint64_t st_rdev;
    int64_t st_size;
    int64_t st_blksize;
    int64_t st_blocks;
    int64_t st_atime;
    int64_t st_atime_nsec;
    int64_t st_mtime;
    int64_t st_mtime_nsec;
    int64_t st_ctime;
    int64_t st_ctime_nsec;
    int64_t __unused[3];
} tess_kstat_t;

typedef struct __attribute__((packed)) tess_epoll_event {
    uint32_t events;
    uint64_t data;
} tess_epoll_event_t;

#elif defined(__aarch64__)
#define TESS_SYS_getcwd            17
#define TESS_SYS_epoll_create1     20
#define TESS_SYS_epoll_ctl         21
#define TESS_SYS_epoll_pwait       22
#define TESS_SYS_dup3              24
#define TESS_SYS_fcntl             25
#define TESS_SYS_ioctl             29
#define TESS_SYS_mkdirat           34
#define TESS_SYS_unlinkat          35
#define TESS_SYS_symlinkat         36
#define TESS_SYS_renameat          38
#define TESS_SYS_chdir             49
#define TESS_SYS_fchmodat          53
#define TESS_SYS_openat            56
#define TESS_SYS_close             57
#define TESS_SYS_pipe2             59
#define TESS_SYS_getdents64        61
#define TESS_SYS_read              63
#define TESS_SYS_write             64
#define TESS_SYS_ppoll             73
#define TESS_SYS_readlinkat        78
#define TESS_SYS_newfstatat        79
#define TESS_SYS_fstat             80
#define TESS_SYS_exit              93
#define TESS_SYS_exit_group        94
#define TESS_SYS_futex             98
#define TESS_SYS_nanosleep         101
#define TESS_SYS_clock_gettime     113
#define TESS_SYS_sched_getaffinity 123
#define TESS_SYS_sched_yield       124
#define TESS_SYS_kill              129
#define TESS_SYS_rt_sigaction      134
#define TESS_SYS_munmap            215
#define TESS_SYS_clone             220
#define TESS_SYS_execve            221
#define TESS_SYS_mmap              222
#define TESS_SYS_mprotect          226
#define TESS_SYS_wait4             260
#define TESS_O_DIRECTORY           040000

static inline int64_t tess_sys0(int64_t n) {
    register int64_t x8 __asm__("x8") = n;
    register int64_t x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline int64_t tess_sys1(int64_t n, int64_t a1) {
    register int64_t x8 __asm__("x8") = n;
    register int64_t x0 __asm__("x0") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline int64_t tess_sys2(int64_t n, int64_t a1, int64_t a2) {
    register int64_t x8 __asm__("x8") = n;
    register int64_t x0 __asm__("x0") = a1;
    register int64_t x1 __asm__("x1") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    return x0;
}
static inline int64_t tess_sys3(int64_t n, int64_t a1, int64_t a2, int64_t a3) {
    register int64_t x8 __asm__("x8") = n;
    register int64_t x0 __asm__("x0") = a1;
    register int64_t x1 __asm__("x1") = a2;
    register int64_t x2 __asm__("x2") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}
static inline int64_t tess_sys4(int64_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4) {
    register int64_t x8 __asm__("x8") = n;
    register int64_t x0 __asm__("x0") = a1;
    register int64_t x1 __asm__("x1") = a2;
    register int64_t x2 __asm__("x2") = a3;
    register int64_t x3 __asm__("x3") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
static inline int64_t tess_sys5(int64_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5) {
    register int64_t x8 __asm__("x8") = n;
    register int64_t x0 __asm__("x0") = a1;
    register int64_t x1 __asm__("x1") = a2;
    register int64_t x2 __asm__("x2") = a3;
    register int64_t x3 __asm__("x3") = a4;
    register int64_t x4 __asm__("x4") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
    return x0;
}
static inline int64_t tess_sys6(int64_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6) {
    register int64_t x8 __asm__("x8") = n;
    register int64_t x0 __asm__("x0") = a1;
    register int64_t x1 __asm__("x1") = a2;
    register int64_t x2 __asm__("x2") = a3;
    register int64_t x3 __asm__("x3") = a4;
    register int64_t x4 __asm__("x4") = a5;
    register int64_t x5 __asm__("x5") = a6;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}

typedef struct tess_kstat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint64_t __pad1;
    int64_t st_size;
    int32_t st_blksize;
    int32_t __pad2;
    int64_t st_blocks;
    int64_t st_atime;
    int64_t st_atime_nsec;
    int64_t st_mtime;
    int64_t st_mtime_nsec;
    int64_t st_ctime;
    int64_t st_ctime_nsec;
    uint32_t __unused[2];
} tess_kstat_t;

typedef struct tess_epoll_event {
    uint32_t events;
    uint32_t pad;
    uint64_t data;
} tess_epoll_event_t;
#else
#error "Linux freestanding runtime requires x86_64 or aarch64"
#endif

/* Linux ABI constants */
#define TESS_ENOENT          2
#define TESS_EINTR           4
#define TESS_EAGAIN          11
#define TESS_EACCES          13
#define TESS_EEXIST          17
#define TESS_EISDIR          21
#define TESS_ERANGE          34
#define TESS_ETIMEDOUT       110

#define TESS_AT_FDCWD            (-100)
#define TESS_AT_SYMLINK_NOFOLLOW 0x100
#define TESS_AT_REMOVEDIR        0x200

#define TESS_O_RDONLY        0
#define TESS_O_WRONLY        1
#define TESS_O_CREAT         0100
#define TESS_O_TRUNC         01000
#define TESS_O_NONBLOCK      04000
#define TESS_O_CLOEXEC       02000000
#define TESS_O_PATH          010000000

#define TESS_PROT_NONE       0
#define TESS_PROT_READ       1
#define TESS_PROT_WRITE      2
#define TESS_PROT_EXEC       4
#define TESS_MAP_PRIVATE     0x02
#define TESS_MAP_ANONYMOUS   0x20

#define TESS_CLOCK_REALTIME  0
#define TESS_CLOCK_MONOTONIC 1

#define TESS_POLLIN          0x001
#define TESS_POLLOUT         0x004
#define TESS_POLLERR         0x008
#define TESS_POLLHUP         0x010

#define TESS_EPOLL_CLOEXEC   02000000
#define TESS_EPOLL_CTL_ADD   1
#define TESS_EPOLL_CTL_DEL   2
#define TESS_EPOLL_CTL_MOD   3
#define TESS_EPOLLIN         0x001u
#define TESS_EPOLLOUT        0x004u
#define TESS_EPOLLERR        0x008u
#define TESS_EPOLLHUP        0x010u

#define TESS_FUTEX_WAIT         0
#define TESS_FUTEX_WAIT_PRIVATE 128
#define TESS_FUTEX_WAKE_PRIVATE 129

#define TESS_SIGPIPE         13
#define TESS_SIGTERM         15
#define TESS_SIGCHLD         17

#define TESS_CLONE_VM             0x00000100
#define TESS_CLONE_FS             0x00000200
#define TESS_CLONE_FILES          0x00000400
#define TESS_CLONE_SIGHAND        0x00000800
#define TESS_CLONE_THREAD         0x00010000
#define TESS_CLONE_SYSVSEM        0x00040000
#define TESS_CLONE_SETTLS         0x00080000
#define TESS_CLONE_PARENT_SETTID  0x00100000
#define TESS_CLONE_CHILD_CLEARTID 0x00200000

#define TESS_TCGETS          0x5401
#define TESS_TCSETSF         0x5404

#define TESS_S_IFMT          0170000u
#define TESS_S_IFDIR         0040000u
#define TESS_S_IFREG         0100000u
#define TESS_S_IFLNK         0120000u

typedef struct tess_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
} tess_timespec_t;

typedef struct tess_pollfd {
    int32_t fd;
    int16_t events;
    int16_t revents;
} tess_pollfd_t;

typedef struct tess_k_sigaction {
    uintptr_t sa_handler;
    uint64_t sa_flags;
    uintptr_t sa_restorer;
    uint64_t sa_mask;
} tess_k_sigaction_t;

typedef struct tess_rusage {
    int64_t ru_utime_sec;
    int64_t ru_utime_usec;
    int64_t ru_stime_sec;
    int64_t ru_stime_usec;
    int64_t ru_maxrss;
    int64_t ru_rest[13];
} tess_rusage_t;
_Static_assert(sizeof(tess_rusage_t) == 144, "Linux 64-bit struct rusage size mismatch");

typedef struct tess_ktermios {
    uint32_t c_iflag;
    uint32_t c_oflag;
    uint32_t c_cflag;
    uint32_t c_lflag;
    uint8_t c_line;
    uint8_t c_cc[32];
    uint32_t c_ispeed;
    uint32_t c_ospeed;
} tess_ktermios_t;

typedef struct tess_elf64_phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} tess_elf64_phdr_t;

/* Saved startup info from Linux kernel stack */
static char** tess_linux_envp = NULL;
static size_t tess_linux_pagesz = 4096u;
static uintptr_t tess_tls_image = 0u;
static size_t tess_tls_filesz = 0u;
static size_t tess_tls_memsz = 0u;
static size_t tess_tls_align = 16u;

static inline size_t tess_nl_align_up(size_t v, size_t a) {
    return (v + (a - 1u)) & ~(a - 1u);
}

/* ---- Virtual Memory ---- */

TESS_RT_API size_t tess_rt_page_size(void) {
    return tess_linux_pagesz;
}

TESS_RT_API uint8_t* tess_rt_vmem_map(size_t size) {
    size_t sz = size == 0u ? tess_linux_pagesz : size;
    int64_t r = tess_sys6(
        TESS_SYS_mmap, 0, (int64_t)sz,
        TESS_PROT_READ | TESS_PROT_WRITE,
        TESS_MAP_PRIVATE | TESS_MAP_ANONYMOUS, -1, 0);
    if (r < 0 && r > -4096) return NULL;
    return (uint8_t*)(uintptr_t)r;
}

TESS_RT_API void tess_rt_vmem_unmap(void* ptr, size_t size) {
    if (!ptr || size == 0u) return;
    (void)tess_sys2(TESS_SYS_munmap, (int64_t)(uintptr_t)ptr, (int64_t)size);
}

TESS_RT_API int32_t tess_rt_vmem_protect(void* ptr, size_t size, uint32_t flags) {
    if (!ptr || size == 0u) return 0;
    size_t pg = tess_linux_pagesz;
    uintptr_t start = (uintptr_t)ptr & ~(uintptr_t)(pg - 1u);
    uintptr_t end = ((uintptr_t)ptr + size + pg - 1u) & ~(uintptr_t)(pg - 1u);
    int prot = TESS_PROT_NONE;
    if (flags & 1u) prot |= TESS_PROT_READ;
    if (flags & 2u) prot |= TESS_PROT_WRITE;
    if (flags & 4u) prot |= TESS_PROT_EXEC;
    int64_t r = tess_sys3(TESS_SYS_mprotect, (int64_t)start, (int64_t)(end - start), prot);
    return r == 0 ? 0 : 1;
}

/* ---- ELF PT_TLS Initialization & Startup (`_start`) ---- */

static void* tess_linux_alloc_tls(void** out_base, size_t* out_size) {
    size_t align = tess_tls_align < 16u ? 16u : tess_tls_align;
    size_t pg = tess_linux_pagesz;
#if defined(__x86_64__)
    size_t tls_sz = tess_nl_align_up(tess_tls_memsz, align);
    size_t tcb_sz = 64u;
    size_t total = tess_nl_align_up(tls_sz + tcb_sz + align, pg);
    uint8_t* raw = tess_rt_vmem_map(total);
    if (!raw) tess_trap();
    uintptr_t tp = tess_nl_align_up((uintptr_t)raw + tls_sz, align);
    if (tess_tls_filesz > 0u && tess_tls_image != 0u) {
        memcpy((void*)(tp - tls_sz), (const void*)tess_tls_image, tess_tls_filesz);
    }
    *(void**)tp = (void*)tp;
    if (out_base) *out_base = raw;
    if (out_size) *out_size = total;
    return (void*)tp;
#elif defined(__aarch64__)
    size_t tcb_sz = tess_nl_align_up(16u, align);
    size_t total = tess_nl_align_up(tcb_sz + tess_tls_memsz + align, pg);
    uint8_t* raw = tess_rt_vmem_map(total);
    if (!raw) tess_trap();
    uintptr_t tp = tess_nl_align_up((uintptr_t)raw, align);
    if (tess_tls_filesz > 0u && tess_tls_image != 0u) {
        memcpy((void*)(tp + tcb_sz), (const void*)tess_tls_image, tess_tls_filesz);
    }
    if (out_base) *out_base = raw;
    if (out_size) *out_size = total;
    return (void*)tp;
#endif
}

extern int main(int argc, char** argv);

void tess_linux_start_c(uintptr_t* sp) {
    int argc = (int)sp[0];
    char** argv = (char**)(sp + 1);
    char** envp = argv + argc + 1;
    tess_linux_envp = envp;

    uintptr_t* p = (uintptr_t*)envp;
    while (*p != 0u) p++;
    p++; /* auxv starts right after NULL terminating envp */

    uintptr_t phdr_addr = 0u;
    size_t phent = 0u;
    size_t phnum = 0u;
    while (p[0] != 0u) {
        uintptr_t tag = p[0];
        uintptr_t val = p[1];
        if (tag == 3u) phdr_addr = val;      /* AT_PHDR */
        else if (tag == 4u) phent = val;     /* AT_PHENT */
        else if (tag == 5u) phnum = val;     /* AT_PHNUM */
        else if (tag == 6u && val > 0u) tess_linux_pagesz = (size_t)val; /* AT_PAGESZ */
        p += 2;
    }

    if (phdr_addr != 0u && phent >= sizeof(tess_elf64_phdr_t)) {
        for (size_t i = 0u; i < phnum; i++) {
            const tess_elf64_phdr_t* ph = (const tess_elf64_phdr_t*)(phdr_addr + i * phent);
            if (ph->p_type == 7u) { /* PT_TLS */
                tess_tls_image = (uintptr_t)ph->p_vaddr;
                tess_tls_filesz = (size_t)ph->p_filesz;
                tess_tls_memsz = (size_t)ph->p_memsz;
                tess_tls_align = (ph->p_align > 16u) ? (size_t)ph->p_align : 16u;
                break;
            }
        }
    }

    void* tp = tess_linux_alloc_tls(NULL, NULL);
#if defined(__x86_64__)
    (void)tess_sys2(TESS_SYS_arch_prctl, TESS_ARCH_SET_FS, (int64_t)(uintptr_t)tp);
#elif defined(__aarch64__)
    __asm__ volatile("msr tpidr_el0, %0" :: "r"(tp));
#endif

    tess_rt_set_args(argc, argv);
    int rc = main(argc, argv);
    (void)tess_sys1(TESS_SYS_exit_group, (int64_t)(rc & 0xFF));
    tess_trap();
}

#if defined(__x86_64__)
__asm__(
    ".text\n"
    ".globl _start\n"
    ".type _start, @function\n"
    "_start:\n"
    "    xorl %ebp, %ebp\n"
    "    movq %rsp, %rdi\n"
    "    andq $-16, %rsp\n"
    "    call tess_linux_start_c\n"
    "    ud2\n"
    ".size _start, .-_start\n"
);
#elif defined(__aarch64__)
__asm__(
    ".text\n"
    ".globl _start\n"
    ".type _start, %function\n"
    "_start:\n"
    "    mov x29, #0\n"
    "    mov x30, #0\n"
    "    mov x0, sp\n"
    "    bl tess_linux_start_c\n"
    "    brk #0\n"
    ".size _start, .-_start\n"
);
#endif

/* ---- Thread-Safe mmap-Backed Runtime Heap Allocator ---- */
/* Uses 12 segregated size-class bins (16 .. 32768 bytes) carved from 256 KiB
 * mmap chunks, and direct mmap/munmap with a 16-byte header for > 32 KiB. */

#define TESS_HEAP_NUM_BINS 12u
#define TESS_HEAP_MAX_SMALL 32768u
#define TESS_HEAP_CHUNK_SZ (256u * 1024u)

typedef struct tess_heap_hdr {
    size_t size;      /* usable byte size (or mapped size for large) */
    size_t bin_or_lg; /* < TESS_HEAP_NUM_BINS => small bin idx; 0xFFFF => direct mmap */
} tess_heap_hdr_t;

typedef struct tess_heap_free_node {
    struct tess_heap_free_node* next;
} tess_heap_free_node_t;

static uint32_t tess_heap_lock_word = 0u;
static tess_heap_free_node_t* tess_heap_bins[TESS_HEAP_NUM_BINS];
static uint8_t* tess_heap_bump_cur = NULL;
static uint8_t* tess_heap_bump_end = NULL;

static void tess_heap_lock(void) {
    uint32_t expected = 0u;
    if (tess_rt_atomic_cas_u32(&tess_heap_lock_word, &expected, 1u, 1u, 0u)) return;
    for (;;) {
        if (expected == 2u || tess_rt_atomic_xchg_u32(&tess_heap_lock_word, 2u, 1u) != 0u) {
            (void)tess_sys6(TESS_SYS_futex, (int64_t)(uintptr_t)&tess_heap_lock_word, TESS_FUTEX_WAIT_PRIVATE, 2, 0, 0, 0);
        }
        expected = 0u;
        if (tess_rt_atomic_cas_u32(&tess_heap_lock_word, &expected, 2u, 1u, 0u)) return;
    }
}

static void tess_heap_unlock(void) {
    if (tess_rt_atomic_rmw_u32(&tess_heap_lock_word, 1u, 1u, 2u) != 1u) {
        tess_rt_atomic_store_u32(&tess_heap_lock_word, 0u, 2u);
        (void)tess_sys6(TESS_SYS_futex, (int64_t)(uintptr_t)&tess_heap_lock_word, TESS_FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
    }
}

static size_t tess_heap_bin_index(size_t sz, size_t* out_class_sz) {
    size_t cls = 16u;
    for (size_t i = 0u; i < TESS_HEAP_NUM_BINS; i++) {
        if (sz <= cls) {
            *out_class_sz = cls;
            return i;
        }
        cls <<= 1;
    }
    *out_class_sz = 0u;
    return TESS_HEAP_NUM_BINS;
}

TESS_RT_API void* tess_rt_alloc(size_t size) {
    if (size == 0u) size = 1u;
    size_t cls_sz = 0u;
    size_t bin = tess_heap_bin_index(size, &cls_sz);
    if (bin >= TESS_HEAP_NUM_BINS) {
        size_t total = tess_nl_align_up(size + sizeof(tess_heap_hdr_t), tess_linux_pagesz);
        uint8_t* raw = tess_rt_vmem_map(total);
        if (!raw) return NULL;
        tess_heap_hdr_t* h = (tess_heap_hdr_t*)raw;
        h->size = total;
        h->bin_or_lg = 0xFFFFu;
        return raw + sizeof(tess_heap_hdr_t);
    }
    tess_heap_lock();
    tess_heap_free_node_t* node = tess_heap_bins[bin];
    if (node) {
        tess_heap_bins[bin] = node->next;
        tess_heap_unlock();
        return (void*)node;
    }
    size_t need = sizeof(tess_heap_hdr_t) + cls_sz;
    if (!tess_heap_bump_cur || (size_t)(tess_heap_bump_end - tess_heap_bump_cur) < need) {
        uint8_t* chunk = tess_rt_vmem_map(TESS_HEAP_CHUNK_SZ);
        if (!chunk) {
            tess_heap_unlock();
            return NULL;
        }
        tess_heap_bump_cur = chunk;
        tess_heap_bump_end = chunk + TESS_HEAP_CHUNK_SZ;
    }
    uint8_t* blk = tess_heap_bump_cur;
    tess_heap_bump_cur += need;
    tess_heap_unlock();
    tess_heap_hdr_t* h = (tess_heap_hdr_t*)blk;
    h->size = cls_sz;
    h->bin_or_lg = bin;
    return blk + sizeof(tess_heap_hdr_t);
}

TESS_RT_API void* tess_rt_calloc(size_t nmemb, size_t size) {
    if (nmemb == 0u || size == 0u) return tess_rt_alloc(1u);
    if (size > ((size_t)-1) / nmemb) return NULL;
    size_t total = nmemb * size;
    void* p = tess_rt_alloc(total);
    if (p) memset(p, 0, total);
    return p;
}

TESS_RT_API void tess_rt_free(void* ptr) {
    if (!ptr) return;
    uint8_t* raw = (uint8_t*)ptr - sizeof(tess_heap_hdr_t);
    tess_heap_hdr_t* h = (tess_heap_hdr_t*)raw;
    if (h->bin_or_lg == 0xFFFFu) {
        tess_rt_vmem_unmap(raw, h->size);
        return;
    }
    size_t bin = h->bin_or_lg;
    if (bin >= TESS_HEAP_NUM_BINS) tess_trap();
    tess_heap_lock();
    tess_heap_free_node_t* node = (tess_heap_free_node_t*)ptr;
    node->next = tess_heap_bins[bin];
    tess_heap_bins[bin] = node;
    tess_heap_unlock();
}

TESS_RT_API void* tess_rt_realloc(void* ptr, size_t size) {
    if (!ptr) return tess_rt_alloc(size);
    if (size == 0u) {
        tess_rt_free(ptr);
        return tess_rt_alloc(1u);
    }
    uint8_t* raw = (uint8_t*)ptr - sizeof(tess_heap_hdr_t);
    tess_heap_hdr_t* h = (tess_heap_hdr_t*)raw;
    size_t old_cap = (h->bin_or_lg == 0xFFFFu) ? (h->size - sizeof(tess_heap_hdr_t)) : h->size;
    if (size <= old_cap) return ptr;
    void* np = tess_rt_alloc(size);
    if (!np) return NULL;
    memcpy(np, ptr, old_cap);
    tess_rt_free(ptr);
    return np;
}

/* ---- I/O ---- */

static void tess_linux_write_all_fd(int fd, const uint8_t* ptr, size_t len) {
    size_t off = 0u;
    while (off < len) {
        int64_t r = tess_sys3(TESS_SYS_write, fd, (int64_t)(uintptr_t)(ptr + off), (int64_t)(len - off));
        if (r == -TESS_EINTR) continue;
        if (r <= 0) break;
        off += (size_t)r;
    }
}

TESS_RT_API void tess_rt_stdout_write(const uint8_t* ptr, size_t len) {
    if (len > 0u && ptr) tess_linux_write_all_fd(1, ptr, len);
}

TESS_RT_API void tess_rt_stderr_write(const uint8_t* ptr, size_t len) {
    if (len > 0u && ptr) tess_linux_write_all_fd(2, ptr, len);
}

TESS_RT_API size_t tess_rt_stdin_read(uint8_t* ptr, size_t len) {
    if (len == 0u || !ptr) return 0u;
    int64_t n;
    do {
        n = tess_sys3(TESS_SYS_read, 0, (int64_t)(uintptr_t)ptr, (int64_t)len);
    } while (n == -TESS_EINTR);
    return n > 0 ? (size_t)n : 0u;
}

/* ---- Host / CPU / Exit / Clock / Sleep / TTY / Env ---- */

TESS_RT_API uint32_t tess_rt_cpu_count(void) {
    uint64_t mask[16];
    memset(mask, 0, sizeof(mask));
    int64_t r = tess_sys3(TESS_SYS_sched_getaffinity, 0, (int64_t)sizeof(mask), (int64_t)(uintptr_t)mask);
    if (r <= 0) return 1u;
    uint32_t cnt = 0u;
    size_t words = (size_t)r / 8u;
    if (words > 16u) words = 16u;
    for (size_t i = 0u; i < words; i++) {
        cnt += (uint32_t)__builtin_popcountll(mask[i]);
    }
    return cnt > 0u ? cnt : 1u;
}

TESS_RT_NORETURN void tess_rt_exit(int32_t code) {
    (void)tess_sys1(TESS_SYS_exit_group, (int64_t)(code & 0xFF));
    tess_trap();
}

TESS_RT_API void tess_rt_clock_now_parts(void* out_sec, void* out_nsec) {
    tess_timespec_t ts = { 0, 0 };
    (void)tess_sys2(TESS_SYS_clock_gettime, TESS_CLOCK_MONOTONIC, (int64_t)(uintptr_t)&ts);
    int64_t sec = ts.tv_sec;
    uint32_t nsec = (uint32_t)ts.tv_nsec;
    if (out_sec) memcpy(out_sec, &sec, sizeof(sec));
    if (out_nsec) memcpy(out_nsec, &nsec, sizeof(nsec));
}

TESS_RT_API void tess_rt_clock_wall_parts(void* out_sec, void* out_nsec) {
    tess_timespec_t ts = { 0, 0 };
    (void)tess_sys2(TESS_SYS_clock_gettime, TESS_CLOCK_REALTIME, (int64_t)(uintptr_t)&ts);
    int64_t sec = ts.tv_sec;
    uint32_t nsec = (uint32_t)ts.tv_nsec;
    if (out_sec) memcpy(out_sec, &sec, sizeof(sec));
    if (out_nsec) memcpy(out_nsec, &nsec, sizeof(nsec));
}

TESS_RT_API void tess_rt_sleep_ms(uint64_t ms) {
    tess_timespec_t ts;
    ts.tv_sec = (int64_t)(ms / 1000u);
    ts.tv_nsec = (int64_t)((ms % 1000u) * 1000000u);
    while (tess_sys2(TESS_SYS_nanosleep, (int64_t)(uintptr_t)&ts, (int64_t)(uintptr_t)&ts) == -TESS_EINTR) {}
}

TESS_RT_API uint8_t tess_rt_isatty(int32_t fd) {
    tess_ktermios_t tm;
    return tess_sys3(TESS_SYS_ioctl, fd, TESS_TCGETS, (int64_t)(uintptr_t)&tm) == 0 ? 1u : 0u;
}

static tess_ktermios_t tess_linux_saved_termios;
static int tess_linux_termios_active = 0;

TESS_RT_API int32_t tess_rt_term_raw_enter(void) {
    if (tess_sys3(TESS_SYS_ioctl, 0, TESS_TCGETS, (int64_t)(uintptr_t)&tess_linux_saved_termios) != 0) return 1;
    tess_ktermios_t raw = tess_linux_saved_termios;
    raw.c_lflag &= ~(uint32_t)(0000010u | 0000002u | 0000001u); /* ECHO | ICANON | ISIG */
    raw.c_cc[6] = 1u; /* VMIN */
    raw.c_cc[5] = 0u; /* VTIME */
    if (tess_sys3(TESS_SYS_ioctl, 0, TESS_TCSETSF, (int64_t)(uintptr_t)&raw) != 0) return 1;
    tess_linux_termios_active = 1;
    return 0;
}

TESS_RT_API void tess_rt_term_raw_exit(void) {
    if (tess_linux_termios_active) {
        (void)tess_sys3(TESS_SYS_ioctl, 0, TESS_TCSETSF, (int64_t)(uintptr_t)&tess_linux_saved_termios);
        tess_linux_termios_active = 0;
    }
}

static const char* tess_linux_getenv_raw(const uint8_t* key_ptr, size_t key_len) {
    if (!tess_linux_envp || !key_ptr || key_len == 0u) return NULL;
    for (char** ep = tess_linux_envp; *ep != NULL; ep++) {
        const char* e = *ep;
        if (memcmp(e, key_ptr, key_len) == 0 && e[key_len] == '=') {
            return e + key_len + 1u;
        }
    }
    return NULL;
}

TESS_RT_API int32_t tess_rt_env_get(const uint8_t* key_ptr, size_t key_len, void* out_ptr, void* out_len) {
    uint8_t* p = NULL;
    size_t n = 0u;
    if (key_ptr && key_len > 0u && memchr(key_ptr, 0, key_len) == NULL) {
        const char* val = tess_linux_getenv_raw(key_ptr, key_len);
        if (val) {
            p = (uint8_t*)val;
            n = strlen(val);
            if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
            if (out_len) memcpy(out_len, &n, sizeof(n));
            return 0;
        }
    }
    if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
    if (out_len) memcpy(out_len, &n, sizeof(n));
    return 1;
}

/* ---- Filesystem (Raw Linux Syscalls) ---- */

static int* tess_linux_fds = NULL;
static uint8_t* tess_linux_fd_modes = NULL;
static uint32_t tess_linux_fds_cap = 0u;

static uint32_t tess_linux_file_alloc(int fd, uint8_t mode) {
    for (uint32_t i = 0u; i < tess_linux_fds_cap; i++) {
        if (tess_linux_fd_modes[i] == 0u) {
            tess_linux_fds[i] = fd;
            tess_linux_fd_modes[i] = mode;
            return i + 1u;
        }
    }
    uint32_t new_cap = tess_linux_fds_cap == 0u ? 64u : tess_linux_fds_cap * 2u;
    int* nf = (int*)tess_rt_realloc(tess_linux_fds, (size_t)new_cap * sizeof(int));
    if (!nf) return 0u;
    tess_linux_fds = nf;
    uint8_t* nm = (uint8_t*)tess_rt_realloc(tess_linux_fd_modes, (size_t)new_cap * sizeof(uint8_t));
    if (!nm) return 0u;
    tess_linux_fd_modes = nm;
    for (uint32_t i = tess_linux_fds_cap; i < new_cap; i++) {
        tess_linux_fds[i] = -1;
        tess_linux_fd_modes[i] = 0u;
    }
    uint32_t idx = tess_linux_fds_cap;
    tess_linux_fds_cap = new_cap;
    tess_linux_fds[idx] = fd;
    tess_linux_fd_modes[idx] = mode;
    return idx + 1u;
}

TESS_RT_API int32_t tess_rt_fs_read_file(const uint8_t* path_ptr, size_t path_len, void* out_ptr, void* out_len) {
    uint8_t* p = NULL;
    size_t n = 0u;
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) {
        if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    int64_t fd = tess_sys4(TESS_SYS_openat, TESS_AT_FDCWD, (int64_t)(uintptr_t)path, TESS_O_RDONLY | TESS_O_CLOEXEC, 0);
    tess_rt_free(path);
    if (fd < 0) {
        if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    tess_kstat_t st;
    memset(&st, 0, sizeof(st));
    int64_t sr = tess_sys2(TESS_SYS_fstat, fd, (int64_t)(uintptr_t)&st);
    size_t cap = (sr == 0 && st.st_size > 0) ? (size_t)st.st_size : 4096u;
    uint8_t* buf = (uint8_t*)tess_rt_alloc(cap + 1u);
    if (!buf) {
        (void)tess_sys1(TESS_SYS_close, fd);
        if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    for (;;) {
        if (n == cap) {
            size_t new_cap = cap * 2u;
            uint8_t* nb = (uint8_t*)tess_rt_realloc(buf, new_cap + 1u);
            if (!nb) {
                tess_rt_free(buf);
                (void)tess_sys1(TESS_SYS_close, fd);
                if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
                if (out_len) memcpy(out_len, &n, sizeof(n));
                return 1;
            }
            buf = nb;
            cap = new_cap;
        }
        int64_t got = tess_sys3(TESS_SYS_read, fd, (int64_t)(uintptr_t)(buf + n), (int64_t)(cap - n));
        if (got == -TESS_EINTR) continue;
        if (got < 0) {
            tess_rt_free(buf);
            (void)tess_sys1(TESS_SYS_close, fd);
            if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
            if (out_len) memcpy(out_len, &n, sizeof(n));
            return 1;
        }
        if (got == 0) break;
        n += (size_t)got;
    }
    (void)tess_sys1(TESS_SYS_close, fd);
    buf[n] = 0u;
    p = buf;
    if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
    if (out_len) memcpy(out_len, &n, sizeof(n));
    return 0;
}

static int32_t tess_linux_stat_impl(const uint8_t* path_ptr, size_t path_len, void* out_stat, int follow_links) {
    if (!out_stat) return 1;
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) return 1;
    tess_kstat_t st;
    memset(&st, 0, sizeof(st));
    int64_t rc = tess_sys4(
        TESS_SYS_newfstatat, TESS_AT_FDCWD, (int64_t)(uintptr_t)path,
        (int64_t)(uintptr_t)&st, follow_links ? 0 : TESS_AT_SYMLINK_NOFOLLOW);
    tess_rt_free(path);
    if (rc < 0) {
        int err = (int)(-rc);
        return (err == TESS_ENOENT) ? 4 : (err == TESS_EACCES ? 2 : 1);
    }
    uint64_t fsize = st.st_size > 0 ? (uint64_t)st.st_size : 0ULL;
    int64_t mtime_sec = st.st_mtime;
    uint32_t mtime_nsec = (uint32_t)st.st_mtime_nsec;
    uint32_t kind = 0u;
    uint32_t fmt = st.st_mode & TESS_S_IFMT;
    if (fmt == TESS_S_IFLNK) kind = 3u;
    else if (fmt == TESS_S_IFREG) kind = 1u;
    else if (fmt == TESS_S_IFDIR) kind = 2u;
    uint8_t* out = (uint8_t*)out_stat;
    memcpy(out + 0u, &fsize, 8u);
    memcpy(out + 8u, &mtime_sec, 8u);
    memcpy(out + 16u, &mtime_nsec, 4u);
    memcpy(out + 20u, &kind, 4u);
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_stat(const uint8_t* path_ptr, size_t path_len, void* out_stat) {
    return tess_linux_stat_impl(path_ptr, path_len, out_stat, 1);
}

TESS_RT_API int32_t tess_rt_fs_lstat(const uint8_t* path_ptr, size_t path_len, void* out_stat) {
    return tess_linux_stat_impl(path_ptr, path_len, out_stat, 0);
}

TESS_RT_API int32_t tess_rt_fs_open_read(const uint8_t* path_ptr, size_t path_len, void* out_handle) {
    uint32_t h = 0u;
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) {
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    int64_t fd = tess_sys4(TESS_SYS_openat, TESS_AT_FDCWD, (int64_t)(uintptr_t)path, TESS_O_RDONLY | TESS_O_CLOEXEC, 0);
    tess_rt_free(path);
    if (fd < 0) {
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    h = tess_linux_file_alloc((int)fd, 1u);
    if (h == 0u) {
        (void)tess_sys1(TESS_SYS_close, fd);
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    if (out_handle) memcpy(out_handle, &h, sizeof(h));
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_open_write(const uint8_t* path_ptr, size_t path_len, void* out_handle) {
    uint32_t h = 0u;
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) {
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    int64_t fd = tess_sys4(
        TESS_SYS_openat, TESS_AT_FDCWD, (int64_t)(uintptr_t)path,
        TESS_O_WRONLY | TESS_O_CREAT | TESS_O_TRUNC | TESS_O_CLOEXEC, 0666);
    tess_rt_free(path);
    if (fd < 0) {
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    h = tess_linux_file_alloc((int)fd, 2u);
    if (h == 0u) {
        (void)tess_sys1(TESS_SYS_close, fd);
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    if (out_handle) memcpy(out_handle, &h, sizeof(h));
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_read(uint32_t handle, uint8_t* dst_ptr, size_t dst_len, void* out_count) {
    size_t n = 0u;
    if (handle == 0u || handle > tess_linux_fds_cap || tess_linux_fd_modes[handle - 1u] != 1u) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 1;
    }
    if (dst_len == 0u || !dst_ptr) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 0;
    }
    int fd = tess_linux_fds[handle - 1u];
    int64_t r;
    do {
        r = tess_sys3(TESS_SYS_read, fd, (int64_t)(uintptr_t)dst_ptr, (int64_t)dst_len);
    } while (r == -TESS_EINTR);
    if (r < 0) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 1;
    }
    n = (size_t)r;
    if (out_count) memcpy(out_count, &n, sizeof(n));
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_write(uint32_t handle, const uint8_t* data_ptr, size_t data_len, void* out_count) {
    size_t n = 0u;
    if (handle == 0u || handle > tess_linux_fds_cap || tess_linux_fd_modes[handle - 1u] != 2u) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 1;
    }
    if (data_len == 0u || !data_ptr) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 0;
    }
    int fd = tess_linux_fds[handle - 1u];
    while (n < data_len) {
        int64_t r = tess_sys3(TESS_SYS_write, fd, (int64_t)(uintptr_t)(data_ptr + n), (int64_t)(data_len - n));
        if (r == -TESS_EINTR) continue;
        if (r < 0) {
            if (out_count) memcpy(out_count, &n, sizeof(n));
            return 1;
        }
        if (r == 0) break;
        n += (size_t)r;
    }
    if (out_count) memcpy(out_count, &n, sizeof(n));
    return 0;
}

TESS_RT_API void tess_rt_fs_close(uint32_t handle) {
    if (handle == 0u || handle > tess_linux_fds_cap) return;
    if (tess_linux_fd_modes[handle - 1u] != 0u) {
        (void)tess_sys1(TESS_SYS_close, tess_linux_fds[handle - 1u]);
        tess_linux_fds[handle - 1u] = -1;
        tess_linux_fd_modes[handle - 1u] = 0u;
    }
}

TESS_RT_API int32_t tess_rt_fs_rename(const uint8_t* old_ptr, size_t old_len, const uint8_t* new_ptr, size_t new_len) {
    char* old_p = tess_nl_cstr(old_ptr, old_len);
    char* new_p = tess_nl_cstr(new_ptr, new_len);
    if (!old_p || !new_p) {
        tess_rt_free(old_p);
        tess_rt_free(new_p);
        return 1;
    }
    int64_t rc = tess_sys4(TESS_SYS_renameat, TESS_AT_FDCWD, (int64_t)(uintptr_t)old_p, TESS_AT_FDCWD, (int64_t)(uintptr_t)new_p);
    tess_rt_free(old_p);
    tess_rt_free(new_p);
    return rc == 0 ? 0 : 1;
}

TESS_RT_API int32_t tess_rt_fs_remove(const uint8_t* path_ptr, size_t path_len) {
    char* p = tess_nl_cstr(path_ptr, path_len);
    if (!p) return 1;
    int64_t rc = tess_sys3(TESS_SYS_unlinkat, TESS_AT_FDCWD, (int64_t)(uintptr_t)p, 0);
    if (rc == -TESS_EISDIR) {
        rc = tess_sys3(TESS_SYS_unlinkat, TESS_AT_FDCWD, (int64_t)(uintptr_t)p, TESS_AT_REMOVEDIR);
    }
    tess_rt_free(p);
    return rc == 0 ? 0 : 1;
}

TESS_RT_API int32_t tess_rt_fs_mkdir(const uint8_t* path_ptr, size_t path_len) {
    if (path_len == 0u || !path_ptr) return 1;
    char* p = tess_nl_cstr(path_ptr, path_len);
    if (!p) return 1;
    int64_t rc = tess_sys3(TESS_SYS_mkdirat, TESS_AT_FDCWD, (int64_t)(uintptr_t)p, 0755);
    if (rc == -TESS_EEXIST) {
        tess_kstat_t st;
        if (tess_sys4(TESS_SYS_newfstatat, TESS_AT_FDCWD, (int64_t)(uintptr_t)p, (int64_t)(uintptr_t)&st, 0) == 0 &&
            (st.st_mode & TESS_S_IFMT) == TESS_S_IFDIR) {
            rc = 0;
        }
    }
    tess_rt_free(p);
    return rc == 0 ? 0 : 1;
}

TESS_RT_API int32_t tess_rt_fs_cwd(uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t n = 0u;
    size_t cap = 4096u;
    char* buf = (char*)tess_rt_alloc(cap);
    if (!buf) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    for (;;) {
        int64_t r = tess_sys2(TESS_SYS_getcwd, (int64_t)(uintptr_t)buf, (int64_t)cap);
        if (r > 0) break;
        if (r != -TESS_ERANGE || cap >= 1048576u) {
            tess_rt_free(buf);
            if (out_len) memcpy(out_len, &n, sizeof(n));
            return 1;
        }
        cap *= 2u;
        char* nb = (char*)tess_rt_realloc(buf, cap);
        if (!nb) {
            tess_rt_free(buf);
            if (out_len) memcpy(out_len, &n, sizeof(n));
            return 1;
        }
        buf = nb;
    }
    n = strlen(buf);
    if (out_len) memcpy(out_len, &n, sizeof(n));
    if (n > dst_len) {
        tess_rt_free(buf);
        return 3;
    }
    if (n > 0u && dst_ptr) memcpy(dst_ptr, buf, n);
    tess_rt_free(buf);
    return 0;
}

static size_t tess_linux_fmt_proc_fd(int fd, char* dst) {
    const char* pfx = "/proc/self/fd/";
    size_t n = 14u;
    memcpy(dst, pfx, n);
    char rev[16];
    size_t rn = 0u;
    unsigned u = (unsigned)fd;
    if (u == 0u) rev[rn++] = '0';
    else while (u > 0u) { rev[rn++] = (char)('0' + (u % 10u)); u /= 10u; }
    while (rn > 0u) dst[n++] = rev[--rn];
    dst[n] = '\0';
    return n;
}

TESS_RT_API int32_t tess_rt_fs_realpath(const uint8_t* path_ptr, size_t path_len, uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t n = 0u;
    if (path_len == 0u || !path_ptr) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    int64_t fd = tess_sys4(TESS_SYS_openat, TESS_AT_FDCWD, (int64_t)(uintptr_t)path, TESS_O_PATH | TESS_O_CLOEXEC, 0);
    tess_rt_free(path);
    if (fd < 0) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    char proc_fd[48];
    tess_linux_fmt_proc_fd((int)fd, proc_fd);
    char tmp[4096];
    int64_t lr = tess_sys4(TESS_SYS_readlinkat, TESS_AT_FDCWD, (int64_t)(uintptr_t)proc_fd, (int64_t)(uintptr_t)tmp, (int64_t)sizeof(tmp));
    (void)tess_sys1(TESS_SYS_close, fd);
    if (lr <= 0) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    n = (size_t)lr;
    if (out_len) memcpy(out_len, &n, sizeof(n));
    if (n > dst_len) return 3;
    if (n > 0u && dst_ptr) memcpy(dst_ptr, tmp, n);
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_readlink(const uint8_t* path_ptr, size_t path_len, uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t n = 0u;
    if (path_len == 0u || !path_ptr || !dst_ptr || dst_len == 0u) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    int64_t lr = tess_sys4(TESS_SYS_readlinkat, TESS_AT_FDCWD, (int64_t)(uintptr_t)path, (int64_t)(uintptr_t)dst_ptr, (int64_t)dst_len);
    tess_rt_free(path);
    if (lr <= 0) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    n = (size_t)lr;
    if (out_len) memcpy(out_len, &n, sizeof(n));
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_list_dir(const uint8_t* path_ptr, size_t path_len, uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t total = 0u;
    if (path_len == 0u || !path_ptr) {
        if (out_len) memcpy(out_len, &total, sizeof(total));
        return 1;
    }
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) {
        if (out_len) memcpy(out_len, &total, sizeof(total));
        return 1;
    }
    int64_t fd = tess_sys4(TESS_SYS_openat, TESS_AT_FDCWD, (int64_t)(uintptr_t)path, TESS_O_RDONLY | TESS_O_DIRECTORY | TESS_O_CLOEXEC, 0);
    tess_rt_free(path);
    if (fd < 0) {
        if (out_len) memcpy(out_len, &total, sizeof(total));
        return 1;
    }
    uint8_t dbuf[4096];
    int overflow = 0;
    for (;;) {
        int64_t nr = tess_sys3(TESS_SYS_getdents64, fd, (int64_t)(uintptr_t)dbuf, (int64_t)sizeof(dbuf));
        if (nr <= 0) break;
        size_t pos = 0u;
        while (pos + 19u <= (size_t)nr) {
            uint16_t reclen = 0u;
            memcpy(&reclen, dbuf + pos + 16u, 2u);
            if (reclen < 19u || pos + reclen > (size_t)nr) break;
            const char* name = (const char*)(dbuf + pos + 19u);
            if (!((name[0] == '.' && name[1] == '\0') || (name[0] == '.' && name[1] == '.' && name[2] == '\0'))) {
                size_t nlen = strlen(name);
                if (!overflow && total + nlen + 1u <= dst_len && dst_ptr) {
                    memcpy(dst_ptr + total, name, nlen);
                    dst_ptr[total + nlen] = 0u;
                } else {
                    overflow = 1;
                }
                total += nlen + 1u;
            }
            pos += reclen;
        }
    }
    (void)tess_sys1(TESS_SYS_close, fd);
    if (out_len) memcpy(out_len, &total, sizeof(total));
    return overflow ? 3 : 0;
}

TESS_RT_API int32_t tess_rt_fs_chmod(const uint8_t* path_ptr, size_t path_len, uint32_t mode) {
    char* p = tess_nl_cstr(path_ptr, path_len);
    if (!p) return 1;
    int64_t rc = tess_sys4(TESS_SYS_fchmodat, TESS_AT_FDCWD, (int64_t)(uintptr_t)p, (int64_t)mode, 0);
    tess_rt_free(p);
    return rc == 0 ? 0 : 1;
}

TESS_RT_API int32_t tess_rt_fs_symlink(const uint8_t* target_ptr, size_t target_len, const uint8_t* link_ptr, size_t link_len) {
    char* t = tess_nl_cstr(target_ptr, target_len);
    char* lp = tess_nl_cstr(link_ptr, link_len);
    if (!t || !lp) {
        tess_rt_free(t);
        tess_rt_free(lp);
        return 1;
    }
    int64_t rc = tess_sys3(TESS_SYS_symlinkat, (int64_t)(uintptr_t)t, TESS_AT_FDCWD, (int64_t)(uintptr_t)lp);
    tess_rt_free(t);
    tess_rt_free(lp);
    return rc == 0 ? 0 : 1;
}

/* ---- Process (Direct Linux Syscalls: clone + execve + PATH + wait4) ---- */

static char** tess_linux_build_child_envp(const uint8_t* env_ptr, size_t env_len) {
    if (!env_ptr || env_len == 0u) return tess_linux_envp;
    size_t count = 0u;
    size_t cap = 64u;
    char** entries = (char**)tess_rt_alloc(cap * sizeof(char*));
    if (!entries) return tess_linux_envp;
    if (tess_linux_envp) {
        for (char** ep = tess_linux_envp; *ep != NULL; ep++) {
            if (count + 2u >= cap) {
                cap *= 2u;
                char** ne = (char**)tess_rt_realloc(entries, cap * sizeof(char*));
                if (!ne) break;
                entries = ne;
            }
            size_t sl = strlen(*ep);
            entries[count++] = tess_nl_cstr((const uint8_t*)*ep, sl);
        }
    }
    size_t pos = 0u;
    while (pos < env_len) {
        size_t start = pos;
        while (pos < env_len && env_ptr[pos] != 0u) pos++;
        size_t elen = pos - start;
        if (elen > 0u) {
            char* entry = tess_nl_cstr(env_ptr + start, elen);
            if (entry) {
                if (entry[0] == '!' && elen > 1u) {
                    const char* k = entry + 1;
                    size_t kl = elen - 1u;
                    size_t w = 0u;
                    for (size_t r = 0u; r < count; r++) {
                        if (memcmp(entries[r], k, kl) == 0 && entries[r][kl] == '=') {
                            tess_rt_free(entries[r]);
                        } else {
                            entries[w++] = entries[r];
                        }
                    }
                    count = w;
                    tess_rt_free(entry);
                } else {
                    char* eq = tess_nl_strchr(entry, '=');
                    if (eq && eq > entry) {
                        size_t kl = (size_t)(eq - entry);
                        int replaced = 0;
                        size_t w = 0u;
                        for (size_t r = 0u; r < count; r++) {
                            if (memcmp(entries[r], entry, kl) == 0 && entries[r][kl] == '=') {
                                tess_rt_free(entries[r]);
                                if (!replaced) { entries[w++] = entry; replaced = 1; }
                            } else {
                                entries[w++] = entries[r];
                            }
                        }
                        count = w;
                        if (!replaced) {
                            if (count + 2u >= cap) {
                                cap *= 2u;
                                char** ne = (char**)tess_rt_realloc(entries, cap * sizeof(char*));
                                if (ne) entries = ne;
                            }
                            if (count + 1u < cap) entries[count++] = entry;
                            else tess_rt_free(entry);
                        }
                    } else {
                        tess_rt_free(entry);
                    }
                }
            }
        }
        if (pos < env_len) pos++;
    }
    entries[count] = NULL;
    return entries;
}

static TESS_NORETURN void tess_linux_execvp(char* const* argv, char* const* envp) {
    static char* empty_env[1] = { NULL };
    char* const* eff_env = envp ? envp : empty_env;
    const char* prog = argv[0];
    if (!prog || prog[0] == '\0') {
        (void)tess_sys1(TESS_SYS_exit_group, 127);
        tess_trap();
    }
    if (tess_nl_strchr(prog, '/') != NULL) {
        (void)tess_sys3(TESS_SYS_execve, (int64_t)(uintptr_t)prog, (int64_t)(uintptr_t)argv, (int64_t)(uintptr_t)eff_env);
        (void)tess_sys1(TESS_SYS_exit_group, 127);
        tess_trap();
    }
    const char* path_val = NULL;
    for (char* const* ep = eff_env; *ep != NULL; ep++) {
        if (memcmp(*ep, "PATH=", 5u) == 0) {
            path_val = *ep + 5u;
            break;
        }
    }
    if (!path_val) path_val = "/usr/local/bin:/usr/bin:/bin";
    size_t prog_len = strlen(prog);
    char cand[4096];
    const char* cur = path_val;
    for (;;) {
        const char* colon = tess_nl_strchr(cur, ':');
        size_t dlen = colon ? (size_t)(colon - cur) : strlen(cur);
        if (dlen + 1u + prog_len + 1u < sizeof(cand)) {
            size_t off = 0u;
            if (dlen == 0u) {
                cand[off++] = '.';
            } else {
                memcpy(cand, cur, dlen);
                off = dlen;
            }
            if (cand[off - 1u] != '/') cand[off++] = '/';
            memcpy(cand + off, prog, prog_len);
            cand[off + prog_len] = '\0';
            (void)tess_sys3(TESS_SYS_execve, (int64_t)(uintptr_t)cand, (int64_t)(uintptr_t)argv, (int64_t)(uintptr_t)eff_env);
        }
        if (!colon) break;
        cur = colon + 1;
    }
    (void)tess_sys1(TESS_SYS_exit_group, 127);
    tess_trap();
}

static int64_t tess_linux_fork(void) {
    return tess_sys5(TESS_SYS_clone, TESS_SIGCHLD, 0, 0, 0, 0);
}

static void tess_linux_dup2(int oldfd, int newfd) {
    if (oldfd != newfd) {
        (void)tess_sys3(TESS_SYS_dup3, oldfd, newfd, 0);
    }
}

static int32_t tess_linux_decode_wstatus(int wstatus) {
    if ((wstatus & 0x7F) == 0) return (int32_t)((wstatus >> 8) & 0xFF);
    if (((wstatus & 0x7F) + 1) >> 1 > 0) return (int32_t)(128 + (wstatus & 0x7F));
    return -1;
}

TESS_RT_API int32_t tess_rt_proc_run_ext(
    const uint8_t* args_ptr, size_t args_len,
    const uint8_t* cwd_ptr, size_t cwd_len,
    const uint8_t* env_ptr, size_t env_len,
    const uint8_t* in_ptr, size_t in_len,
    uint8_t* out_ptr, size_t out_len,
    uint8_t* err_ptr, size_t err_len,
    uint8_t capture, void* out_meta) {
    if (!out_meta) return 1;
    char* copy = NULL;
    char** argv = NULL;
    if (tess_nl_parse_argv(args_ptr, args_len, &copy, &argv) != 0) return 1;
    char* cwd_s = (cwd_len > 0u && cwd_ptr) ? tess_nl_cstr(cwd_ptr, cwd_len) : NULL;
    if (cwd_len > 0u && cwd_ptr && !cwd_s) {
        tess_rt_free(argv);
        tess_rt_free(copy);
        return 1;
    }
    int has_in = (in_len > 0u && in_ptr) ? 1 : 0;
    int do_cap = capture ? 1 : 0;
    int32_t in_pipe[2] = { -1, -1 };
    int32_t out_pipe[2] = { -1, -1 };
    int32_t err_pipe[2] = { -1, -1 };
    if (has_in && tess_sys2(TESS_SYS_pipe2, (int64_t)(uintptr_t)in_pipe, 0) != 0) {
        tess_rt_free(cwd_s); tess_rt_free(argv); tess_rt_free(copy);
        return 1;
    }
    if (do_cap) {
        if (tess_sys2(TESS_SYS_pipe2, (int64_t)(uintptr_t)out_pipe, 0) != 0 ||
            tess_sys2(TESS_SYS_pipe2, (int64_t)(uintptr_t)err_pipe, 0) != 0) {
            if (in_pipe[0] >= 0) { tess_sys1(TESS_SYS_close, in_pipe[0]); tess_sys1(TESS_SYS_close, in_pipe[1]); }
            if (out_pipe[0] >= 0) { tess_sys1(TESS_SYS_close, out_pipe[0]); tess_sys1(TESS_SYS_close, out_pipe[1]); }
            if (err_pipe[0] >= 0) { tess_sys1(TESS_SYS_close, err_pipe[0]); tess_sys1(TESS_SYS_close, err_pipe[1]); }
            tess_rt_free(cwd_s); tess_rt_free(argv); tess_rt_free(copy);
            return 1;
        }
    }
    int64_t pid = tess_linux_fork();
    if (pid < 0) {
        if (in_pipe[0] >= 0) { tess_sys1(TESS_SYS_close, in_pipe[0]); tess_sys1(TESS_SYS_close, in_pipe[1]); }
        if (out_pipe[0] >= 0) { tess_sys1(TESS_SYS_close, out_pipe[0]); tess_sys1(TESS_SYS_close, out_pipe[1]); }
        if (err_pipe[0] >= 0) { tess_sys1(TESS_SYS_close, err_pipe[0]); tess_sys1(TESS_SYS_close, err_pipe[1]); }
        tess_rt_free(cwd_s); tess_rt_free(argv); tess_rt_free(copy);
        return 1;
    }
    if (pid == 0) {
        if (has_in) {
            tess_linux_dup2(in_pipe[0], 0);
            tess_sys1(TESS_SYS_close, in_pipe[0]);
            tess_sys1(TESS_SYS_close, in_pipe[1]);
        }
        if (do_cap) {
            tess_linux_dup2(out_pipe[1], 1);
            tess_linux_dup2(err_pipe[1], 2);
            tess_sys1(TESS_SYS_close, out_pipe[0]);
            tess_sys1(TESS_SYS_close, out_pipe[1]);
            tess_sys1(TESS_SYS_close, err_pipe[0]);
            tess_sys1(TESS_SYS_close, err_pipe[1]);
        }
        if (cwd_s && tess_sys1(TESS_SYS_chdir, (int64_t)(uintptr_t)cwd_s) != 0) {
            (void)tess_sys1(TESS_SYS_exit_group, 126);
        }
        char** cenv = tess_linux_build_child_envp(env_ptr, env_len);
        tess_linux_execvp(argv, cenv);
    }
    if (has_in) {
        tess_sys1(TESS_SYS_close, in_pipe[0]);
        int64_t fl = tess_sys3(TESS_SYS_fcntl, in_pipe[1], 3 /* F_GETFL */, 0);
        if (fl >= 0) (void)tess_sys3(TESS_SYS_fcntl, in_pipe[1], 4 /* F_SETFL */, fl | TESS_O_NONBLOCK);
    }
    if (do_cap) {
        tess_sys1(TESS_SYS_close, out_pipe[1]);
        tess_sys1(TESS_SYS_close, err_pipe[1]);
    }
    uint64_t out_n = 0ULL;
    uint64_t err_n = 0ULL;
    size_t in_off = 0u;
    int in_fd = has_in ? in_pipe[1] : -1;
    int out_fd = do_cap ? out_pipe[0] : -1;
    int err_fd = do_cap ? err_pipe[0] : -1;
    uint8_t sink[1024];
    while (in_fd >= 0 || out_fd >= 0 || err_fd >= 0) {
        tess_pollfd_t pfds[3];
        int nfds = 0;
        int in_idx = -1, out_idx = -1, err_idx = -1;
        if (in_fd >= 0) { in_idx = nfds; pfds[nfds].fd = in_fd; pfds[nfds].events = TESS_POLLOUT; pfds[nfds].revents = 0; nfds++; }
        if (out_fd >= 0) { out_idx = nfds; pfds[nfds].fd = out_fd; pfds[nfds].events = TESS_POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (err_fd >= 0) { err_idx = nfds; pfds[nfds].fd = err_fd; pfds[nfds].events = TESS_POLLIN; pfds[nfds].revents = 0; nfds++; }
        int64_t prc = tess_sys5(TESS_SYS_ppoll, (int64_t)(uintptr_t)pfds, nfds, 0, 0, 8);
        if (prc < 0) {
            if (prc == -TESS_EINTR) continue;
            break;
        }
        if (in_idx >= 0 && (pfds[in_idx].revents & (TESS_POLLOUT | TESS_POLLERR | TESS_POLLHUP))) {
            size_t rem = in_len - in_off;
            tess_k_sigaction_t ign = { 1u, 0u, 0u, 0u };
            tess_k_sigaction_t old = { 0u, 0u, 0u, 0u };
            (void)tess_sys4(TESS_SYS_rt_sigaction, TESS_SIGPIPE, (int64_t)(uintptr_t)&ign, (int64_t)(uintptr_t)&old, 8);
            int64_t w = (rem > 0u) ? tess_sys3(TESS_SYS_write, in_fd, (int64_t)(uintptr_t)(in_ptr + in_off), (int64_t)rem) : 0;
            (void)tess_sys4(TESS_SYS_rt_sigaction, TESS_SIGPIPE, (int64_t)(uintptr_t)&old, 0, 8);
            if (w > 0) {
                in_off += (size_t)w;
                if (in_off >= in_len) { tess_sys1(TESS_SYS_close, in_fd); in_fd = -1; }
            } else if (w == -TESS_EAGAIN || w == -TESS_EINTR) {
                /* retry */
            } else {
                tess_sys1(TESS_SYS_close, in_fd);
                in_fd = -1;
            }
        }
        if (out_idx >= 0 && (pfds[out_idx].revents & (TESS_POLLIN | TESS_POLLHUP | TESS_POLLERR))) {
            int64_t r = tess_sys3(TESS_SYS_read, out_fd, (int64_t)(uintptr_t)sink, (int64_t)sizeof(sink));
            if (r > 0) {
                if (out_ptr && out_n < (uint64_t)out_len) {
                    uint64_t avail = (uint64_t)out_len - out_n;
                    uint64_t take = (uint64_t)r < avail ? (uint64_t)r : avail;
                    memcpy(out_ptr + (size_t)out_n, sink, (size_t)take);
                    out_n += take;
                }
            } else if (r == -TESS_EINTR) {
                /* retry */
            } else {
                tess_sys1(TESS_SYS_close, out_fd);
                out_fd = -1;
            }
        }
        if (err_idx >= 0 && (pfds[err_idx].revents & (TESS_POLLIN | TESS_POLLHUP | TESS_POLLERR))) {
            int64_t r = tess_sys3(TESS_SYS_read, err_fd, (int64_t)(uintptr_t)sink, (int64_t)sizeof(sink));
            if (r > 0) {
                if (err_ptr && err_n < (uint64_t)err_len) {
                    uint64_t avail = (uint64_t)err_len - err_n;
                    uint64_t take = (uint64_t)r < avail ? (uint64_t)r : avail;
                    memcpy(err_ptr + (size_t)err_n, sink, (size_t)take);
                    err_n += take;
                }
            } else if (r == -TESS_EINTR) {
                /* retry */
            } else {
                tess_sys1(TESS_SYS_close, err_fd);
                err_fd = -1;
            }
        }
    }
    if (in_fd >= 0) tess_sys1(TESS_SYS_close, in_fd);
    if (out_fd >= 0) tess_sys1(TESS_SYS_close, out_fd);
    if (err_fd >= 0) tess_sys1(TESS_SYS_close, err_fd);
    int wstatus = 0;
    tess_rusage_t ru;
    memset(&ru, 0, sizeof(ru));
    while (tess_sys4(TESS_SYS_wait4, pid, (int64_t)(uintptr_t)&wstatus, 0, (int64_t)(uintptr_t)&ru) == -TESS_EINTR) {}
    tess_rt_free(cwd_s);
    tess_rt_free(argv);
    tess_rt_free(copy);
    int32_t exit_code = tess_linux_decode_wstatus(wstatus);
    uint64_t rss_kb = (ru.ru_maxrss > 0) ? (uint64_t)ru.ru_maxrss : 0ULL;
    int32_t pad = 0;
    uint8_t* meta = (uint8_t*)out_meta;
    memcpy(meta + 0u, &exit_code, 4u);
    memcpy(meta + 4u, &pad, 4u);
    memcpy(meta + 8u, &out_n, 8u);
    memcpy(meta + 16u, &err_n, 8u);
    memcpy(meta + 24u, &rss_kb, 8u);
    return 0;
}

TESS_RT_API int32_t tess_rt_proc_spawn_files(
    const uint8_t* args_ptr, size_t args_len,
    const uint8_t* cwd_ptr, size_t cwd_len,
    const uint8_t* env_ptr, size_t env_len,
    const uint8_t* out_path_ptr, size_t out_path_len,
    const uint8_t* err_path_ptr, size_t err_path_len,
    void* out_pid) {
    int64_t pid_out = 0;
    char* copy = NULL;
    char** argv = NULL;
    if (tess_nl_parse_argv(args_ptr, args_len, &copy, &argv) != 0) {
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
    char* cwd_s = (cwd_len > 0u && cwd_ptr) ? tess_nl_cstr(cwd_ptr, cwd_len) : NULL;
    char* out_s = (out_path_len > 0u && out_path_ptr) ? tess_nl_cstr(out_path_ptr, out_path_len) : NULL;
    char* err_s = (err_path_len > 0u && err_path_ptr) ? tess_nl_cstr(err_path_ptr, err_path_len) : NULL;
    if ((cwd_len > 0u && cwd_ptr && !cwd_s) ||
        (out_path_len > 0u && out_path_ptr && !out_s) ||
        (err_path_len > 0u && err_path_ptr && !err_s)) {
        tess_rt_free(err_s); tess_rt_free(out_s); tess_rt_free(cwd_s);
        tess_rt_free(argv); tess_rt_free(copy);
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
    int64_t pid = tess_linux_fork();
    if (pid < 0) {
        tess_rt_free(err_s); tess_rt_free(out_s); tess_rt_free(cwd_s);
        tess_rt_free(argv); tess_rt_free(copy);
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
    if (pid == 0) {
        if (out_s && err_s && strcmp(out_s, err_s) == 0) {
            int64_t fd = tess_sys4(TESS_SYS_openat, TESS_AT_FDCWD, (int64_t)(uintptr_t)out_s, TESS_O_WRONLY | TESS_O_CREAT | TESS_O_TRUNC, 0644);
            if (fd >= 0) {
                tess_linux_dup2((int)fd, 1);
                tess_linux_dup2((int)fd, 2);
                tess_sys1(TESS_SYS_close, fd);
            }
        } else {
            if (out_s) {
                int64_t fd = tess_sys4(TESS_SYS_openat, TESS_AT_FDCWD, (int64_t)(uintptr_t)out_s, TESS_O_WRONLY | TESS_O_CREAT | TESS_O_TRUNC, 0644);
                if (fd >= 0) { tess_linux_dup2((int)fd, 1); tess_sys1(TESS_SYS_close, fd); }
            }
            if (err_s) {
                int64_t fd = tess_sys4(TESS_SYS_openat, TESS_AT_FDCWD, (int64_t)(uintptr_t)err_s, TESS_O_WRONLY | TESS_O_CREAT | TESS_O_TRUNC, 0644);
                if (fd >= 0) { tess_linux_dup2((int)fd, 2); tess_sys1(TESS_SYS_close, fd); }
            }
        }
        if (cwd_s && tess_sys1(TESS_SYS_chdir, (int64_t)(uintptr_t)cwd_s) != 0) {
            (void)tess_sys1(TESS_SYS_exit_group, 126);
        }
        char** cenv = tess_linux_build_child_envp(env_ptr, env_len);
        tess_linux_execvp(argv, cenv);
    }
    tess_rt_free(err_s); tess_rt_free(out_s); tess_rt_free(cwd_s);
    tess_rt_free(argv); tess_rt_free(copy);
    pid_out = pid;
    if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
    return 0;
}

TESS_RT_API int32_t tess_rt_proc_spawn(
    const uint8_t* args_ptr, size_t args_len,
    const uint8_t* cwd_ptr, size_t cwd_len,
    const uint8_t* env_ptr, size_t env_len,
    const uint8_t* log_ptr, size_t log_len,
    void* out_pid) {
    return tess_rt_proc_spawn_files(args_ptr, args_len, cwd_ptr, cwd_len, env_ptr, env_len, log_ptr, log_len, log_ptr, log_len, out_pid);
}

TESS_RT_API int32_t tess_rt_proc_kill(int64_t pid) {
    if (pid <= 0) return 1;
    return tess_sys2(TESS_SYS_kill, pid, TESS_SIGTERM) == 0 ? 0 : 1;
}

TESS_RT_API int32_t tess_rt_proc_wait(int64_t pid, void* out_exit) {
    int32_t exit_code = -1;
    if (pid <= 0) {
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 1;
    }
    int wstatus = 0;
    int64_t r;
    do {
        r = tess_sys4(TESS_SYS_wait4, pid, (int64_t)(uintptr_t)&wstatus, 0, 0);
    } while (r == -TESS_EINTR);
    if (r < 0) {
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 1;
    }
    exit_code = tess_linux_decode_wstatus(wstatus);
    if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
    return 0;
}

TESS_RT_API int32_t tess_rt_proc_wait_any(void* out_pid, void* out_exit) {
    int64_t pid_out = 0;
    int32_t exit_code = -1;
    int wstatus = 0;
    int64_t r;
    do {
        r = tess_sys4(TESS_SYS_wait4, -1, (int64_t)(uintptr_t)&wstatus, 0, 0);
    } while (r == -TESS_EINTR);
    if (r < 0) {
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 1;
    }
    pid_out = r;
    exit_code = tess_linux_decode_wstatus(wstatus);
    if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
    if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
    return 0;
}

/* ---- OS Threads (`SYS_clone` + `CLONE_SETTLS` + `CLONE_CHILD_CLEARTID`) ---- */

#define TESS_LINUX_THREAD_STACK_SZ (2u * 1024u * 1024u)

typedef struct tess_linux_thread {
    void (*entry)(uint8_t*);
    void* arg;
    uint64_t tid;
    uint32_t ctid;       /* cleared & futex-woken by kernel on thread exit */
    uint32_t detach_st;  /* 0=joinable, 1=detached, 2=exited */
    void* stack_map;
    size_t stack_map_sz;
    void* tls_map;
    size_t tls_map_sz;
} tess_linux_thread_t;

extern void tess_linux_unmap_and_exit(void* map_base, size_t map_sz);
extern int64_t tess_linux_clone_asm(
    uint64_t flags,
    void* child_stack,
    uint32_t* ptid,
    void* newtls,
    uint32_t* ctid,
    void (*fn)(tess_linux_thread_t*),
    tess_linux_thread_t* th);

#if defined(__x86_64__)
__asm__(
    ".text\n"
    ".globl tess_linux_unmap_and_exit\n"
    ".type tess_linux_unmap_and_exit, @function\n"
    "tess_linux_unmap_and_exit:\n"
    "    movl $11, %eax\n"      /* SYS_munmap(rdi, rsi) */
    "    syscall\n"
    "    xorl %edi, %edi\n"
    "    movl $60, %eax\n"      /* SYS_exit(0) */
    "    syscall\n"
    "    ud2\n"
    ".size tess_linux_unmap_and_exit, .-tess_linux_unmap_and_exit\n"
    ".globl tess_linux_clone_asm\n"
    ".type tess_linux_clone_asm, @function\n"
    "tess_linux_clone_asm:\n"
    /* Args: rdi=flags, rsi=child_stack, rdx=ptid, rcx=newtls, r8=ctid, r9=fn, 8(%rsp)=th */
    "    movq 8(%rsp), %rax\n"
    "    subq $16, %rsi\n"
    "    movq %r9, 0(%rsi)\n"   /* child_stack[0] = fn */
    "    movq %rax, 8(%rsi)\n"  /* child_stack[1] = th */
    /* x86_64 SYS_clone(rdi=flags, rsi=stack, rdx=ptid, r10=ctid, r8=newtls) */
    "    movq %r8, %r10\n"
    "    movq %rcx, %r8\n"
    "    movl $56, %eax\n"
    "    syscall\n"
    "    testq %rax, %rax\n"
    "    jnz 1f\n"
    "    xorl %ebp, %ebp\n"
    "    popq %rax\n"           /* fn */
    "    popq %rdi\n"           /* th */
    "    call *%rax\n"
    "    xorl %edi, %edi\n"
    "    movl $60, %eax\n"
    "    syscall\n"
    "    ud2\n"
    "1:\n"
    "    ret\n"
    ".size tess_linux_clone_asm, .-tess_linux_clone_asm\n"
);
#elif defined(__aarch64__)
__asm__(
    ".text\n"
    ".globl tess_linux_unmap_and_exit\n"
    ".type tess_linux_unmap_and_exit, %function\n"
    "tess_linux_unmap_and_exit:\n"
    "    mov x8, #215\n"        /* SYS_munmap(x0, x1) */
    "    svc #0\n"
    "    mov x0, #0\n"
    "    mov x8, #93\n"         /* SYS_exit(0) */
    "    svc #0\n"
    "    brk #0\n"
    ".size tess_linux_unmap_and_exit, .-tess_linux_unmap_and_exit\n"
    ".globl tess_linux_clone_asm\n"
    ".type tess_linux_clone_asm, %function\n"
    "tess_linux_clone_asm:\n"
    /* Args: x0=flags, x1=child_stack, x2=ptid, x3=newtls, x4=ctid, x5=fn, x6=th */
    "    sub x1, x1, #16\n"
    "    stp x5, x6, [x1]\n"
    /* aarch64 SYS_clone(x0=flags, x1=stack, x2=ptid, x3=newtls, x4=ctid) */
    "    mov x8, #220\n"
    "    svc #0\n"
    "    cbnz x0, 1f\n"
    "    mov x29, #0\n"
    "    ldp x9, x0, [sp], #16\n"
    "    blr x9\n"
    "    mov x0, #0\n"
    "    mov x8, #93\n"
    "    svc #0\n"
    "    brk #0\n"
    "1:\n"
    "    ret\n"
    ".size tess_linux_clone_asm, .-tess_linux_clone_asm\n"
);
#endif

static void tess_linux_thread_entry(tess_linux_thread_t* th) {
    tess_rt_tls_tid = th->tid;
    th->entry((uint8_t*)th->arg);
    if (tess_rt_ev_heads_buf) {
        tess_rt_free(tess_rt_ev_heads_buf);
        tess_rt_ev_heads_buf = NULL;
        tess_rt_ev_heads_cap = 0u;
    }
    uint32_t prev = tess_rt_atomic_xchg_u32(&th->detach_st, 2u, 3u);
    if (prev == 1u) {
        /* Detached before exit: free metadata & TLS, then self-unmap stack in registers */
        void* stk = th->stack_map;
        size_t stk_sz = th->stack_map_sz;
        void* tls = th->tls_map;
        size_t tls_sz = th->tls_map_sz;
        tess_rt_free(th);
        if (tls) tess_rt_vmem_unmap(tls, tls_sz);
        tess_linux_unmap_and_exit(stk, stk_sz);
    }
}

TESS_RT_API int32_t tess_rt_thread_spawn(void (*entry)(uint8_t*), void* arg, void* out_handle) {
    uint64_t zero = 0u;
    if (!entry) {
        if (out_handle) memcpy(out_handle, &zero, sizeof(zero));
        return 1;
    }
    (void)tess_rt_thread_current_id();
    tess_linux_thread_t* th = (tess_linux_thread_t*)tess_rt_calloc(1u, sizeof(tess_linux_thread_t));
    if (!th) {
        if (out_handle) memcpy(out_handle, &zero, sizeof(zero));
        return 1;
    }
    size_t guard = tess_linux_pagesz;
    size_t stk_total = TESS_LINUX_THREAD_STACK_SZ + guard;
    uint8_t* stk_raw = tess_rt_vmem_map(stk_total);
    if (!stk_raw) {
        tess_rt_free(th);
        if (out_handle) memcpy(out_handle, &zero, sizeof(zero));
        return 1;
    }
    (void)tess_rt_vmem_protect(stk_raw, guard, 0u);
    void* tls_base = NULL;
    size_t tls_sz = 0u;
    void* tp = tess_linux_alloc_tls(&tls_base, &tls_sz);

    th->entry = entry;
    th->arg = arg;
    th->tid = tess_rt_atomic_rmw_u64(&tess_rt_next_tid, 0u, 1u, 0u);
    th->ctid = 1u; /* non-zero until kernel overwrites with real tid and clears on exit */
    th->detach_st = 0u;
    th->stack_map = stk_raw;
    th->stack_map_sz = stk_total;
    th->tls_map = tls_base;
    th->tls_map_sz = tls_sz;

    uint8_t* stk_top = (uint8_t*)(((uintptr_t)(stk_raw + stk_total)) & ~(uintptr_t)15u);
    uint64_t flags = (uint64_t)(
        TESS_CLONE_VM | TESS_CLONE_FS | TESS_CLONE_FILES | TESS_CLONE_SIGHAND |
        TESS_CLONE_THREAD | TESS_CLONE_SYSVSEM | TESS_CLONE_SETTLS |
        TESS_CLONE_PARENT_SETTID | TESS_CLONE_CHILD_CLEARTID);
    int64_t r = tess_linux_clone_asm(flags, stk_top, &th->ctid, tp, &th->ctid, tess_linux_thread_entry, th);
    if (r < 0) {
        tess_rt_vmem_unmap(tls_base, tls_sz);
        tess_rt_vmem_unmap(stk_raw, stk_total);
        tess_rt_free(th);
        if (out_handle) memcpy(out_handle, &zero, sizeof(zero));
        return 1;
    }
    uint64_t handle = (uint64_t)(uintptr_t)th;
    if (out_handle) memcpy(out_handle, &handle, sizeof(handle));
    return 0;
}

TESS_RT_API int32_t tess_rt_thread_join(uint64_t handle) {
    if (handle == 0u) return 1;
    tess_linux_thread_t* th = (tess_linux_thread_t*)(uintptr_t)handle;
    /* CLONE_CHILD_CLEARTID wakes via shared FUTEX_WAKE (not FUTEX_WAKE_PRIVATE). */
    for (;;) {
        uint32_t cur = tess_rt_atomic_load_u32(&th->ctid, 1u);
        if (cur == 0u) break;
        (void)tess_sys6(TESS_SYS_futex, (int64_t)(uintptr_t)&th->ctid, TESS_FUTEX_WAIT, (int64_t)cur, 0, 0, 0);
    }
    if (th->tls_map) tess_rt_vmem_unmap(th->tls_map, th->tls_map_sz);
    if (th->stack_map) tess_rt_vmem_unmap(th->stack_map, th->stack_map_sz);
    tess_rt_free(th);
    return 0;
}

TESS_RT_API int32_t tess_rt_thread_detach(uint64_t handle) {
    if (handle == 0u) return 1;
    tess_linux_thread_t* th = (tess_linux_thread_t*)(uintptr_t)handle;
    uint32_t prev = tess_rt_atomic_xchg_u32(&th->detach_st, 1u, 3u);
    if (prev == 2u) {
        /* Thread already exited: wait for kernel ctid clear (shared FUTEX_WAKE) then reclaim */
        for (;;) {
            uint32_t cur = tess_rt_atomic_load_u32(&th->ctid, 1u);
            if (cur == 0u) break;
            (void)tess_sys6(TESS_SYS_futex, (int64_t)(uintptr_t)&th->ctid, TESS_FUTEX_WAIT, (int64_t)cur, 0, 0, 0);
        }
        if (th->tls_map) tess_rt_vmem_unmap(th->tls_map, th->tls_map_sz);
        if (th->stack_map) tess_rt_vmem_unmap(th->stack_map, th->stack_map_sz);
        tess_rt_free(th);
    }
    return 0;
}

TESS_RT_API void tess_rt_thread_yield(void) {
    (void)tess_sys0(TESS_SYS_sched_yield);
}

/* ---- Futex Wait / Wake ---- */

TESS_RT_API int32_t tess_rt_futex_wait(void* addr, uint32_t expected, int64_t timeout_ns) {
    if (!addr) return 0;
    tess_timespec_t ts;
    const tess_timespec_t* ts_ptr = NULL;
    if (timeout_ns >= 0) {
        ts.tv_sec = timeout_ns / 1000000000LL;
        ts.tv_nsec = timeout_ns % 1000000000LL;
        ts_ptr = &ts;
    }
    int64_t rc = tess_sys6(
        TESS_SYS_futex, (int64_t)(uintptr_t)addr, TESS_FUTEX_WAIT_PRIVATE,
        (int64_t)expected, (int64_t)(uintptr_t)ts_ptr, 0, 0);
    return (rc == -TESS_ETIMEDOUT) ? 1 : 0;
}

TESS_RT_API void tess_rt_futex_wake(void* addr, uint32_t count) {
    if (!addr || count == 0u) return;
    int32_t n = (count > (uint32_t)INT_MAX) ? INT_MAX : (int32_t)count;
    (void)tess_sys6(TESS_SYS_futex, (int64_t)(uintptr_t)addr, TESS_FUTEX_WAKE_PRIVATE, n, 0, 0, 0);
}

/* ---- Readiness Polling & Non-blocking Pipes ---- */

typedef struct tess_nl_poll_event {
    uint64_t token;
    uint32_t events;
    uint32_t pad;
} tess_nl_poll_event_t;

TESS_RT_API int32_t tess_rt_poll_fd2(int32_t fd, uint32_t events, int32_t wake_fd, int64_t timeout_ms) {
    tess_pollfd_t pfds[2];
    int nfds = 0;
    int fd_idx = -1, wake_idx = -1;
    if (fd >= 0) {
        fd_idx = nfds;
        pfds[nfds].fd = fd;
        int16_t ev = 0;
        if (events & 1u) ev |= TESS_POLLIN;
        if (events & 2u) ev |= TESS_POLLOUT;
        pfds[nfds].events = ev;
        pfds[nfds].revents = 0;
        nfds++;
    }
    if (wake_fd >= 0) {
        wake_idx = nfds;
        pfds[nfds].fd = wake_fd;
        pfds[nfds].events = TESS_POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
    }
    tess_timespec_t ts;
    const tess_timespec_t* ts_ptr = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000LL;
        ts.tv_nsec = (timeout_ms % 1000LL) * 1000000LL;
        ts_ptr = &ts;
    }
    int64_t rc = tess_sys5(TESS_SYS_ppoll, (int64_t)(uintptr_t)pfds, nfds, (int64_t)(uintptr_t)ts_ptr, 0, 8);
    if (rc < 0) return (rc == -TESS_EINTR) ? 0 : -1;
    if (rc == 0) return 0;
    int32_t out = 0;
    if (fd_idx >= 0 && pfds[fd_idx].revents != 0) out |= 1;
    if (wake_idx >= 0 && pfds[wake_idx].revents != 0) out |= 2;
    return out;
}

TESS_RT_API int32_t tess_rt_poll_create(void) {
    int64_t r = tess_sys1(TESS_SYS_epoll_create1, TESS_EPOLL_CLOEXEC);
    return r < 0 ? -1 : (int32_t)r;
}

TESS_RT_API void tess_rt_poll_destroy(int32_t pfd) {
    if (pfd >= 0) (void)tess_sys1(TESS_SYS_close, pfd);
}

TESS_RT_API int32_t tess_rt_poll_add(int32_t pfd, int32_t fd, uint32_t events, uint64_t token) {
    tess_epoll_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.data = token;
    if (events & 1u) ev.events |= TESS_EPOLLIN;
    if (events & 2u) ev.events |= TESS_EPOLLOUT;
    int64_t r = tess_sys4(TESS_SYS_epoll_ctl, pfd, TESS_EPOLL_CTL_ADD, fd, (int64_t)(uintptr_t)&ev);
    if (r == 0) return 0;
    if (r == -TESS_EEXIST && tess_sys4(TESS_SYS_epoll_ctl, pfd, TESS_EPOLL_CTL_MOD, fd, (int64_t)(uintptr_t)&ev) == 0) return 0;
    return 1;
}

TESS_RT_API int32_t tess_rt_poll_del(int32_t pfd, int32_t fd) {
    return tess_sys4(TESS_SYS_epoll_ctl, pfd, TESS_EPOLL_CTL_DEL, fd, 0) == 0 ? 0 : 1;
}

TESS_RT_API int32_t tess_rt_poll_wait(int32_t pfd, void* out_events, uint32_t max_events, int64_t timeout_ms) {
    if (!out_events || max_events == 0u) return 0;
    uint32_t cap = max_events > 64u ? 64u : max_events;
    tess_epoll_event_t evs[64];
    int32_t tms = -1;
    if (timeout_ms >= 0) tms = (timeout_ms > (int64_t)INT_MAX) ? INT_MAX : (int32_t)timeout_ms;
    int64_t n = tess_sys6(TESS_SYS_epoll_pwait, pfd, (int64_t)(uintptr_t)evs, (int64_t)cap, tms, 0, 8);
    if (n < 0) return (n == -TESS_EINTR) ? 0 : -1;
    tess_nl_poll_event_t* out = (tess_nl_poll_event_t*)out_events;
    for (int64_t i = 0; i < n; i++) {
        uint32_t mask = 0u;
        if (evs[i].events & TESS_EPOLLIN) mask |= 1u;
        if (evs[i].events & TESS_EPOLLOUT) mask |= 2u;
        if (evs[i].events & (TESS_EPOLLERR | TESS_EPOLLHUP)) mask |= 4u;
        out[i].token = evs[i].data;
        out[i].events = mask;
        out[i].pad = 0u;
    }
    return (int32_t)n;
}

TESS_RT_API int32_t tess_rt_pipe_create(void* out_fds) {
    int32_t fds[2] = { -1, -1 };
    if (tess_sys2(TESS_SYS_pipe2, (int64_t)(uintptr_t)fds, TESS_O_NONBLOCK | TESS_O_CLOEXEC) != 0) return 1;
    if (out_fds) memcpy(out_fds, fds, sizeof(fds));
    return 0;
}

TESS_RT_API int32_t tess_rt_fd_read(int32_t fd, uint8_t* dst, size_t len, void* out_count) {
    size_t zero = 0u;
    if (fd < 0) {
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        return 1;
    }
    int64_t n;
    do {
        n = tess_sys3(TESS_SYS_read, fd, (int64_t)(uintptr_t)dst, (int64_t)len);
    } while (n == -TESS_EINTR);
    if (n < 0) {
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        return (n == -TESS_EAGAIN) ? 2 : 1;
    }
    size_t cnt = (size_t)n;
    if (out_count) memcpy(out_count, &cnt, sizeof(cnt));
    return 0;
}

TESS_RT_API int32_t tess_rt_fd_write(int32_t fd, const uint8_t* src, size_t len, void* out_count) {
    size_t zero = 0u;
    if (fd < 0) {
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        return 1;
    }
    int64_t n;
    do {
        n = tess_sys3(TESS_SYS_write, fd, (int64_t)(uintptr_t)src, (int64_t)len);
    } while (n == -TESS_EINTR);
    if (n < 0) {
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        return (n == -TESS_EAGAIN) ? 2 : 1;
    }
    size_t cnt = (size_t)n;
    if (out_count) memcpy(out_count, &cnt, sizeof(cnt));
    return 0;
}

TESS_RT_API void tess_rt_fd_close(int32_t fd) {
    if (fd >= 0) (void)tess_sys1(TESS_SYS_close, fd);
}

/* =========================================================================
 * WINDOWS PURE-WIN32 `kernel32.dll`-ONLY OS LAYER (`x86_64`, Zero CRT)
 * ========================================================================= */
#elif defined(_WIN32)

/* Self-contained Win32 `kernel32.dll` declarations (avoids MinGW CRT headers). */
typedef uint32_t TESS_DWORD;
typedef int32_t TESS_BOOL;
typedef uint16_t TESS_WORD;
typedef uint8_t TESS_BYTE;
typedef void* TESS_HANDLE;
typedef void* TESS_HMODULE;
typedef void* TESS_LPVOID;
typedef const void* TESS_LPCVOID;
typedef char* TESS_LPSTR;
typedef const char* TESS_LPCSTR;
typedef size_t TESS_SIZE_T;
typedef intptr_t (*TESS_FARPROC)(void);
typedef TESS_DWORD (__stdcall *TESS_THREAD_FN)(TESS_LPVOID);

#define TESS_WINAPI __declspec(dllimport)
#define TESS_STD_INPUT_HANDLE  ((TESS_DWORD)-10)
#define TESS_STD_OUTPUT_HANDLE ((TESS_DWORD)-11)
#define TESS_STD_ERROR_HANDLE  ((TESS_DWORD)-12)
#define TESS_INVALID_HANDLE_VALUE ((TESS_HANDLE)(intptr_t)-1)
#define TESS_INVALID_FILE_ATTRIBUTES ((TESS_DWORD)0xFFFFFFFFu)
#define TESS_FILE_ATTRIBUTE_DIRECTORY 0x10u
#define TESS_FILE_ATTRIBUTE_NORMAL    0x80u
#define TESS_FILE_ATTRIBUTE_REPARSE_POINT 0x400u
#define TESS_FILE_FLAG_BACKUP_SEMANTICS   0x02000000u
#define TESS_GENERIC_READ  0x80000000u
#define TESS_GENERIC_WRITE 0x40000000u
#define TESS_FILE_SHARE_READ   0x1u
#define TESS_FILE_SHARE_WRITE  0x2u
#define TESS_FILE_SHARE_DELETE 0x4u
#define TESS_CREATE_ALWAYS 2u
#define TESS_OPEN_EXISTING 3u
#define TESS_ERROR_FILE_NOT_FOUND 2u
#define TESS_ERROR_PATH_NOT_FOUND 3u
#define TESS_ERROR_ALREADY_EXISTS 183u
#define TESS_ERROR_TIMEOUT        1460u
#define TESS_MOVEFILE_REPLACE_EXISTING 0x1u
#define TESS_HEAP_ZERO_MEMORY 0x8u
#define TESS_MEM_COMMIT  0x1000u
#define TESS_MEM_RESERVE 0x2000u
#define TESS_MEM_RELEASE 0x8000u
#define TESS_PAGE_NOACCESS          0x01u
#define TESS_PAGE_READONLY          0x02u
#define TESS_PAGE_READWRITE         0x04u
#define TESS_PAGE_EXECUTE           0x10u
#define TESS_PAGE_EXECUTE_READ      0x20u
#define TESS_PAGE_EXECUTE_READWRITE 0x40u
#define TESS_INFINITE       0xFFFFFFFFu
#define TESS_WAIT_OBJECT_0  0x00000000u
#define TESS_WAIT_TIMEOUT   0x00000102u
#define TESS_WAIT_FAILED    0xFFFFFFFFu
#define TESS_MAXIMUM_WAIT_OBJECTS 64u
#define TESS_HANDLE_FLAG_INHERIT 0x1u
#define TESS_STARTF_USESTDHANDLES 0x100u
#define TESS_PROCESS_TERMINATE 0x0001u
#define TESS_FORMAT_MESSAGE_FROM_SYSTEM    0x1000u
#define TESS_FORMAT_MESSAGE_IGNORE_INSERTS 0x0200u
#define TESS_ENABLE_PROCESSED_INPUT 0x1u
#define TESS_ENABLE_LINE_INPUT      0x2u
#define TESS_ENABLE_ECHO_INPUT      0x4u
#define TESS_ENABLE_VIRTUAL_TERMINAL_INPUT 0x200u
#define TESS_TLS_OUT_OF_INDEXES 0xFFFFFFFFu

typedef struct tess_win_filetime {
    TESS_DWORD dwLowDateTime;
    TESS_DWORD dwHighDateTime;
} tess_win_filetime_t;

typedef struct tess_win_sysinfo {
    TESS_DWORD dwOemId;
    TESS_DWORD dwPageSize;
    TESS_LPVOID lpMinimumApplicationAddress;
    TESS_LPVOID lpMaximumApplicationAddress;
    uintptr_t dwActiveProcessorMask;
    TESS_DWORD dwNumberOfProcessors;
    TESS_DWORD dwProcessorType;
    TESS_DWORD dwAllocationGranularity;
    TESS_WORD wProcessorLevel;
    TESS_WORD wProcessorRevision;
} tess_win_sysinfo_t;

typedef struct tess_win_file_attr_data {
    TESS_DWORD dwFileAttributes;
    tess_win_filetime_t ftCreationTime;
    tess_win_filetime_t ftLastAccessTime;
    tess_win_filetime_t ftLastWriteTime;
    TESS_DWORD nFileSizeHigh;
    TESS_DWORD nFileSizeLow;
} tess_win_file_attr_data_t;

typedef struct tess_win_find_data_a {
    TESS_DWORD dwFileAttributes;
    tess_win_filetime_t ftCreationTime;
    tess_win_filetime_t ftLastAccessTime;
    tess_win_filetime_t ftLastWriteTime;
    TESS_DWORD nFileSizeHigh;
    TESS_DWORD nFileSizeLow;
    TESS_DWORD dwReserved0;
    TESS_DWORD dwReserved1;
    char cFileName[260];
    char cAlternateFileName[14];
} tess_win_find_data_a_t;

typedef struct tess_win_sec_attr {
    TESS_DWORD nLength;
    TESS_LPVOID lpSecurityDescriptor;
    TESS_BOOL bInheritHandle;
} tess_win_sec_attr_t;

typedef struct tess_win_startupinfo_a {
    TESS_DWORD cb;
    TESS_LPSTR lpReserved;
    TESS_LPSTR lpDesktop;
    TESS_LPSTR lpTitle;
    TESS_DWORD dwX;
    TESS_DWORD dwY;
    TESS_DWORD dwXSize;
    TESS_DWORD dwYSize;
    TESS_DWORD dwXCountChars;
    TESS_DWORD dwYCountChars;
    TESS_DWORD dwFillAttribute;
    TESS_DWORD dwFlags;
    TESS_WORD wShowWindow;
    TESS_WORD cbReserved2;
    TESS_BYTE* lpReserved2;
    TESS_HANDLE hStdInput;
    TESS_HANDLE hStdOutput;
    TESS_HANDLE hStdError;
} tess_win_startupinfo_a_t;

typedef struct tess_win_proc_info {
    TESS_HANDLE hProcess;
    TESS_HANDLE hThread;
    TESS_DWORD dwProcessId;
    TESS_DWORD dwThreadId;
} tess_win_proc_info_t;

typedef struct tess_win_srwlock { void* ptr; } tess_win_srwlock_t;
typedef struct tess_win_condvar { void* ptr; } tess_win_condvar_t;
typedef struct tess_win_critsec { uint8_t opaque[40]; } tess_win_critsec_t;

TESS_WINAPI TESS_DWORD __stdcall GetLastError(void);
TESS_WINAPI TESS_HANDLE __stdcall GetProcessHeap(void);
TESS_WINAPI TESS_LPVOID __stdcall HeapAlloc(TESS_HANDLE, TESS_DWORD, TESS_SIZE_T);
TESS_WINAPI TESS_LPVOID __stdcall HeapReAlloc(TESS_HANDLE, TESS_DWORD, TESS_LPVOID, TESS_SIZE_T);
TESS_WINAPI TESS_BOOL __stdcall HeapFree(TESS_HANDLE, TESS_DWORD, TESS_LPVOID);
TESS_WINAPI TESS_LPVOID __stdcall VirtualAlloc(TESS_LPVOID, TESS_SIZE_T, TESS_DWORD, TESS_DWORD);
TESS_WINAPI TESS_BOOL __stdcall VirtualFree(TESS_LPVOID, TESS_SIZE_T, TESS_DWORD);
TESS_WINAPI TESS_BOOL __stdcall VirtualProtect(TESS_LPVOID, TESS_SIZE_T, TESS_DWORD, TESS_DWORD*);
TESS_WINAPI TESS_DWORD __stdcall TlsAlloc(void);
TESS_WINAPI TESS_LPVOID __stdcall TlsGetValue(TESS_DWORD);
TESS_WINAPI TESS_BOOL __stdcall TlsSetValue(TESS_DWORD, TESS_LPVOID);
TESS_WINAPI TESS_LPSTR __stdcall GetCommandLineA(void);
TESS_WINAPI TESS_LPSTR __stdcall GetEnvironmentStringsA(void);
TESS_WINAPI TESS_BOOL __stdcall FreeEnvironmentStringsA(TESS_LPSTR);
TESS_WINAPI void __stdcall ExitProcess(uint32_t);
TESS_WINAPI TESS_HANDLE __stdcall GetStdHandle(TESS_DWORD);
TESS_WINAPI TESS_BOOL __stdcall WriteFile(TESS_HANDLE, TESS_LPCVOID, TESS_DWORD, TESS_DWORD*, TESS_LPVOID);
TESS_WINAPI TESS_BOOL __stdcall ReadFile(TESS_HANDLE, TESS_LPVOID, TESS_DWORD, TESS_DWORD*, TESS_LPVOID);
TESS_WINAPI TESS_BOOL __stdcall GetConsoleMode(TESS_HANDLE, TESS_DWORD*);
TESS_WINAPI TESS_BOOL __stdcall SetConsoleMode(TESS_HANDLE, TESS_DWORD);
TESS_WINAPI void __stdcall GetSystemInfo(tess_win_sysinfo_t*);
TESS_WINAPI TESS_BOOL __stdcall QueryPerformanceFrequency(int64_t*);
TESS_WINAPI TESS_BOOL __stdcall QueryPerformanceCounter(int64_t*);
TESS_WINAPI void __stdcall GetSystemTimeAsFileTime(tess_win_filetime_t*);
TESS_WINAPI void __stdcall Sleep(TESS_DWORD);
TESS_WINAPI TESS_HANDLE __stdcall CreateFileA(TESS_LPCSTR, TESS_DWORD, TESS_DWORD, tess_win_sec_attr_t*, TESS_DWORD, TESS_DWORD, TESS_HANDLE);
TESS_WINAPI TESS_BOOL __stdcall CloseHandle(TESS_HANDLE);
TESS_WINAPI TESS_BOOL __stdcall GetFileSizeEx(TESS_HANDLE, int64_t*);
TESS_WINAPI TESS_BOOL __stdcall GetFileAttributesExA(TESS_LPCSTR, int, TESS_LPVOID);
TESS_WINAPI TESS_DWORD __stdcall GetFileAttributesA(TESS_LPCSTR);
TESS_WINAPI TESS_BOOL __stdcall MoveFileExA(TESS_LPCSTR, TESS_LPCSTR, TESS_DWORD);
TESS_WINAPI TESS_BOOL __stdcall DeleteFileA(TESS_LPCSTR);
TESS_WINAPI TESS_BOOL __stdcall RemoveDirectoryA(TESS_LPCSTR);
TESS_WINAPI TESS_BOOL __stdcall CreateDirectoryA(TESS_LPCSTR, tess_win_sec_attr_t*);
TESS_WINAPI TESS_DWORD __stdcall GetCurrentDirectoryA(TESS_DWORD, TESS_LPSTR);
TESS_WINAPI TESS_DWORD __stdcall GetFullPathNameA(TESS_LPCSTR, TESS_DWORD, TESS_LPSTR, TESS_LPSTR*);
TESS_WINAPI TESS_DWORD __stdcall GetFinalPathNameByHandleA(TESS_HANDLE, TESS_LPSTR, TESS_DWORD, TESS_DWORD);
TESS_WINAPI TESS_DWORD __stdcall GetModuleFileNameA(TESS_HMODULE, TESS_LPSTR, TESS_DWORD);
TESS_WINAPI TESS_HANDLE __stdcall FindFirstFileA(TESS_LPCSTR, tess_win_find_data_a_t*);
TESS_WINAPI TESS_BOOL __stdcall FindNextFileA(TESS_HANDLE, tess_win_find_data_a_t*);
TESS_WINAPI TESS_BOOL __stdcall FindClose(TESS_HANDLE);
TESS_WINAPI uint8_t __stdcall CreateSymbolicLinkA(TESS_LPCSTR, TESS_LPCSTR, TESS_DWORD);
TESS_WINAPI TESS_BOOL __stdcall CreatePipe(TESS_HANDLE*, TESS_HANDLE*, tess_win_sec_attr_t*, TESS_DWORD);
TESS_WINAPI TESS_BOOL __stdcall SetHandleInformation(TESS_HANDLE, TESS_DWORD, TESS_DWORD);
TESS_WINAPI TESS_BOOL __stdcall CreateProcessA(TESS_LPCSTR, TESS_LPSTR, TESS_LPVOID, TESS_LPVOID, TESS_BOOL, TESS_DWORD, TESS_LPVOID, TESS_LPCSTR, tess_win_startupinfo_a_t*, tess_win_proc_info_t*);
TESS_WINAPI TESS_HANDLE __stdcall CreateThread(TESS_LPVOID, TESS_SIZE_T, TESS_THREAD_FN, TESS_LPVOID, TESS_DWORD, TESS_DWORD*);
TESS_WINAPI TESS_DWORD __stdcall WaitForSingleObject(TESS_HANDLE, TESS_DWORD);
TESS_WINAPI TESS_DWORD __stdcall WaitForMultipleObjects(TESS_DWORD, const TESS_HANDLE*, TESS_BOOL, TESS_DWORD);
TESS_WINAPI TESS_BOOL __stdcall GetExitCodeProcess(TESS_HANDLE, TESS_DWORD*);
TESS_WINAPI TESS_BOOL __stdcall TerminateProcess(TESS_HANDLE, uint32_t);
TESS_WINAPI TESS_HANDLE __stdcall OpenProcess(TESS_DWORD, TESS_BOOL, TESS_DWORD);
TESS_WINAPI TESS_BOOL __stdcall SwitchToThread(void);
TESS_WINAPI void __stdcall AcquireSRWLockExclusive(tess_win_srwlock_t*);
TESS_WINAPI void __stdcall ReleaseSRWLockExclusive(tess_win_srwlock_t*);
TESS_WINAPI void __stdcall AcquireSRWLockShared(tess_win_srwlock_t*);
TESS_WINAPI void __stdcall ReleaseSRWLockShared(tess_win_srwlock_t*);
TESS_WINAPI TESS_BOOL __stdcall SleepConditionVariableSRW(tess_win_condvar_t*, tess_win_srwlock_t*, TESS_DWORD, TESS_DWORD);
TESS_WINAPI void __stdcall WakeConditionVariable(tess_win_condvar_t*);
TESS_WINAPI void __stdcall WakeAllConditionVariable(tess_win_condvar_t*);
TESS_WINAPI void __stdcall InitializeCriticalSection(tess_win_critsec_t*);
TESS_WINAPI void __stdcall EnterCriticalSection(tess_win_critsec_t*);
TESS_WINAPI void __stdcall LeaveCriticalSection(tess_win_critsec_t*);
TESS_WINAPI void __stdcall DeleteCriticalSection(tess_win_critsec_t*);
TESS_WINAPI TESS_HANDLE __stdcall CreateEventA(tess_win_sec_attr_t*, TESS_BOOL, TESS_BOOL, TESS_LPCSTR);
TESS_WINAPI TESS_BOOL __stdcall SetEvent(TESS_HANDLE);
TESS_WINAPI TESS_BOOL __stdcall ResetEvent(TESS_HANDLE);
TESS_WINAPI TESS_HMODULE __stdcall GetModuleHandleA(TESS_LPCSTR);
TESS_WINAPI TESS_HMODULE __stdcall LoadLibraryA(TESS_LPCSTR);
TESS_WINAPI TESS_FARPROC __stdcall GetProcAddress(TESS_HMODULE, TESS_LPCSTR);
TESS_WINAPI TESS_BOOL __stdcall FreeLibrary(TESS_HMODULE);
TESS_WINAPI TESS_DWORD __stdcall FormatMessageA(TESS_DWORD, TESS_LPCVOID, TESS_DWORD, TESS_DWORD, TESS_LPSTR, TESS_DWORD, TESS_LPVOID);

/* Windows x86_64 compiler ABI symbols (stack probe, floating-point marker, MinGW ctor stub) */
int _fltused = 0;
void __main(void) {}

__asm__(
    ".text\n"
    ".globl ___chkstk_ms\n"
    ".globl __chkstk\n"
    "___chkstk_ms:\n"
    "__chkstk:\n"
    "    pushq %rcx\n"
    "    pushq %rax\n"
    "    cmpq $0x1000, %rax\n"
    "    leaq 24(%rsp), %rcx\n"
    "    jb 2f\n"
    "1:\n"
    "    subq $0x1000, %rcx\n"
    "    orq $0, (%rcx)\n"
    "    subq $0x1000, %rax\n"
    "    cmpq $0x1000, %rax\n"
    "    ja 1b\n"
    "2:\n"
    "    subq %rax, %rcx\n"
    "    orq $0, (%rcx)\n"
    "    popq %rax\n"
    "    popq %rcx\n"
    "    ret\n"
);

/* ---- Pure-Win32 Heap & Virtual Memory ---- */

TESS_RT_API size_t tess_rt_page_size(void) {
    return 4096u;
}

TESS_RT_API void* tess_rt_alloc(size_t size) {
    return HeapAlloc(GetProcessHeap(), 0u, size == 0u ? 1u : size);
}

TESS_RT_API void* tess_rt_calloc(size_t nmemb, size_t size) {
    if (nmemb == 0u || size == 0u) return HeapAlloc(GetProcessHeap(), TESS_HEAP_ZERO_MEMORY, 1u);
    if (size > ((size_t)-1) / nmemb) return NULL;
    return HeapAlloc(GetProcessHeap(), TESS_HEAP_ZERO_MEMORY, nmemb * size);
}

TESS_RT_API void* tess_rt_realloc(void* ptr, size_t size) {
    if (!ptr) return tess_rt_alloc(size);
    return HeapReAlloc(GetProcessHeap(), 0u, ptr, size == 0u ? 1u : size);
}

TESS_RT_API void tess_rt_free(void* ptr) {
    if (ptr) (void)HeapFree(GetProcessHeap(), 0u, ptr);
}

TESS_RT_API uint8_t* tess_rt_vmem_map(size_t size) {
    size_t sz = size == 0u ? 4096u : size;
    return (uint8_t*)VirtualAlloc(NULL, sz, TESS_MEM_COMMIT | TESS_MEM_RESERVE, TESS_PAGE_READWRITE);
}

TESS_RT_API void tess_rt_vmem_unmap(void* ptr, size_t size) {
    (void)size;
    if (ptr) (void)VirtualFree(ptr, 0u, TESS_MEM_RELEASE);
}

TESS_RT_API int32_t tess_rt_vmem_protect(void* ptr, size_t size, uint32_t flags) {
    if (!ptr || size == 0u) return 0;
    TESS_DWORD prot = TESS_PAGE_NOACCESS;
    if ((flags & 7u) == 7u) prot = TESS_PAGE_EXECUTE_READWRITE;
    else if ((flags & 5u) == 5u) prot = TESS_PAGE_EXECUTE_READ;
    else if ((flags & 3u) == 3u) prot = TESS_PAGE_READWRITE;
    else if ((flags & 1u) == 1u) prot = TESS_PAGE_READONLY;
    else if ((flags & 4u) == 4u) prot = TESS_PAGE_EXECUTE;
    TESS_DWORD old_prot = 0u;
    return VirtualProtect(ptr, size, prot, &old_prot) ? 0 : 1;
}

/* ---- Pure-Win32 TLS (`TlsAlloc` / `TlsGetValue` / `TlsSetValue`) ---- */

static TESS_DWORD tess_win_tls_slot = TESS_TLS_OUT_OF_INDEXES;

TESS_RT_API tess_rt_tls_block_t* tess_rt_tls_get(void) {
    if (tess_win_tls_slot == TESS_TLS_OUT_OF_INDEXES) {
        tess_win_tls_slot = TlsAlloc();
        if (tess_win_tls_slot == TESS_TLS_OUT_OF_INDEXES) tess_trap();
    }
    tess_rt_tls_block_t* blk = (tess_rt_tls_block_t*)TlsGetValue(tess_win_tls_slot);
    if (!blk) {
        blk = (tess_rt_tls_block_t*)tess_rt_calloc(1u, sizeof(tess_rt_tls_block_t));
        if (!blk) tess_trap();
        (void)TlsSetValue(tess_win_tls_slot, blk);
    }
    return blk;
}

/* ---- Pure-Win32 Entry Point (`mainCRTStartup`) & CommandLine Parser ---- */

static int tess_win_parse_cmdline(const char* cmd, char*** out_argv) {
    size_t len = strlen(cmd);
    char* buf = (char*)tess_rt_alloc(len + 2u);
    size_t cap = 16u;
    char** argv = (char**)tess_rt_alloc(cap * sizeof(char*));
    if (!buf || !argv) tess_trap();
    size_t argc = 0u;
    size_t bi = 0u;
    const char* p = cmd;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0') break;
        if (argc + 2u >= cap) {
            cap *= 2u;
            argv = (char**)tess_rt_realloc(argv, cap * sizeof(char*));
            if (!argv) tess_trap();
        }
        argv[argc++] = buf + bi;
        int in_quote = 0;
        while (*p) {
            if (!in_quote && (*p == ' ' || *p == '\t')) break;
            if (*p == '\\') {
                size_t bs = 0u;
                while (*p == '\\') { bs++; p++; }
                if (*p == '"') {
                    for (size_t k = 0u; k < bs / 2u; k++) buf[bi++] = '\\';
                    if ((bs & 1u) != 0u) {
                        buf[bi++] = '"';
                        p++;
                    } else {
                        in_quote = !in_quote;
                        p++;
                    }
                } else {
                    for (size_t k = 0u; k < bs; k++) buf[bi++] = '\\';
                }
            } else if (*p == '"') {
                if (in_quote && p[1] == '"') {
                    buf[bi++] = '"';
                    p += 2;
                } else {
                    in_quote = !in_quote;
                    p++;
                }
            } else {
                buf[bi++] = *p++;
            }
        }
        buf[bi++] = '\0';
    }
    argv[argc] = NULL;
    *out_argv = argv;
    return (int)argc;
}

extern int main(int argc, char** argv);

void mainCRTStartup(void) {
    tess_win_tls_slot = TlsAlloc();
    if (tess_win_tls_slot == TESS_TLS_OUT_OF_INDEXES) ExitProcess(1u);
    char** argv = NULL;
    int argc = tess_win_parse_cmdline(GetCommandLineA(), &argv);
    tess_rt_set_args(argc, argv);
    int rc = main(argc, argv);
    ExitProcess((uint32_t)(rc & 0xFF));
}

/* ---- Pure-Win32 I/O & Console ---- */

static void tess_win_write_handle(TESS_HANDLE h, const uint8_t* ptr, size_t len) {
    if (!h || h == TESS_INVALID_HANDLE_VALUE || !ptr || len == 0u) return;
    size_t off = 0u;
    while (off < len) {
        size_t rem = len - off;
        TESS_DWORD chunk = rem > 0x40000000u ? 0x40000000u : (TESS_DWORD)rem;
        TESS_DWORD wrote = 0u;
        if (!WriteFile(h, ptr + off, chunk, &wrote, NULL) || wrote == 0u) break;
        off += (size_t)wrote;
    }
}

TESS_RT_API void tess_rt_stdout_write(const uint8_t* ptr, size_t len) {
    tess_win_write_handle(GetStdHandle(TESS_STD_OUTPUT_HANDLE), ptr, len);
}

TESS_RT_API void tess_rt_stderr_write(const uint8_t* ptr, size_t len) {
    tess_win_write_handle(GetStdHandle(TESS_STD_ERROR_HANDLE), ptr, len);
}

TESS_RT_API size_t tess_rt_stdin_read(uint8_t* ptr, size_t len) {
    if (!ptr || len == 0u) return 0u;
    TESS_HANDLE h = GetStdHandle(TESS_STD_INPUT_HANDLE);
    if (!h || h == TESS_INVALID_HANDLE_VALUE) return 0u;
    TESS_DWORD chunk = len > 0x7fffffffu ? 0x7fffffffu : (TESS_DWORD)len;
    TESS_DWORD got = 0u;
    return ReadFile(h, ptr, chunk, &got, NULL) ? (size_t)got : 0u;
}

TESS_RT_API uint8_t tess_rt_isatty(int32_t fd) {
    TESS_DWORD id = (fd == 0) ? TESS_STD_INPUT_HANDLE : ((fd == 1) ? TESS_STD_OUTPUT_HANDLE : TESS_STD_ERROR_HANDLE);
    TESS_HANDLE h = GetStdHandle(id);
    if (!h || h == TESS_INVALID_HANDLE_VALUE) return 0u;
    TESS_DWORD mode = 0u;
    return GetConsoleMode(h, &mode) ? 1u : 0u;
}

static TESS_DWORD tess_win_saved_console_mode = 0u;
static int tess_win_console_active = 0;

TESS_RT_API int32_t tess_rt_term_raw_enter(void) {
    TESS_HANDLE h = GetStdHandle(TESS_STD_INPUT_HANDLE);
    if (h == TESS_INVALID_HANDLE_VALUE || !GetConsoleMode(h, &tess_win_saved_console_mode)) return 1;
    TESS_DWORD raw = tess_win_saved_console_mode & ~(TESS_ENABLE_ECHO_INPUT | TESS_ENABLE_LINE_INPUT | TESS_ENABLE_PROCESSED_INPUT);
    raw |= TESS_ENABLE_VIRTUAL_TERMINAL_INPUT;
    if (!SetConsoleMode(h, raw)) return 1;
    tess_win_console_active = 1;
    return 0;
}

TESS_RT_API void tess_rt_term_raw_exit(void) {
    if (tess_win_console_active) {
        TESS_HANDLE h = GetStdHandle(TESS_STD_INPUT_HANDLE);
        if (h != TESS_INVALID_HANDLE_VALUE) (void)SetConsoleMode(h, tess_win_saved_console_mode);
        tess_win_console_active = 0;
    }
}

/* ---- Pure-Win32 Host / Clock / Sleep / Env ---- */

TESS_RT_API uint32_t tess_rt_cpu_count(void) {
    tess_win_sysinfo_t si;
    memset(&si, 0, sizeof(si));
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors > 0u ? (uint32_t)si.dwNumberOfProcessors : 1u;
}

TESS_RT_NORETURN void tess_rt_exit(int32_t code) {
    ExitProcess((uint32_t)(code & 0xFF));
    tess_trap();
}

TESS_RT_API void tess_rt_clock_now_parts(void* out_sec, void* out_nsec) {
    int64_t sec = 0;
    uint32_t nsec = 0u;
    int64_t freq = 0, counter = 0;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    if (freq > 0) {
        int64_t q = counter / freq;
        int64_t r = counter % freq;
        if (r < 0) { q -= 1; r += freq; }
        sec = q;
        nsec = (uint32_t)(((uint64_t)r * 1000000000ULL) / (uint64_t)freq);
    }
    if (out_sec) memcpy(out_sec, &sec, sizeof(sec));
    if (out_nsec) memcpy(out_nsec, &nsec, sizeof(nsec));
}

static void tess_win_filetime_to_unix(tess_win_filetime_t ft, int64_t* out_sec, uint32_t* out_nsec) {
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    const uint64_t epoch_100ns = 116444736000000000ULL;
    if (t >= epoch_100ns) {
        uint64_t diff = t - epoch_100ns;
        *out_sec = (int64_t)(diff / 10000000ULL);
        *out_nsec = (uint32_t)((diff % 10000000ULL) * 100ULL);
    } else {
        uint64_t diff = epoch_100ns - t;
        uint64_t s = diff / 10000000ULL;
        uint64_t rem = diff % 10000000ULL;
        if (rem == 0ULL) { *out_sec = -(int64_t)s; *out_nsec = 0u; }
        else { *out_sec = -(int64_t)(s + 1ULL); *out_nsec = (uint32_t)((10000000ULL - rem) * 100ULL); }
    }
}

TESS_RT_API void tess_rt_clock_wall_parts(void* out_sec, void* out_nsec) {
    tess_win_filetime_t ft;
    GetSystemTimeAsFileTime(&ft);
    int64_t sec = 0;
    uint32_t nsec = 0u;
    tess_win_filetime_to_unix(ft, &sec, &nsec);
    if (out_sec) memcpy(out_sec, &sec, sizeof(sec));
    if (out_nsec) memcpy(out_nsec, &nsec, sizeof(nsec));
}

TESS_RT_API void tess_rt_sleep_ms(uint64_t ms) {
    Sleep((TESS_DWORD)(ms > 0xffffffffu ? 0xffffffffu : ms));
}

static unsigned char tess_win_ascii_upper(unsigned char c) {
    return (c >= (unsigned char)'a' && c <= (unsigned char)'z') ? (unsigned char)(c - 32u) : c;
}

static int tess_win_env_key_cmp(const char* a, size_t alen, const char* b, size_t blen) {
    size_t n = alen < blen ? alen : blen;
    for (size_t i = 0u; i < n; i++) {
        unsigned char ca = tess_win_ascii_upper((unsigned char)a[i]);
        unsigned char cb = tess_win_ascii_upper((unsigned char)b[i]);
        if (ca != cb) return (int)ca - (int)cb;
    }
    if (alen < blen) return -1;
    if (alen > blen) return 1;
    return 0;
}

static char* tess_win_cached_env = NULL;

TESS_RT_API int32_t tess_rt_env_get(const uint8_t* key_ptr, size_t key_len, void* out_ptr, void* out_len) {
    uint8_t* p = NULL;
    size_t n = 0u;
    if (!tess_win_cached_env) {
        tess_win_cached_env = GetEnvironmentStringsA();
    }
    if (tess_win_cached_env && key_ptr && key_len > 0u && memchr(key_ptr, 0, key_len) == NULL) {
        const char* cur = tess_win_cached_env;
        while (*cur != '\0') {
            size_t slen = strlen(cur);
            const char* eq = tess_nl_strchr(cur[0] == '=' ? cur + 1 : cur, '=');
            if (eq) {
                size_t klen = (size_t)(eq - cur);
                if (tess_win_env_key_cmp(cur, klen, (const char*)key_ptr, key_len) == 0) {
                    const char* val = eq + 1;
                    p = (uint8_t*)val;
                    n = strlen(val);
                    if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
                    if (out_len) memcpy(out_len, &n, sizeof(n));
                    return 0;
                }
            }
            cur += slen + 1u;
        }
    }
    if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
    if (out_len) memcpy(out_len, &n, sizeof(n));
    return 1;
}

/* ---- Pure-Win32 Filesystem (`CreateFileA`, `GetFileAttributesExA`, etc.) ---- */

static TESS_HANDLE* tess_win_files = NULL;
static uint8_t* tess_win_file_modes = NULL;
static uint32_t tess_win_files_cap = 0u;

static uint32_t tess_win_file_alloc(TESS_HANDLE fh, uint8_t mode) {
    for (uint32_t i = 0u; i < tess_win_files_cap; i++) {
        if (tess_win_file_modes[i] == 0u) {
            tess_win_files[i] = fh;
            tess_win_file_modes[i] = mode;
            return i + 1u;
        }
    }
    uint32_t new_cap = tess_win_files_cap == 0u ? 64u : tess_win_files_cap * 2u;
    TESS_HANDLE* nf = (TESS_HANDLE*)tess_rt_realloc(tess_win_files, (size_t)new_cap * sizeof(TESS_HANDLE));
    if (!nf) return 0u;
    tess_win_files = nf;
    uint8_t* nm = (uint8_t*)tess_rt_realloc(tess_win_file_modes, (size_t)new_cap * sizeof(uint8_t));
    if (!nm) return 0u;
    tess_win_file_modes = nm;
    for (uint32_t i = tess_win_files_cap; i < new_cap; i++) {
        tess_win_files[i] = TESS_INVALID_HANDLE_VALUE;
        tess_win_file_modes[i] = 0u;
    }
    uint32_t idx = tess_win_files_cap;
    tess_win_files_cap = new_cap;
    tess_win_files[idx] = fh;
    tess_win_file_modes[idx] = mode;
    return idx + 1u;
}

TESS_RT_API int32_t tess_rt_fs_read_file(const uint8_t* path_ptr, size_t path_len, void* out_ptr, void* out_len) {
    uint8_t* p = NULL;
    size_t n = 0u;
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) {
        if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    TESS_HANDLE fh = CreateFileA(path, TESS_GENERIC_READ, TESS_FILE_SHARE_READ | TESS_FILE_SHARE_WRITE | TESS_FILE_SHARE_DELETE, NULL, TESS_OPEN_EXISTING, TESS_FILE_ATTRIBUTE_NORMAL, NULL);
    tess_rt_free(path);
    if (fh == TESS_INVALID_HANDLE_VALUE) {
        if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    int64_t fsz = 0;
    size_t cap = (GetFileSizeEx(fh, &fsz) && fsz > 0) ? (size_t)fsz : 4096u;
    uint8_t* buf = (uint8_t*)tess_rt_alloc(cap + 1u);
    if (!buf) {
        CloseHandle(fh);
        if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    for (;;) {
        if (n == cap) {
            size_t new_cap = cap * 2u;
            uint8_t* nb = (uint8_t*)tess_rt_realloc(buf, new_cap + 1u);
            if (!nb) {
                tess_rt_free(buf);
                CloseHandle(fh);
                if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
                if (out_len) memcpy(out_len, &n, sizeof(n));
                return 1;
            }
            buf = nb;
            cap = new_cap;
        }
        size_t rem = cap - n;
        TESS_DWORD chunk = rem > 0x40000000u ? 0x40000000u : (TESS_DWORD)rem;
        TESS_DWORD got = 0u;
        if (!ReadFile(fh, buf + n, chunk, &got, NULL)) break;
        if (got == 0u) break;
        n += (size_t)got;
    }
    CloseHandle(fh);
    buf[n] = 0u;
    p = buf;
    if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
    if (out_len) memcpy(out_len, &n, sizeof(n));
    return 0;
}

static int32_t tess_win_stat_impl(const uint8_t* path_ptr, size_t path_len, void* out_stat, int follow_links) {
    if (!out_stat) return 1;
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) return 1;
    tess_win_file_attr_data_t fad;
    memset(&fad, 0, sizeof(fad));
    TESS_BOOL ok = GetFileAttributesExA(path, 0 /* GetFileExInfoStandard */, &fad);
    TESS_DWORD err = ok ? 0u : GetLastError();
    tess_rt_free(path);
    if (!ok) return (err == TESS_ERROR_FILE_NOT_FOUND || err == TESS_ERROR_PATH_NOT_FOUND) ? 4 : 1;
    uint64_t fsize = ((uint64_t)fad.nFileSizeHigh << 32) | (uint64_t)fad.nFileSizeLow;
    int64_t mtime_sec = 0;
    uint32_t mtime_nsec = 0u;
    tess_win_filetime_to_unix(fad.ftLastWriteTime, &mtime_sec, &mtime_nsec);
    uint32_t kind = 1u;
    if (!follow_links && (fad.dwFileAttributes & TESS_FILE_ATTRIBUTE_REPARSE_POINT)) kind = 3u;
    else if (fad.dwFileAttributes & TESS_FILE_ATTRIBUTE_DIRECTORY) kind = 2u;
    uint8_t* out = (uint8_t*)out_stat;
    memcpy(out + 0u, &fsize, 8u);
    memcpy(out + 8u, &mtime_sec, 8u);
    memcpy(out + 16u, &mtime_nsec, 4u);
    memcpy(out + 20u, &kind, 4u);
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_stat(const uint8_t* path_ptr, size_t path_len, void* out_stat) {
    return tess_win_stat_impl(path_ptr, path_len, out_stat, 1);
}

TESS_RT_API int32_t tess_rt_fs_lstat(const uint8_t* path_ptr, size_t path_len, void* out_stat) {
    return tess_win_stat_impl(path_ptr, path_len, out_stat, 0);
}

TESS_RT_API int32_t tess_rt_fs_open_read(const uint8_t* path_ptr, size_t path_len, void* out_handle) {
    uint32_t h = 0u;
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) {
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    TESS_HANDLE fh = CreateFileA(path, TESS_GENERIC_READ, TESS_FILE_SHARE_READ | TESS_FILE_SHARE_WRITE | TESS_FILE_SHARE_DELETE, NULL, TESS_OPEN_EXISTING, TESS_FILE_ATTRIBUTE_NORMAL, NULL);
    tess_rt_free(path);
    if (fh == TESS_INVALID_HANDLE_VALUE) {
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    h = tess_win_file_alloc(fh, 1u);
    if (h == 0u) {
        CloseHandle(fh);
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    if (out_handle) memcpy(out_handle, &h, sizeof(h));
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_open_write(const uint8_t* path_ptr, size_t path_len, void* out_handle) {
    uint32_t h = 0u;
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) {
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    TESS_HANDLE fh = CreateFileA(path, TESS_GENERIC_WRITE, TESS_FILE_SHARE_READ | TESS_FILE_SHARE_WRITE | TESS_FILE_SHARE_DELETE, NULL, TESS_CREATE_ALWAYS, TESS_FILE_ATTRIBUTE_NORMAL, NULL);
    tess_rt_free(path);
    if (fh == TESS_INVALID_HANDLE_VALUE) {
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    h = tess_win_file_alloc(fh, 2u);
    if (h == 0u) {
        CloseHandle(fh);
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    if (out_handle) memcpy(out_handle, &h, sizeof(h));
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_read(uint32_t handle, uint8_t* dst_ptr, size_t dst_len, void* out_count) {
    size_t n = 0u;
    if (handle == 0u || handle > tess_win_files_cap || tess_win_file_modes[handle - 1u] != 1u) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 1;
    }
    if (dst_len == 0u || !dst_ptr) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 0;
    }
    TESS_DWORD chunk = dst_len > 0x40000000u ? 0x40000000u : (TESS_DWORD)dst_len;
    TESS_DWORD got = 0u;
    if (!ReadFile(tess_win_files[handle - 1u], dst_ptr, chunk, &got, NULL)) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 1;
    }
    n = (size_t)got;
    if (out_count) memcpy(out_count, &n, sizeof(n));
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_write(uint32_t handle, const uint8_t* data_ptr, size_t data_len, void* out_count) {
    size_t n = 0u;
    if (handle == 0u || handle > tess_win_files_cap || tess_win_file_modes[handle - 1u] != 2u) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 1;
    }
    if (data_len == 0u || !data_ptr) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 0;
    }
    TESS_HANDLE fh = tess_win_files[handle - 1u];
    while (n < data_len) {
        size_t rem = data_len - n;
        TESS_DWORD chunk = rem > 0x40000000u ? 0x40000000u : (TESS_DWORD)rem;
        TESS_DWORD wrote = 0u;
        if (!WriteFile(fh, data_ptr + n, chunk, &wrote, NULL)) {
            if (out_count) memcpy(out_count, &n, sizeof(n));
            return 1;
        }
        if (wrote == 0u) break;
        n += (size_t)wrote;
    }
    if (out_count) memcpy(out_count, &n, sizeof(n));
    return 0;
}

TESS_RT_API void tess_rt_fs_close(uint32_t handle) {
    if (handle == 0u || handle > tess_win_files_cap) return;
    if (tess_win_file_modes[handle - 1u] != 0u) {
        CloseHandle(tess_win_files[handle - 1u]);
        tess_win_files[handle - 1u] = TESS_INVALID_HANDLE_VALUE;
        tess_win_file_modes[handle - 1u] = 0u;
    }
}

TESS_RT_API int32_t tess_rt_fs_rename(const uint8_t* old_ptr, size_t old_len, const uint8_t* new_ptr, size_t new_len) {
    char* old_p = tess_nl_cstr(old_ptr, old_len);
    char* new_p = tess_nl_cstr(new_ptr, new_len);
    if (!old_p || !new_p) { tess_rt_free(old_p); tess_rt_free(new_p); return 1; }
    int32_t rc = MoveFileExA(old_p, new_p, TESS_MOVEFILE_REPLACE_EXISTING) ? 0 : 1;
    tess_rt_free(old_p);
    tess_rt_free(new_p);
    return rc;
}

TESS_RT_API int32_t tess_rt_fs_remove(const uint8_t* path_ptr, size_t path_len) {
    char* p = tess_nl_cstr(path_ptr, path_len);
    if (!p) return 1;
    int32_t rc = (DeleteFileA(p) || RemoveDirectoryA(p)) ? 0 : 1;
    tess_rt_free(p);
    return rc;
}

TESS_RT_API int32_t tess_rt_fs_mkdir(const uint8_t* path_ptr, size_t path_len) {
    if (path_len == 0u || !path_ptr) return 1;
    char* p = tess_nl_cstr(path_ptr, path_len);
    if (!p) return 1;
    int32_t rc = 0;
    if (!CreateDirectoryA(p, NULL)) {
        if (GetLastError() == TESS_ERROR_ALREADY_EXISTS) {
            TESS_DWORD attrs = GetFileAttributesA(p);
            if (attrs == TESS_INVALID_FILE_ATTRIBUTES || (attrs & TESS_FILE_ATTRIBUTE_DIRECTORY) == 0u) rc = 1;
        } else {
            rc = 1;
        }
    }
    tess_rt_free(p);
    return rc;
}

TESS_RT_API int32_t tess_rt_fs_cwd(uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t n = 0u;
    TESS_DWORD need = GetCurrentDirectoryA(0u, NULL);
    if (need == 0u) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    char* buf = (char*)tess_rt_alloc((size_t)need + 1u);
    if (!buf) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    TESS_DWORD got = GetCurrentDirectoryA(need, buf);
    if (got == 0u || got >= need) {
        tess_rt_free(buf);
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    n = (size_t)got;
    if (out_len) memcpy(out_len, &n, sizeof(n));
    if (n > dst_len) { tess_rt_free(buf); return 3; }
    if (n > 0u && dst_ptr) memcpy(dst_ptr, buf, n);
    tess_rt_free(buf);
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_realpath(const uint8_t* path_ptr, size_t path_len, uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t n = 0u;
    if (path_len == 0u || !path_ptr) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    char* resolved = NULL;
    if (strcmp(path, "/proc/self/exe") == 0) {
        TESS_DWORD cap = 4096u;
        while (cap <= 65536u) {
            char* buf = (char*)tess_rt_alloc((size_t)cap);
            if (!buf) break;
            TESS_DWORD got = GetModuleFileNameA(NULL, buf, cap);
            if (got > 0u && got < cap) { resolved = buf; break; }
            tess_rt_free(buf);
            if (got == 0u) break;
            cap *= 2u;
        }
    } else {
        TESS_HANDLE fh = CreateFileA(
            path,
            0u,
            TESS_FILE_SHARE_READ | TESS_FILE_SHARE_WRITE | TESS_FILE_SHARE_DELETE,
            NULL,
            TESS_OPEN_EXISTING,
            TESS_FILE_FLAG_BACKUP_SEMANTICS,
            NULL
        );
        if (fh != TESS_INVALID_HANDLE_VALUE) {
            TESS_DWORD cap = 4096u;
            for (int tries = 0; tries < 4; ++tries) {
                char* buf = (char*)tess_rt_alloc((size_t)cap);
                if (!buf) break;
                TESS_DWORD got = GetFinalPathNameByHandleA(fh, buf, cap, 0u);
                if (got > 0u && got < cap) {
                    if (got >= 8u && buf[0] == '\\' && buf[1] == '\\' && buf[2] == '?' && buf[3] == '\\' &&
                        buf[4] == 'U' && buf[5] == 'N' && buf[6] == 'C' && buf[7] == '\\') {
                        buf[0] = '\\';
                        buf[1] = '\\';
                        memmove(buf + 2, buf + 8, (size_t)(got - 8u) + 1u);
                    } else if (got >= 4u && buf[0] == '\\' && buf[1] == '\\' && buf[2] == '?' && buf[3] == '\\') {
                        memmove(buf, buf + 4, (size_t)(got - 4u) + 1u);
                    }
                    resolved = buf;
                    break;
                }
                tess_rt_free(buf);
                if (got == 0u) break;
                cap = got + 1u;
            }
            CloseHandle(fh);
        }
        if (!resolved && GetFileAttributesA(path) != TESS_INVALID_FILE_ATTRIBUTES) {
            TESS_DWORD need = GetFullPathNameA(path, 0u, NULL, NULL);
            if (need > 0u) {
                char* buf = (char*)tess_rt_alloc((size_t)need + 1u);
                if (buf) {
                    TESS_DWORD got = GetFullPathNameA(path, need, buf, NULL);
                    if (got > 0u && got < need) {
                        resolved = buf;
                    } else {
                        tess_rt_free(buf);
                    }
                }
            }
        }
    }
    tess_rt_free(path);
    if (!resolved) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    n = strlen(resolved);
    if (out_len) memcpy(out_len, &n, sizeof(n));
    if (n > dst_len) { tess_rt_free(resolved); return 3; }
    if (n > 0u && dst_ptr) memcpy(dst_ptr, resolved, n);
    tess_rt_free(resolved);
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_readlink(const uint8_t* path_ptr, size_t path_len, uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    (void)path_ptr; (void)path_len; (void)dst_ptr; (void)dst_len;
    size_t n = 0u;
    if (out_len) memcpy(out_len, &n, sizeof(n));
    return 1;
}

TESS_RT_API int32_t tess_rt_fs_list_dir(const uint8_t* path_ptr, size_t path_len, uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t total = 0u;
    if (path_len == 0u || !path_ptr) {
        if (out_len) memcpy(out_len, &total, sizeof(total));
        return 1;
    }
    char* path = tess_nl_cstr(path_ptr, path_len);
    if (!path) {
        if (out_len) memcpy(out_len, &total, sizeof(total));
        return 1;
    }
    size_t plen = strlen(path);
    char* pattern = (char*)tess_rt_alloc(plen + 3u);
    if (!pattern) {
        tess_rt_free(path);
        if (out_len) memcpy(out_len, &total, sizeof(total));
        return 1;
    }
    memcpy(pattern, path, plen);
    if (plen > 0u && pattern[plen - 1u] != '/' && pattern[plen - 1u] != '\\') pattern[plen++] = '\\';
    pattern[plen++] = '*';
    pattern[plen] = '\0';
    tess_rt_free(path);
    tess_win_find_data_a_t ffd;
    TESS_HANDLE hf = FindFirstFileA(pattern, &ffd);
    tess_rt_free(pattern);
    if (hf == TESS_INVALID_HANDLE_VALUE) {
        if (out_len) memcpy(out_len, &total, sizeof(total));
        return 1;
    }
    int overflow = 0;
    do {
        const char* name = ffd.cFileName;
        if ((name[0] == '.' && name[1] == '\0') || (name[0] == '.' && name[1] == '.' && name[2] == '\0')) continue;
        size_t nlen = strlen(name);
        if (!overflow && total + nlen + 1u <= dst_len && dst_ptr) {
            memcpy(dst_ptr + total, name, nlen);
            dst_ptr[total + nlen] = 0u;
        } else {
            overflow = 1;
        }
        total += nlen + 1u;
    } while (FindNextFileA(hf, &ffd));
    FindClose(hf);
    if (out_len) memcpy(out_len, &total, sizeof(total));
    return overflow ? 3 : 0;
}

TESS_RT_API int32_t tess_rt_fs_chmod(const uint8_t* path_ptr, size_t path_len, uint32_t mode) {
    (void)path_ptr; (void)path_len; (void)mode;
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_symlink(const uint8_t* target_ptr, size_t target_len, const uint8_t* link_ptr, size_t link_len) {
    char* t = tess_nl_cstr(target_ptr, target_len);
    char* lp = tess_nl_cstr(link_ptr, link_len);
    if (!t || !lp) { tess_rt_free(t); tess_rt_free(lp); return 1; }
    for (char* p = t; *p; p++) {
        if (*p == '/') *p = '\\';
    }
    for (char* p = lp; *p; p++) {
        if (*p == '/') *p = '\\';
    }
    TESS_DWORD attr = GetFileAttributesA(t);
    TESS_DWORD flags = (attr != TESS_INVALID_FILE_ATTRIBUTES && (attr & TESS_FILE_ATTRIBUTE_DIRECTORY)) ? 0x1u : 0x0u;
    uint8_t ok = CreateSymbolicLinkA(lp, t, flags | 0x2u);
    if (!ok) ok = CreateSymbolicLinkA(lp, t, flags);
    tess_rt_free(t);
    tess_rt_free(lp);
    return ok ? 0 : 1;
}

/* ---- Pure-Win32 Process ---- */

typedef struct tess_win_child {
    int64_t pid;
    TESS_HANDLE handle;
} tess_win_child_t;

static tess_win_child_t* tess_win_children = NULL;
static size_t tess_win_children_len = 0u;
static size_t tess_win_children_cap = 0u;
static int64_t tess_win_fallback_pid = 0x40000000LL;

static int tess_win_child_add(int64_t pid, TESS_HANDLE h) {
    if (tess_win_children_len == tess_win_children_cap) {
        size_t nc = tess_win_children_cap == 0u ? 16u : tess_win_children_cap * 2u;
        tess_win_child_t* next = (tess_win_child_t*)tess_rt_realloc(tess_win_children, nc * sizeof(tess_win_child_t));
        if (!next) return 1;
        tess_win_children = next;
        tess_win_children_cap = nc;
    }
    tess_win_children[tess_win_children_len].pid = pid;
    tess_win_children[tess_win_children_len].handle = h;
    tess_win_children_len++;
    return 0;
}

static size_t tess_win_child_find(int64_t pid) {
    for (size_t i = 0u; i < tess_win_children_len; i++) {
        if (tess_win_children[i].pid == pid) return i;
    }
    return (size_t)-1;
}

static void tess_win_child_remove_at(size_t idx) {
    if (idx >= tess_win_children_len) return;
    size_t last = tess_win_children_len - 1u;
    if (idx != last) tess_win_children[idx] = tess_win_children[last];
    tess_win_children_len = last;
}

static void tess_win_emit_ch(char* dst, size_t* pos, char c) {
    if (dst) dst[*pos] = c;
    (*pos)++;
}

static void tess_win_append_arg(char* dst, size_t* pos, const char* arg, int is_prog) {
    int needs_quote = (arg[0] == '\0') ? 1 : 0;
    if (!needs_quote) {
        for (const char* p = arg; *p; p++) {
            char c = *p;
            if (c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '"') { needs_quote = 1; break; }
        }
    }
    if (!needs_quote) {
        for (const char* p = arg; *p; p++) tess_win_emit_ch(dst, pos, (is_prog && *p == '/') ? '\\' : *p);
        return;
    }
    tess_win_emit_ch(dst, pos, '"');
    const char* p = arg;
    while (*p) {
        size_t bs = 0u;
        while (*p == '\\' || (is_prog && *p == '/')) { bs++; p++; }
        if (*p == '\0') {
            for (size_t k = 0u; k < bs * 2u; k++) tess_win_emit_ch(dst, pos, '\\');
            break;
        } else if (*p == '"') {
            for (size_t k = 0u; k < bs * 2u + 1u; k++) tess_win_emit_ch(dst, pos, '\\');
            tess_win_emit_ch(dst, pos, '"');
            p++;
        } else {
            for (size_t k = 0u; k < bs; k++) tess_win_emit_ch(dst, pos, '\\');
            tess_win_emit_ch(dst, pos, *p++);
        }
    }
    tess_win_emit_ch(dst, pos, '"');
}

static char* tess_win_build_cmdline(char* const* argv) {
    size_t total = 0u;
    for (size_t i = 0u; argv[i] != NULL; i++) {
        if (i > 0u) tess_win_emit_ch(NULL, &total, ' ');
        tess_win_append_arg(NULL, &total, argv[i], i == 0u ? 1 : 0);
    }
    char* cmd = (char*)tess_rt_alloc(total + 1u);
    if (!cmd) return NULL;
    size_t pos = 0u;
    for (size_t i = 0u; argv[i] != NULL; i++) {
        if (i > 0u) tess_win_emit_ch(cmd, &pos, ' ');
        tess_win_append_arg(cmd, &pos, argv[i], i == 0u ? 1 : 0);
    }
    cmd[pos] = '\0';
    return cmd;
}

static size_t tess_win_env_name_len(const char* s) {
    const char* eq = tess_nl_strchr(s[0] == '=' ? s + 1 : s, '=');
    return eq ? (size_t)(eq - s) : strlen(s);
}

static char* tess_win_build_env(const uint8_t* env_ptr, size_t env_len) {
    if (!env_ptr || env_len == 0u) return NULL;
    char** entries = NULL;
    size_t count = 0u, cap = 0u;
    char* base = GetEnvironmentStringsA();
    if (base) {
        const char* p = base;
        while (*p != '\0') {
            size_t slen = strlen(p);
            if (count == cap) {
                size_t nc = cap == 0u ? 64u : cap * 2u;
                char** next = (char**)tess_rt_realloc(entries, nc * sizeof(char*));
                if (!next) {
                    FreeEnvironmentStringsA(base);
                    for (size_t k = 0u; k < count; k++) tess_rt_free(entries[k]);
                    tess_rt_free(entries);
                    return NULL;
                }
                entries = next;
                cap = nc;
            }
            entries[count++] = tess_nl_cstr((const uint8_t*)p, slen);
            p += slen + 1u;
        }
        FreeEnvironmentStringsA(base);
    }
    size_t pos = 0u;
    while (pos < env_len) {
        size_t start = pos;
        while (pos < env_len && env_ptr[pos] != 0u) pos++;
        size_t elen = pos - start;
        if (elen > 0u) {
            char* entry = tess_nl_cstr(env_ptr + start, elen);
            if (entry) {
                if (entry[0] == '!' && elen > 1u) {
                    size_t w = 0u;
                    for (size_t r = 0u; r < count; r++) {
                        if (tess_win_env_key_cmp(entries[r], tess_win_env_name_len(entries[r]), entry + 1, elen - 1u) == 0) {
                            tess_rt_free(entries[r]);
                        } else {
                            entries[w++] = entries[r];
                        }
                    }
                    count = w;
                    tess_rt_free(entry);
                } else {
                    char* eq = tess_nl_strchr(entry, '=');
                    if (eq && eq > entry) {
                        size_t klen = (size_t)(eq - entry);
                        int replaced = 0;
                        size_t w = 0u;
                        for (size_t r = 0u; r < count; r++) {
                            if (tess_win_env_key_cmp(entries[r], tess_win_env_name_len(entries[r]), entry, klen) == 0) {
                                tess_rt_free(entries[r]);
                                if (!replaced) { entries[w++] = entry; replaced = 1; }
                            } else {
                                entries[w++] = entries[r];
                            }
                        }
                        count = w;
                        if (!replaced) {
                            if (count == cap) {
                                size_t nc = cap == 0u ? 64u : cap * 2u;
                                char** next = (char**)tess_rt_realloc(entries, nc * sizeof(char*));
                                if (!next) { tess_rt_free(entry); break; }
                                entries = next;
                                cap = nc;
                            }
                            entries[count++] = entry;
                        }
                    } else {
                        tess_rt_free(entry);
                    }
                }
            }
        }
        if (pos < env_len) pos++;
    }
    /* Insertion sort env block by case-insensitive key (no CRT qsort needed). */
    for (size_t i = 1u; i < count; i++) {
        char* cur = entries[i];
        size_t cl = tess_win_env_name_len(cur);
        size_t j = i;
        while (j > 0u && tess_win_env_key_cmp(entries[j - 1u], tess_win_env_name_len(entries[j - 1u]), cur, cl) > 0) {
            entries[j] = entries[j - 1u];
            j--;
        }
        entries[j] = cur;
    }
    size_t total = 1u;
    for (size_t i = 0u; i < count; i++) total += strlen(entries[i]) + 1u;
    if (total < 2u) total = 2u;
    char* block = (char*)tess_rt_alloc(total);
    if (!block) {
        for (size_t k = 0u; k < count; k++) tess_rt_free(entries[k]);
        tess_rt_free(entries);
        return NULL;
    }
    size_t off = 0u;
    for (size_t i = 0u; i < count; i++) {
        size_t slen = strlen(entries[i]);
        memcpy(block + off, entries[i], slen + 1u);
        off += slen + 1u;
        tess_rt_free(entries[i]);
    }
    tess_rt_free(entries);
    if (off == 0u) { block[0] = '\0'; block[1] = '\0'; }
    else block[off] = '\0';
    return block;
}

typedef struct tess_win_pipe_read_ctx {
    TESS_HANDLE h;
    uint8_t* dst;
    size_t cap;
    uint64_t written;
} tess_win_pipe_read_ctx_t;

static TESS_DWORD __stdcall tess_win_pipe_reader(TESS_LPVOID param) {
    tess_win_pipe_read_ctx_t* ctx = (tess_win_pipe_read_ctx_t*)param;
    uint8_t sink[4096];
    TESS_DWORD got = 0u;
    while (ReadFile(ctx->h, sink, (TESS_DWORD)sizeof(sink), &got, NULL) && got > 0u) {
        if (ctx->dst && ctx->written < (uint64_t)ctx->cap) {
            uint64_t avail = (uint64_t)ctx->cap - ctx->written;
            uint64_t take = (uint64_t)got < avail ? (uint64_t)got : avail;
            memcpy(ctx->dst + (size_t)ctx->written, sink, (size_t)take);
            ctx->written += take;
        }
    }
    CloseHandle(ctx->h);
    return 0u;
}

typedef struct tess_win_pipe_write_ctx {
    TESS_HANDLE h;
    const uint8_t* src;
    size_t len;
} tess_win_pipe_write_ctx_t;

static TESS_DWORD __stdcall tess_win_pipe_writer(TESS_LPVOID param) {
    tess_win_pipe_write_ctx_t* ctx = (tess_win_pipe_write_ctx_t*)param;
    size_t off = 0u;
    while (off < ctx->len) {
        size_t rem = ctx->len - off;
        TESS_DWORD chunk = rem > 65536u ? 65536u : (TESS_DWORD)rem;
        TESS_DWORD wrote = 0u;
        if (!WriteFile(ctx->h, ctx->src + off, chunk, &wrote, NULL) || wrote == 0u) break;
        off += (size_t)wrote;
    }
    CloseHandle(ctx->h);
    return 0u;
}

TESS_RT_API int32_t tess_rt_proc_run_ext(
    const uint8_t* args_ptr, size_t args_len,
    const uint8_t* cwd_ptr, size_t cwd_len,
    const uint8_t* env_ptr, size_t env_len,
    const uint8_t* in_ptr, size_t in_len,
    uint8_t* out_ptr, size_t out_len,
    uint8_t* err_ptr, size_t err_len,
    uint8_t capture, void* out_meta) {
    if (!out_meta) return 1;
    char* copy = NULL;
    char** argv = NULL;
    if (tess_nl_parse_argv(args_ptr, args_len, &copy, &argv) != 0) return 1;
    char* cmdline = tess_win_build_cmdline(argv);
    tess_rt_free(argv);
    tess_rt_free(copy);
    if (!cmdline) return 1;
    char* cwd_s = (cwd_len > 0u && cwd_ptr) ? tess_nl_cstr(cwd_ptr, cwd_len) : NULL;
    char* env_block = (env_len > 0u && env_ptr) ? tess_win_build_env(env_ptr, env_len) : NULL;
    int has_in = (in_len > 0u && in_ptr) ? 1 : 0;
    int do_cap = capture ? 1 : 0;
    tess_win_sec_attr_t sa = { (TESS_DWORD)sizeof(sa), NULL, 1 };
    TESS_HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL, err_r = NULL, err_w = NULL;
    if (has_in && (!CreatePipe(&in_r, &in_w, &sa, 0u) || !SetHandleInformation(in_w, TESS_HANDLE_FLAG_INHERIT, 0u))) {
        if (in_r) CloseHandle(in_r);
        if (in_w) CloseHandle(in_w);
        tess_rt_free(env_block); tess_rt_free(cwd_s); tess_rt_free(cmdline);
        return 1;
    }
    if (do_cap && (!CreatePipe(&out_r, &out_w, &sa, 0u) || !SetHandleInformation(out_r, TESS_HANDLE_FLAG_INHERIT, 0u) ||
                   !CreatePipe(&err_r, &err_w, &sa, 0u) || !SetHandleInformation(err_r, TESS_HANDLE_FLAG_INHERIT, 0u))) {
        if (in_r) CloseHandle(in_r);
        if (in_w) CloseHandle(in_w);
        if (out_r) CloseHandle(out_r);
        if (out_w) CloseHandle(out_w);
        if (err_r) CloseHandle(err_r);
        if (err_w) CloseHandle(err_w);
        tess_rt_free(env_block); tess_rt_free(cwd_s); tess_rt_free(cmdline);
        return 1;
    }
    tess_win_startupinfo_a_t si;
    memset(&si, 0, sizeof(si));
    si.cb = (TESS_DWORD)sizeof(si);
    if (has_in || do_cap) {
        si.dwFlags |= TESS_STARTF_USESTDHANDLES;
        si.hStdInput = has_in ? in_r : GetStdHandle(TESS_STD_INPUT_HANDLE);
        si.hStdOutput = do_cap ? out_w : GetStdHandle(TESS_STD_OUTPUT_HANDLE);
        si.hStdError = do_cap ? err_w : GetStdHandle(TESS_STD_ERROR_HANDLE);
    }
    tess_win_proc_info_t pi;
    memset(&pi, 0, sizeof(pi));
    TESS_BOOL ok = CreateProcessA(NULL, cmdline, NULL, NULL, 1, 0u, env_block, cwd_s, &si, &pi);
    tess_rt_free(env_block); tess_rt_free(cwd_s); tess_rt_free(cmdline);
    if (in_r) CloseHandle(in_r);
    if (out_w) CloseHandle(out_w);
    if (err_w) CloseHandle(err_w);
    if (!ok) {
        if (in_w) CloseHandle(in_w);
        if (out_r) CloseHandle(out_r);
        if (err_r) CloseHandle(err_r);
        return 1;
    }
    CloseHandle(pi.hThread);
    tess_win_pipe_write_ctx_t in_ctx = { in_w, in_ptr, in_len };
    TESS_HANDLE in_th = has_in ? CreateThread(NULL, 0u, tess_win_pipe_writer, &in_ctx, 0u, NULL) : NULL;
    if (has_in && !in_th) (void)tess_win_pipe_writer(&in_ctx);
    uint64_t out_n = 0ULL, err_n = 0ULL;
    if (do_cap) {
        tess_win_pipe_read_ctx_t out_ctx = { out_r, out_ptr, out_len, 0ULL };
        tess_win_pipe_read_ctx_t err_ctx = { err_r, err_ptr, err_len, 0ULL };
        TESS_HANDLE err_th = CreateThread(NULL, 0u, tess_win_pipe_reader, &err_ctx, 0u, NULL);
        (void)tess_win_pipe_reader(&out_ctx);
        if (err_th) { WaitForSingleObject(err_th, TESS_INFINITE); CloseHandle(err_th); }
        else (void)tess_win_pipe_reader(&err_ctx);
        out_n = out_ctx.written;
        err_n = err_ctx.written;
    }
    if (in_th) { WaitForSingleObject(in_th, TESS_INFINITE); CloseHandle(in_th); }
    WaitForSingleObject(pi.hProcess, TESS_INFINITE);
    TESS_DWORD ec = 0u;
    int32_t exit_code = GetExitCodeProcess(pi.hProcess, &ec) ? (int32_t)ec : -1;
    CloseHandle(pi.hProcess);
    int32_t pad = 0;
    uint64_t rss_kb = 0ULL;
    uint8_t* meta = (uint8_t*)out_meta;
    memcpy(meta + 0u, &exit_code, 4u);
    memcpy(meta + 4u, &pad, 4u);
    memcpy(meta + 8u, &out_n, 8u);
    memcpy(meta + 16u, &err_n, 8u);
    memcpy(meta + 24u, &rss_kb, 8u);
    return 0;
}

static TESS_HANDLE tess_win_open_redirect(const char* path) {
    tess_win_sec_attr_t sa = { (TESS_DWORD)sizeof(sa), NULL, 1 };
    return CreateFileA(path, TESS_GENERIC_WRITE, TESS_FILE_SHARE_READ | TESS_FILE_SHARE_WRITE | TESS_FILE_SHARE_DELETE, &sa, TESS_CREATE_ALWAYS, TESS_FILE_ATTRIBUTE_NORMAL, NULL);
}

TESS_RT_API int32_t tess_rt_proc_spawn_files(
    const uint8_t* args_ptr, size_t args_len,
    const uint8_t* cwd_ptr, size_t cwd_len,
    const uint8_t* env_ptr, size_t env_len,
    const uint8_t* out_path_ptr, size_t out_path_len,
    const uint8_t* err_path_ptr, size_t err_path_len,
    void* out_pid) {
    int64_t pid_out = 0;
    char* copy = NULL;
    char** argv = NULL;
    if (tess_nl_parse_argv(args_ptr, args_len, &copy, &argv) != 0) {
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
    char* cmdline = tess_win_build_cmdline(argv);
    tess_rt_free(argv); tess_rt_free(copy);
    if (!cmdline) {
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
    char* cwd_s = (cwd_len > 0u && cwd_ptr) ? tess_nl_cstr(cwd_ptr, cwd_len) : NULL;
    char* out_s = (out_path_len > 0u && out_path_ptr) ? tess_nl_cstr(out_path_ptr, out_path_len) : NULL;
    char* err_s = (err_path_len > 0u && err_path_ptr) ? tess_nl_cstr(err_path_ptr, err_path_len) : NULL;
    char* env_block = (env_len > 0u && env_ptr) ? tess_win_build_env(env_ptr, env_len) : NULL;
    TESS_HANDLE out_h = TESS_INVALID_HANDLE_VALUE, err_h = TESS_INVALID_HANDLE_VALUE;
    int shared_oe = 0;
    if (out_s && err_s && strcmp(out_s, err_s) == 0) {
        out_h = tess_win_open_redirect(out_s);
        err_h = out_h;
        shared_oe = 1;
    } else {
        if (out_s) out_h = tess_win_open_redirect(out_s);
        if (err_s) err_h = tess_win_open_redirect(err_s);
    }
    tess_win_startupinfo_a_t si;
    memset(&si, 0, sizeof(si));
    si.cb = (TESS_DWORD)sizeof(si);
    if (out_s || err_s) {
        si.dwFlags |= TESS_STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(TESS_STD_INPUT_HANDLE);
        si.hStdOutput = (out_h != TESS_INVALID_HANDLE_VALUE) ? out_h : GetStdHandle(TESS_STD_OUTPUT_HANDLE);
        si.hStdError = (err_h != TESS_INVALID_HANDLE_VALUE) ? err_h : GetStdHandle(TESS_STD_ERROR_HANDLE);
    }
    tess_win_proc_info_t pi;
    memset(&pi, 0, sizeof(pi));
    TESS_BOOL ok = CreateProcessA(NULL, cmdline, NULL, NULL, 1, 0u, env_block, cwd_s, &si, &pi);
    if (out_h != TESS_INVALID_HANDLE_VALUE) CloseHandle(out_h);
    if (!shared_oe && err_h != TESS_INVALID_HANDLE_VALUE) CloseHandle(err_h);
    tess_rt_free(env_block); tess_rt_free(err_s); tess_rt_free(out_s); tess_rt_free(cwd_s); tess_rt_free(cmdline);
    if (!ok) {
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
    CloseHandle(pi.hThread);
    int64_t pid = pi.dwProcessId > 0u ? (int64_t)pi.dwProcessId : (tess_win_fallback_pid++);
    if (tess_win_child_add(pid, pi.hProcess) != 0) {
        TerminateProcess(pi.hProcess, 143u);
        CloseHandle(pi.hProcess);
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
    pid_out = pid;
    if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
    return 0;
}

TESS_RT_API int32_t tess_rt_proc_spawn(
    const uint8_t* args_ptr, size_t args_len,
    const uint8_t* cwd_ptr, size_t cwd_len,
    const uint8_t* env_ptr, size_t env_len,
    const uint8_t* log_ptr, size_t log_len,
    void* out_pid) {
    return tess_rt_proc_spawn_files(args_ptr, args_len, cwd_ptr, cwd_len, env_ptr, env_len, log_ptr, log_len, log_ptr, log_len, out_pid);
}

TESS_RT_API int32_t tess_rt_proc_kill(int64_t pid) {
    if (pid <= 0) return 1;
    size_t idx = tess_win_child_find(pid);
    if (idx != (size_t)-1) return TerminateProcess(tess_win_children[idx].handle, 143u) ? 0 : 1;
    TESS_HANDLE h = OpenProcess(TESS_PROCESS_TERMINATE, 0, (TESS_DWORD)pid);
    if (!h) return 1;
    TESS_BOOL ok = TerminateProcess(h, 143u);
    CloseHandle(h);
    return ok ? 0 : 1;
}

TESS_RT_API int32_t tess_rt_proc_wait(int64_t pid, void* out_exit) {
    int32_t exit_code = -1;
    size_t idx = (pid > 0) ? tess_win_child_find(pid) : (size_t)-1;
    if (idx == (size_t)-1) {
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 1;
    }
    TESS_HANDLE h = tess_win_children[idx].handle;
    if (WaitForSingleObject(h, TESS_INFINITE) != TESS_WAIT_OBJECT_0) {
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 1;
    }
    TESS_DWORD ec = 0u;
    if (GetExitCodeProcess(h, &ec)) exit_code = (int32_t)ec;
    CloseHandle(h);
    tess_win_child_remove_at(idx);
    if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
    return 0;
}

TESS_RT_API int32_t tess_rt_proc_wait_any(void* out_pid, void* out_exit) {
    int64_t pid_out = 0;
    int32_t exit_code = -1;
    if (tess_win_children_len == 0u) {
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 1;
    }
    TESS_DWORD cnt = tess_win_children_len > TESS_MAXIMUM_WAIT_OBJECTS ? TESS_MAXIMUM_WAIT_OBJECTS : (TESS_DWORD)tess_win_children_len;
    TESS_HANDLE hs[TESS_MAXIMUM_WAIT_OBJECTS];
    for (TESS_DWORD i = 0u; i < cnt; i++) hs[i] = tess_win_children[i].handle;
    TESS_DWORD w = WaitForMultipleObjects(cnt, hs, 0, TESS_INFINITE);
    if (w >= TESS_WAIT_OBJECT_0 && w < TESS_WAIT_OBJECT_0 + cnt) {
        size_t found = (size_t)(w - TESS_WAIT_OBJECT_0);
        pid_out = tess_win_children[found].pid;
        TESS_DWORD ec = 0u;
        if (GetExitCodeProcess(tess_win_children[found].handle, &ec)) exit_code = (int32_t)ec;
        CloseHandle(tess_win_children[found].handle);
        tess_win_child_remove_at(found);
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 0;
    }
    if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
    if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
    return 1;
}

/* ---- Pure-Win32 Threads (`CreateThread`), SRWLOCK Futex & Event Pipes ---- */

typedef struct tess_win_thread_start {
    void (*entry)(uint8_t*);
    void* arg;
    uint64_t tid;
} tess_win_thread_start_t;

static TESS_DWORD __stdcall tess_win_thread_trampoline(TESS_LPVOID raw) {
    tess_win_thread_start_t* st = (tess_win_thread_start_t*)raw;
    void (*entry)(uint8_t*) = st->entry;
    void* arg = st->arg;
    tess_rt_tls_tid = st->tid;
    tess_rt_free(st);
    entry((uint8_t*)arg);
    if (tess_win_tls_slot != TESS_TLS_OUT_OF_INDEXES) {
        tess_rt_tls_block_t* blk = (tess_rt_tls_block_t*)TlsGetValue(tess_win_tls_slot);
        if (blk) {
            tess_rt_free(blk->ev_heads_buf);
            tess_rt_free(blk);
            (void)TlsSetValue(tess_win_tls_slot, NULL);
        }
    }
    return 0u;
}

TESS_RT_API int32_t tess_rt_thread_spawn(void (*entry)(uint8_t*), void* arg, void* out_handle) {
    uint64_t zero = 0u;
    if (!entry) {
        if (out_handle) memcpy(out_handle, &zero, sizeof(zero));
        return 1;
    }
    (void)tess_rt_thread_current_id();
    tess_win_thread_start_t* st = (tess_win_thread_start_t*)tess_rt_alloc(sizeof(tess_win_thread_start_t));
    if (!st) {
        if (out_handle) memcpy(out_handle, &zero, sizeof(zero));
        return 1;
    }
    st->entry = entry;
    st->arg = arg;
    st->tid = tess_rt_atomic_rmw_u64(&tess_rt_next_tid, 0u, 1u, 0u);
    TESS_HANDLE h = CreateThread(NULL, 0u, tess_win_thread_trampoline, st, 0u, NULL);
    if (!h) {
        tess_rt_free(st);
        if (out_handle) memcpy(out_handle, &zero, sizeof(zero));
        return 1;
    }
    uint64_t handle = (uint64_t)(uintptr_t)h;
    if (out_handle) memcpy(out_handle, &handle, sizeof(handle));
    return 0;
}

TESS_RT_API int32_t tess_rt_thread_join(uint64_t handle) {
    if (handle == 0u) return 1;
    TESS_HANDLE h = (TESS_HANDLE)(uintptr_t)handle;
    TESS_DWORD w = WaitForSingleObject(h, TESS_INFINITE);
    CloseHandle(h);
    return w == TESS_WAIT_OBJECT_0 ? 0 : 1;
}

TESS_RT_API int32_t tess_rt_thread_detach(uint64_t handle) {
    if (handle == 0u) return 1;
    return CloseHandle((TESS_HANDLE)(uintptr_t)handle) ? 0 : 1;
}

TESS_RT_API void tess_rt_thread_yield(void) {
    (void)SwitchToThread();
}

typedef struct tess_win_futex_bucket {
    tess_win_srwlock_t mu;
    tess_win_condvar_t cv;
} tess_win_futex_bucket_t;

static tess_win_futex_bucket_t tess_win_futex_buckets[64];

TESS_RT_API int32_t tess_rt_futex_wait(void* addr, uint32_t expected, int64_t timeout_ns) {
    if (!addr) return 0;
    size_t idx = (((uintptr_t)addr >> 2) ^ ((uintptr_t)addr >> 10)) & 63u;
    tess_win_futex_bucket_t* b = &tess_win_futex_buckets[idx];
    AcquireSRWLockExclusive(&b->mu);
    int timed_out = 0;
    if (tess_rt_atomic_load_u32(addr, 0u) == expected) {
        TESS_DWORD ms = TESS_INFINITE;
        if (timeout_ns >= 0) {
            int64_t m = (timeout_ns + 999999LL) / 1000000LL;
            ms = (m > (int64_t)0xFFFFFFFEu) ? 0xFFFFFFFEu : (TESS_DWORD)m;
        }
        if (!SleepConditionVariableSRW(&b->cv, &b->mu, ms, 0u)) {
            if (GetLastError() == TESS_ERROR_TIMEOUT) timed_out = 1;
        }
    }
    ReleaseSRWLockExclusive(&b->mu);
    return timed_out;
}

TESS_RT_API void tess_rt_futex_wake(void* addr, uint32_t count) {
    if (!addr || count == 0u) return;
    size_t idx = (((uintptr_t)addr >> 2) ^ ((uintptr_t)addr >> 10)) & 63u;
    tess_win_futex_bucket_t* b = &tess_win_futex_buckets[idx];
    AcquireSRWLockExclusive(&b->mu);
    if (count == 1u) WakeConditionVariable(&b->cv);
    else WakeAllConditionVariable(&b->cv);
    ReleaseSRWLockExclusive(&b->mu);
}

#define TESS_WIN_FD_BASE 10000
#define TESS_WIN_MAX_PIPES 256
#define TESS_WIN_PIPE_CAP 65536u
#define TESS_WIN_MAX_POLLERS 64
#define TESS_WIN_MAX_POLL_ENTRIES 63

typedef struct tess_win_pipe {
    tess_win_critsec_t cs;
    TESS_HANDLE read_ev;
    TESS_HANDLE write_ev;
    uint8_t* buf;
    size_t head;
    size_t len;
    int reader_open;
    int writer_open;
    int in_use;
} tess_win_pipe_t;

typedef struct tess_win_poll_entry {
    int32_t fd;
    uint32_t events;
    uint64_t token;
    int active;
} tess_win_poll_entry_t;

typedef struct tess_win_poller {
    tess_win_poll_entry_t entries[TESS_WIN_MAX_POLL_ENTRIES];
    int in_use;
} tess_win_poller_t;

typedef struct tess_nl_poll_event {
    uint64_t token;
    uint32_t events;
    uint32_t pad;
} tess_nl_poll_event_t;

static tess_win_srwlock_t tess_win_io_lock = { NULL };
static tess_win_pipe_t tess_win_pipes[TESS_WIN_MAX_PIPES];
static tess_win_poller_t tess_win_pollers[TESS_WIN_MAX_POLLERS];

static tess_win_pipe_t* tess_win_pipe_lookup(int32_t fd, int* is_write_out) {
    if (fd < TESS_WIN_FD_BASE) return NULL;
    int32_t rel = fd - TESS_WIN_FD_BASE;
    int32_t idx = rel / 2;
    int is_write = rel & 1;
    if (idx < 0 || idx >= TESS_WIN_MAX_PIPES) return NULL;
    tess_win_pipe_t* p = &tess_win_pipes[idx];
    if (!p->in_use) return NULL;
    if (is_write_out) *is_write_out = is_write;
    return p;
}

static TESS_HANDLE tess_win_fd_event(int32_t fd, uint32_t events) {
    int is_write = 0;
    tess_win_pipe_t* p = tess_win_pipe_lookup(fd, &is_write);
    if (!p) return NULL;
    if ((events & 1u) && !is_write) return p->read_ev;
    if ((events & 2u) && is_write) return p->write_ev;
    return is_write ? p->write_ev : p->read_ev;
}

TESS_RT_API int32_t tess_rt_poll_fd2(int32_t fd, uint32_t events, int32_t wake_fd, int64_t timeout_ms) {
    TESS_HANDLE hs[2];
    int kinds[2];
    TESS_DWORD nh = 0u;
    AcquireSRWLockShared(&tess_win_io_lock);
    if (fd >= 0) {
        TESS_HANDLE h = tess_win_fd_event(fd, events);
        if (h) { hs[nh] = h; kinds[nh] = 1; nh++; }
    }
    if (wake_fd >= 0) {
        TESS_HANDLE h = tess_win_fd_event(wake_fd, 1u);
        if (h) { hs[nh] = h; kinds[nh] = 2; nh++; }
    }
    ReleaseSRWLockShared(&tess_win_io_lock);
    TESS_DWORD ms = (timeout_ms < 0) ? TESS_INFINITE : ((timeout_ms > (int64_t)0xFFFFFFFEu) ? 0xFFFFFFFEu : (TESS_DWORD)timeout_ms);
    if (nh == 0u) { if (timeout_ms > 0) Sleep(ms); return 0; }
    TESS_DWORD w = WaitForMultipleObjects(nh, hs, 0, ms);
    if (w == TESS_WAIT_TIMEOUT) return 0;
    if (w == TESS_WAIT_FAILED) return -1;
    int32_t out = 0;
    for (TESS_DWORD i = 0u; i < nh; i++) {
        if (WaitForSingleObject(hs[i], 0u) == TESS_WAIT_OBJECT_0) out |= kinds[i];
    }
    return out;
}

TESS_RT_API int32_t tess_rt_poll_create(void) {
    AcquireSRWLockExclusive(&tess_win_io_lock);
    int32_t res = -1;
    for (int32_t i = 0; i < TESS_WIN_MAX_POLLERS; i++) {
        if (!tess_win_pollers[i].in_use) {
            memset(&tess_win_pollers[i], 0, sizeof(tess_win_pollers[i]));
            tess_win_pollers[i].in_use = 1;
            res = i;
            break;
        }
    }
    ReleaseSRWLockExclusive(&tess_win_io_lock);
    return res;
}

TESS_RT_API void tess_rt_poll_destroy(int32_t pfd) {
    if (pfd < 0 || pfd >= TESS_WIN_MAX_POLLERS) return;
    AcquireSRWLockExclusive(&tess_win_io_lock);
    tess_win_pollers[pfd].in_use = 0;
    ReleaseSRWLockExclusive(&tess_win_io_lock);
}

TESS_RT_API int32_t tess_rt_poll_add(int32_t pfd, int32_t fd, uint32_t events, uint64_t token) {
    if (pfd < 0 || pfd >= TESS_WIN_MAX_POLLERS) return 1;
    AcquireSRWLockExclusive(&tess_win_io_lock);
    tess_win_poller_t* pol = &tess_win_pollers[pfd];
    if (!pol->in_use) { ReleaseSRWLockExclusive(&tess_win_io_lock); return 1; }
    int free_idx = -1;
    for (int i = 0; i < TESS_WIN_MAX_POLL_ENTRIES; i++) {
        if (pol->entries[i].active && pol->entries[i].fd == fd) {
            pol->entries[i].events = events;
            pol->entries[i].token = token;
            ReleaseSRWLockExclusive(&tess_win_io_lock);
            return 0;
        }
        if (!pol->entries[i].active && free_idx < 0) free_idx = i;
    }
    if (free_idx < 0) { ReleaseSRWLockExclusive(&tess_win_io_lock); return 1; }
    pol->entries[free_idx].fd = fd;
    pol->entries[free_idx].events = events;
    pol->entries[free_idx].token = token;
    pol->entries[free_idx].active = 1;
    ReleaseSRWLockExclusive(&tess_win_io_lock);
    return 0;
}

TESS_RT_API int32_t tess_rt_poll_del(int32_t pfd, int32_t fd) {
    if (pfd < 0 || pfd >= TESS_WIN_MAX_POLLERS) return 1;
    AcquireSRWLockExclusive(&tess_win_io_lock);
    tess_win_poller_t* pol = &tess_win_pollers[pfd];
    if (!pol->in_use) { ReleaseSRWLockExclusive(&tess_win_io_lock); return 1; }
    for (int i = 0; i < TESS_WIN_MAX_POLL_ENTRIES; i++) {
        if (pol->entries[i].active && pol->entries[i].fd == fd) pol->entries[i].active = 0;
    }
    ReleaseSRWLockExclusive(&tess_win_io_lock);
    return 0;
}

TESS_RT_API int32_t tess_rt_poll_wait(int32_t pfd, void* out_events, uint32_t max_events, int64_t timeout_ms) {
    if (!out_events || max_events == 0u) return 0;
    if (pfd < 0 || pfd >= TESS_WIN_MAX_POLLERS) return -1;
    TESS_HANDLE hs[TESS_WIN_MAX_POLL_ENTRIES];
    tess_win_poll_entry_t snap[TESS_WIN_MAX_POLL_ENTRIES];
    TESS_DWORD nh = 0u;
    AcquireSRWLockShared(&tess_win_io_lock);
    tess_win_poller_t* pol = &tess_win_pollers[pfd];
    if (!pol->in_use) { ReleaseSRWLockShared(&tess_win_io_lock); return -1; }
    for (int i = 0; i < TESS_WIN_MAX_POLL_ENTRIES; i++) {
        if (!pol->entries[i].active) continue;
        TESS_HANDLE h = tess_win_fd_event(pol->entries[i].fd, pol->entries[i].events);
        if (h) { hs[nh] = h; snap[nh] = pol->entries[i]; nh++; }
    }
    ReleaseSRWLockShared(&tess_win_io_lock);
    TESS_DWORD ms = (timeout_ms < 0) ? TESS_INFINITE : ((timeout_ms > (int64_t)0xFFFFFFFEu) ? 0xFFFFFFFEu : (TESS_DWORD)timeout_ms);
    if (nh == 0u) { if (timeout_ms > 0) Sleep(ms); return 0; }
    TESS_DWORD w = WaitForMultipleObjects(nh, hs, 0, ms);
    if (w == TESS_WAIT_TIMEOUT) return 0;
    if (w == TESS_WAIT_FAILED) return -1;
    tess_nl_poll_event_t* out = (tess_nl_poll_event_t*)out_events;
    int32_t count = 0;
    for (TESS_DWORD i = 0u; i < nh && (uint32_t)count < max_events; i++) {
        if (WaitForSingleObject(hs[i], 0u) == TESS_WAIT_OBJECT_0) {
            out[count].token = snap[i].token;
            out[count].events = snap[i].events;
            out[count].pad = 0u;
            count++;
        }
    }
    return count;
}

TESS_RT_API int32_t tess_rt_pipe_create(void* out_fds) {
    AcquireSRWLockExclusive(&tess_win_io_lock);
    int32_t slot = -1;
    for (int32_t i = 0; i < TESS_WIN_MAX_PIPES; i++) {
        if (!tess_win_pipes[i].in_use) { slot = i; break; }
    }
    if (slot < 0) { ReleaseSRWLockExclusive(&tess_win_io_lock); return 1; }
    uint8_t* buf = (uint8_t*)tess_rt_alloc(TESS_WIN_PIPE_CAP);
    TESS_HANDLE rev = CreateEventA(NULL, 1, 0, NULL);
    TESS_HANDLE wev = CreateEventA(NULL, 1, 1, NULL);
    if (!buf || !rev || !wev) {
        tess_rt_free(buf);
        if (rev) CloseHandle(rev);
        if (wev) CloseHandle(wev);
        ReleaseSRWLockExclusive(&tess_win_io_lock);
        return 1;
    }
    tess_win_pipe_t* p = &tess_win_pipes[slot];
    InitializeCriticalSection(&p->cs);
    p->read_ev = rev;
    p->write_ev = wev;
    p->buf = buf;
    p->head = 0u;
    p->len = 0u;
    p->reader_open = 1;
    p->writer_open = 1;
    p->in_use = 1;
    ReleaseSRWLockExclusive(&tess_win_io_lock);
    int32_t res[2] = { TESS_WIN_FD_BASE + slot * 2, TESS_WIN_FD_BASE + slot * 2 + 1 };
    if (out_fds) memcpy(out_fds, res, sizeof(res));
    return 0;
}

TESS_RT_API int32_t tess_rt_fd_read(int32_t fd, uint8_t* dst, size_t len, void* out_count) {
    size_t zero = 0u;
    int is_write = 0;
    AcquireSRWLockShared(&tess_win_io_lock);
    tess_win_pipe_t* p = tess_win_pipe_lookup(fd, &is_write);
    if (!p || is_write) {
        ReleaseSRWLockShared(&tess_win_io_lock);
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        return 1;
    }
    EnterCriticalSection(&p->cs);
    ReleaseSRWLockShared(&tess_win_io_lock);
    if (p->len == 0u) {
        int eof = !p->writer_open;
        LeaveCriticalSection(&p->cs);
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        return eof ? 0 : 2;
    }
    size_t take = len < p->len ? len : p->len;
    size_t first = TESS_WIN_PIPE_CAP - p->head;
    if (first > take) first = take;
    if (dst && first > 0u) memcpy(dst, p->buf + p->head, first);
    if (dst && take > first) memcpy(dst + first, p->buf, take - first);
    p->head = (p->head + take) % TESS_WIN_PIPE_CAP;
    p->len -= take;
    if (p->len == 0u && p->writer_open) ResetEvent(p->read_ev);
    if (p->len < TESS_WIN_PIPE_CAP) SetEvent(p->write_ev);
    LeaveCriticalSection(&p->cs);
    if (out_count) memcpy(out_count, &take, sizeof(take));
    return 0;
}

TESS_RT_API int32_t tess_rt_fd_write(int32_t fd, const uint8_t* src, size_t len, void* out_count) {
    size_t zero = 0u;
    int is_write = 0;
    AcquireSRWLockShared(&tess_win_io_lock);
    tess_win_pipe_t* p = tess_win_pipe_lookup(fd, &is_write);
    if (!p || !is_write) {
        ReleaseSRWLockShared(&tess_win_io_lock);
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        return 1;
    }
    EnterCriticalSection(&p->cs);
    ReleaseSRWLockShared(&tess_win_io_lock);
    if (!p->reader_open) {
        LeaveCriticalSection(&p->cs);
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        return 1;
    }
    if (len == 0u) {
        LeaveCriticalSection(&p->cs);
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        return 0;
    }
    size_t avail = TESS_WIN_PIPE_CAP - p->len;
    if (avail == 0u) {
        LeaveCriticalSection(&p->cs);
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        return 2;
    }
    size_t take = len < avail ? len : avail;
    size_t tail = (p->head + p->len) % TESS_WIN_PIPE_CAP;
    size_t first = TESS_WIN_PIPE_CAP - tail;
    if (first > take) first = take;
    if (src && first > 0u) memcpy(p->buf + tail, src, first);
    if (src && take > first) memcpy(p->buf, src + first, take - first);
    p->len += take;
    SetEvent(p->read_ev);
    if (p->len == TESS_WIN_PIPE_CAP && p->reader_open) ResetEvent(p->write_ev);
    LeaveCriticalSection(&p->cs);
    if (out_count) memcpy(out_count, &take, sizeof(take));
    return 0;
}

TESS_RT_API void tess_rt_fd_close(int32_t fd) {
    int is_write = 0;
    AcquireSRWLockExclusive(&tess_win_io_lock);
    tess_win_pipe_t* p = tess_win_pipe_lookup(fd, &is_write);
    if (!p) { ReleaseSRWLockExclusive(&tess_win_io_lock); return; }
    EnterCriticalSection(&p->cs);
    if (is_write) { p->writer_open = 0; SetEvent(p->read_ev); }
    else { p->reader_open = 0; SetEvent(p->write_ev); }
    int destroy = (!p->reader_open && !p->writer_open);
    LeaveCriticalSection(&p->cs);
    if (destroy) {
        DeleteCriticalSection(&p->cs);
        CloseHandle(p->read_ev);
        CloseHandle(p->write_ev);
        tess_rt_free(p->buf);
        p->buf = NULL;
        p->in_use = 0;
    }
    ReleaseSRWLockExclusive(&tess_win_io_lock);
}

#ifdef TESS_RT_ENABLE_DL
static void tess_win_dl_set_err(const char* msg) {
    char* dst = tess_rt_dl_last_err;
    if (!msg) { dst[0] = '\0'; tess_rt_dl_last_err_len = 0u; return; }
    size_t n = strlen(msg);
    if (n >= 512u) n = 511u;
    memcpy(dst, msg, n);
    dst[n] = '\0';
    tess_rt_dl_last_err_len = n;
}

static void tess_win_dl_set_win_err(void) {
    TESS_DWORD err = GetLastError();
    if (err == 0u) { tess_win_dl_set_err("unknown dynamic library error"); return; }
    char* dst = tess_rt_dl_last_err;
    TESS_DWORD n = FormatMessageA(TESS_FORMAT_MESSAGE_FROM_SYSTEM | TESS_FORMAT_MESSAGE_IGNORE_INSERTS, NULL, err, 0u, dst, 511u, NULL);
    while (n > 0u && (dst[n - 1u] == '\r' || dst[n - 1u] == '\n')) n--;
    dst[n] = '\0';
    tess_rt_dl_last_err_len = (size_t)n;
}

static int tess_win_dl_copy_cstr(const uint8_t* ptr, size_t len, char* dst, size_t cap) {
    if (!ptr || len == 0u || len >= cap) return 0;
    for (size_t i = 0u; i < len; i++) if (ptr[i] == 0u) return 0;
    memcpy(dst, ptr, len);
    dst[len] = '\0';
    return 1;
}

TESS_RT_API void* tess_rt_dl_open(const uint8_t* path_ptr, size_t path_len) {
    char cpath[4096];
    if (!tess_win_dl_copy_cstr(path_ptr, path_len, cpath, sizeof(cpath))) {
        tess_win_dl_set_err("invalid dynamic library path");
        return NULL;
    }
    tess_win_dl_set_err(NULL);
    TESS_HMODULE h = LoadLibraryA(cpath);
    if (!h) tess_win_dl_set_win_err();
    return (void*)h;
}

TESS_RT_API void* tess_rt_dl_sym(void* handle, const uint8_t* sym_ptr, size_t sym_len) {
    if (!handle) { tess_win_dl_set_err("null dynamic library handle"); return NULL; }
    char csym[1024];
    if (!tess_win_dl_copy_cstr(sym_ptr, sym_len, csym, sizeof(csym))) {
        tess_win_dl_set_err("invalid dynamic symbol name");
        return NULL;
    }
    tess_win_dl_set_err(NULL);
    TESS_FARPROC p = GetProcAddress((TESS_HMODULE)handle, csym);
    if (!p) tess_win_dl_set_win_err();
    return (void*)(uintptr_t)p;
}

TESS_RT_API int32_t tess_rt_dl_close(void* handle) {
    if (!handle) return 0;
    tess_win_dl_set_err(NULL);
    if (!FreeLibrary((TESS_HMODULE)handle)) { tess_win_dl_set_win_err(); return -1; }
    return 0;
}

TESS_RT_API int32_t tess_rt_dl_error(uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t n = tess_rt_dl_last_err_len;
    size_t copy_n = n < dst_len ? n : dst_len;
    if (dst_ptr && copy_n > 0u) memcpy(dst_ptr, tess_rt_dl_last_err, copy_n);
    if (out_len) memcpy(out_len, &copy_n, sizeof(copy_n));
    return 0;
}
#endif /* TESS_RT_ENABLE_DL */

#else
#error "TESS_RT_NO_LIBC is supported only on Linux (x86_64/aarch64) and Windows (x86_64)"
#endif

#endif /* TESS_RT_NO_LIBC */
