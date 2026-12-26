/* Tess C11 Runtime Header
 *
 * Used in two modes:
 * 1. Standalone library mode (default, QBE backend): declarations have external
 *    linkage and link against precompiled `libtess_rt.a` (`tess_rt.c`).
 * 2. Single-TU static mode (`#define TESS_RT_STATIC 1`, C11 backend / Stage 0):
 *    all symbols have `static` linkage when `tess_rt.h` + `tess_rt.c` are
 *    embedded directly into the generated C11 translation unit.
 */
#ifndef TESS_RT_H
#define TESS_RT_H

/* Work around a GCC IPA bit-value constant propagation (`-fipa-bit-cp`) wrong-code
 * bug at `-O2`/`-O3` (observed in GCC 15.2.0): when propagating known bits across a
 * `MAX_EXPR` pass-through jump function (e.g. `tess_qbe_ext_to_256` -> `loadLimbs`
 * with `nbytes = max(src_bytes, 0)` where `src_bytes == 8`), GCC drops the `0x8` bit
 * from the merged callee bitmask `{8, 16, 32}` (`mask = 0x...30`), falsely proving
 * `nbytes` is a multiple of 16 and vectorizing `loadLimbs` into an OOB 32-byte load. */
#if defined(__GNUC__) && !defined(__clang__) && (__GNUC__ >= 7) && defined(__OPTIMIZE__)
#pragma GCC optimize ("no-ipa-bit-cp")
#endif

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef TESS_RT_NO_LIBC
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#else
#ifndef TESS_F128_FORCE_SOFT
#define TESS_F128_FORCE_SOFT 1
#endif
extern void* memcpy(void* dst, const void* src, size_t n);
extern void* memmove(void* dst, const void* src, size_t n);
extern void* memset(void* dst, int c, size_t n);
extern int memcmp(const void* a, const void* b, size_t n);
extern void* memchr(const void* s, int c, size_t n);
extern size_t strlen(const char* s);
extern int strcmp(const char* a, const char* b);
extern double fabs(double x);
extern float fabsf(float x);
extern double floor(double x);
extern float floorf(float x);
extern double ceil(double x);
extern float ceilf(float x);
extern double trunc(double x);
extern float truncf(float x);
extern double round(double x);
extern float roundf(float x);
extern double fmin(double x, double y);
extern float fminf(float x, float y);
extern double fmax(double x, double y);
extern float fmaxf(float x, float y);
extern double sqrt(double x);
extern float sqrtf(float x);
extern double fmod(double x, double y);
extern float fmodf(float x, float y);
extern double fma(double a, double b, double c);
extern float fmaf(float a, float b, float c);
extern double exp(double x);
extern float expf(float x);
extern double exp2(double x);
extern float exp2f(float x);
extern double log(double x);
extern float logf(float x);
extern double log2(double x);
extern float log2f(float x);
extern double sin(double x);
extern float sinf(float x);
extern double cos(double x);
extern float cosf(float x);
extern double tan(double x);
extern float tanf(float x);
extern double pow(double x, double y);
extern float powf(float x, float y);
static inline int tess_rt_isnan_f64(double x) {
    uint64_t u = 0;
    memcpy(&u, &x, sizeof(u));
    return ((u & 0x7FF0000000000000ULL) == 0x7FF0000000000000ULL) && ((u & 0x000FFFFFFFFFFFFFULL) != 0ULL);
}
static inline int tess_rt_isinf_f64(double x) {
    uint64_t u = 0;
    memcpy(&u, &x, sizeof(u));
    return (u & 0x7FFFFFFFFFFFFFFFULL) == 0x7FF0000000000000ULL;
}
#ifndef isnan
#define isnan(x) tess_rt_isnan_f64((double)(x))
#endif
#ifndef isinf
#define isinf(x) tess_rt_isinf_f64((double)(x))
#endif
#endif

typedef __int128 tess_i128;
typedef unsigned __int128 tess_u128;
#if !defined(TESS_F128_FORCE_SOFT) && defined(__SIZEOF_FLOAT128__)
typedef __float128 tess_f128;
#define TESS_F128_NATIVE 1
#elif !defined(TESS_F128_FORCE_SOFT) && defined(__FLT128_MANT_DIG__)
typedef _Float128 tess_f128;
#define TESS_F128_NATIVE 1
#elif !defined(TESS_F128_FORCE_SOFT) && defined(__LDBL_MANT_DIG__) && __LDBL_MANT_DIG__ == 113
typedef long double tess_f128;
#define TESS_F128_NATIVE 1
#else
typedef struct tess_f128 {
    uint64_t lo;
    uint64_t hi;
} tess_f128;
#endif

typedef struct tess_u256 {
    uint64_t w[4];
} tess_u256;

typedef struct tess_i256 {
    uint64_t w[4];
} tess_i256;

#if defined(__GNUC__) || defined(__clang__)
#define TESS_LIKELY(x) __builtin_expect(!!(x), 1)
#define TESS_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define TESS_UNUSED __attribute__((unused))
#define TESS_NORETURN __attribute__((noreturn))
#else
#define TESS_LIKELY(x) (x)
#define TESS_UNLIKELY(x) (x)
#define TESS_UNUSED
#define TESS_NORETURN _Noreturn
#endif

#ifdef TESS_RT_STATIC
#define TESS_RT_API static TESS_UNUSED
#define TESS_RT_NORETURN static TESS_NORETURN TESS_UNUSED
#define TESS_RT_TLS static _Thread_local
#else
#define TESS_RT_API TESS_UNUSED
#define TESS_RT_NORETURN TESS_NORETURN TESS_UNUSED
#define TESS_RT_TLS _Thread_local
#endif

/* Enable native WasmFX one-shot fiber runtime automatically for standalone
 * libtess_rt.a on x86_64/aarch64; single-TU C11 defines TESS_RT_ENABLE_FIBERS
 * only when the module actually uses continuations so Stage 0 stays portable. */
#if !defined(TESS_RT_ENABLE_FIBERS) && !defined(TESS_RT_STATIC)
#if defined(__x86_64__) || defined(__aarch64__)
#define TESS_RT_ENABLE_FIBERS 1
#endif
#endif

/* OS dynamic library loading (`dlopen` / `LoadLibraryA`) is opt-in:
 * enabled only when `TESS_RT_ENABLE_DL` is explicitly defined by the driver
 * (when the module calls `tess_rt/dl_*` or links native libraries). */

/* ---- Exception Handling (Return-Value Status + Cold TLS Payload Sideband) ---- */
typedef struct tess_exn_t {
    uint32_t tag;
    uint64_t payload_size;
    _Alignas(16) uint8_t payload[256];
} tess_exn_t;

typedef struct tess_eh_w {
    uint32_t val;
    uint8_t unwound;
} tess_eh_w;

typedef struct tess_eh_l {
    uint64_t val;
    uint8_t unwound;
} tess_eh_l;

typedef struct tess_eh_s {
    float val;
    uint8_t unwound;
} tess_eh_s;

typedef struct tess_eh_d {
    double val;
    uint8_t unwound;
} tess_eh_d;

#if defined(_WIN32) && defined(TESS_RT_NO_LIBC)
typedef struct tess_rt_tls_block {
    tess_exn_t eh_cur;
    void** ev_heads_buf;
    size_t ev_heads_cap;
    void* cur_cont;
    uint64_t tid;
    char dl_last_err[512];
    size_t dl_last_err_len;
    uintptr_t eh_bt[48];
    uint32_t eh_bt_len;
} tess_rt_tls_block_t;

TESS_RT_API tess_rt_tls_block_t* tess_rt_tls_get(void);
#define tess_eh_cur (tess_rt_tls_get()->eh_cur)
#define tess_rt_ev_heads_buf (tess_rt_tls_get()->ev_heads_buf)
#define tess_rt_ev_heads_cap (tess_rt_tls_get()->ev_heads_cap)
#define tess_rt_tls_tid (tess_rt_tls_get()->tid)
#define tess_rt_dl_last_err (tess_rt_tls_get()->dl_last_err)
#define tess_rt_dl_last_err_len (tess_rt_tls_get()->dl_last_err_len)
#define tess_eh_bt (tess_rt_tls_get()->eh_bt)
#define tess_eh_bt_len (tess_rt_tls_get()->eh_bt_len)
#else
#ifndef TESS_RT_STATIC
extern _Thread_local tess_exn_t tess_eh_cur;
#endif
#endif

/* ---- Core Trap / Unwind / Stack Trace / Test Runner ---- */
#define TESS_TRAP_GENERIC 0u
#define TESS_TRAP_NULL_PTR 1u
#define TESS_TRAP_UNALIGNED_PTR 2u
#define TESS_TRAP_OOB_INDEX 3u
#define TESS_TRAP_OOB_SLICE 4u
#define TESS_TRAP_INT_OVERFLOW 5u
#define TESS_TRAP_DIV_BY_ZERO 6u
#define TESS_TRAP_INVALID_BOOL 7u
#define TESS_TRAP_INVALID_NICHE 8u
#define TESS_TRAP_UNREACHABLE 9u
#define TESS_TRAP_UNHANDLED_UNWIND 10u

/* Exported runtime debug anchor read out-of-process by `tess debug`. */
typedef struct tess_dbg_runtime {
    uint32_t magic;
    uint32_t abi_version;
    void* cont_list_head;
    const void* trace_header;
    const void* dbg_meta;
    void* ev_provider_fn;
    size_t ev_count;
    uint64_t next_cont_id;
} tess_dbg_runtime_t;

#ifndef TESS_RT_STATIC
extern tess_dbg_runtime_t __tess_dbg_rt;
#endif

TESS_RT_NORETURN void tess_trap(void);
TESS_RT_NORETURN void tess_rt_trap_reason(uint32_t reason);
TESS_RT_NORETURN void tess_rt_unhandled_unwind(void);
TESS_RT_NORETURN void tess_unreachable(void);
TESS_RT_API void tess_rt_register_trace(const void* trace_header);
TESS_RT_API void tess_rt_register_dbg_meta(const void* dbg_meta);
TESS_RT_API void tess_rt_set_error_tag(uint32_t tag);
TESS_RT_API void tess_rt_set_backtrace_mode(uint32_t enabled);
TESS_RT_API void tess_rt_print_backtrace(void* fp, uintptr_t pc);
#ifdef TESS_RT_STATIC
static inline TESS_UNUSED void tess_check_ptr(const void* p, size_t align) {
    uintptr_t u = (uintptr_t)p;
    if (TESS_UNLIKELY(u == 0u || (align > 1u && (u & (align - 1u)) != 0u))) {
        tess_trap();
    }
}
static inline TESS_UNUSED void tess_check_niche_opt(uint64_t p, unsigned ptr_bytes) {
    if (ptr_bytes < 4u) return;
    uint64_t poison = (ptr_bytes <= 4u) ? 0xAAAAAAAAULL : 0xAAAAAAAAAAAAAAAAULL;
    if (TESS_UNLIKELY(p == poison)) {
        tess_trap();
    }
}
#else
TESS_RT_API void tess_check_ptr(const void* p, size_t align);
TESS_RT_API void tess_check_niche_opt(uint64_t p, unsigned ptr_bytes);
#endif
TESS_RT_API void tess_eh_set(uint32_t tag, const void* payload, uint64_t size);
TESS_RT_API void tess_eh_set_ref(tess_exn_t exn);
TESS_RT_API void tess_eh_set_ref_ptr(const void* exn_ptr);
TESS_RT_API void tess_eh_set_reject(void);
TESS_RT_API uint32_t tess_eh_take_cur(void* exn_out);
TESS_RT_API const void* tess_eh_exn_payload(const void* exn_ptr);
TESS_RT_API int tess_run_one_test(void (*fn)(void), const char* name);
TESS_RT_API int tess_run_one_test_eh(uint8_t (*fn)(void), const char* name);
TESS_RT_API void tess_rt_report_unknown_test(const char* name);

typedef struct tess_test_entry {
    const char* name;
    void* fn;
    uint32_t is_eh;
    uint32_t pad;
} tess_test_entry_t;

TESS_RT_API int32_t tess_rt_run_test_suite(int32_t argc, char** argv, const tess_test_entry_t* entries, size_t count);

/* ---- IEEE-754 f16 <-> f32 ---- */
TESS_RT_API float tess_f16_to_f32(uint16_t h);
TESS_RT_API uint16_t tess_f32_to_f16(float f);

/* ---- Bit-width Mask / Sign-Extend / Bit Manipulation ---- */
TESS_RT_API uint64_t tess_mask_u64(uint64_t v, unsigned bits);
TESS_RT_API int64_t tess_sext_i64(uint64_t v, unsigned bits);
TESS_RT_API tess_u128 tess_mask_u128(tess_u128 v, unsigned bits);
TESS_RT_API tess_i128 tess_sext_i128(tess_u128 v, unsigned bits);

TESS_RT_API uint64_t tess_clz_u64(uint64_t v, unsigned bits);
TESS_RT_API uint64_t tess_ctz_u64(uint64_t v, unsigned bits);
TESS_RT_API uint64_t tess_popcnt_u64(uint64_t v, unsigned bits);
TESS_RT_API uint64_t tess_rotl_u64(uint64_t v, uint64_t s, unsigned bits);
TESS_RT_API uint64_t tess_rotr_u64(uint64_t v, uint64_t s, unsigned bits);
TESS_RT_API tess_u128 tess_clz_u128(tess_u128 v, unsigned bits);
TESS_RT_API tess_u128 tess_ctz_u128(tess_u128 v, unsigned bits);
TESS_RT_API tess_u128 tess_popcnt_u128(tess_u128 v, unsigned bits);

/* ---- Bitpacked Struct Bitfield Load / Store ---- */
TESS_RT_API uint64_t tess_load_bits_u64(uint8_t* ptr, uint64_t bit_off, uint32_t bit_size);
TESS_RT_API int64_t tess_load_bits_i64(uint8_t* ptr, uint64_t bit_off, uint32_t bit_size);
TESS_RT_API void tess_store_bits_u64(uint8_t* ptr, uint64_t bit_off, uint32_t bit_size, uint64_t val);
TESS_RT_API tess_u128 tess_load_bits_u128(const uint8_t* ptr, uint64_t bit_off, unsigned bit_size);
TESS_RT_API tess_i128 tess_load_bits_i128(const uint8_t* ptr, uint64_t bit_off, unsigned bit_size);
TESS_RT_API void tess_store_bits_u128(uint8_t* ptr, uint64_t bit_off, unsigned bit_size, tess_u128 val);

/* ---- Checked / Trapping / Saturating Integer Arithmetic ---- */
TESS_RT_API int64_t tess_i64_min(unsigned bits);
TESS_RT_API int64_t tess_i64_max(unsigned bits);
TESS_RT_API uint64_t tess_u64_max(unsigned bits);
TESS_RT_API int64_t tess_add_i(int64_t a, int64_t b, unsigned bits);
TESS_RT_API uint64_t tess_add_u(uint64_t a, uint64_t b, unsigned bits);
TESS_RT_API int64_t tess_sub_i(int64_t a, int64_t b, unsigned bits);
TESS_RT_API uint64_t tess_sub_u(uint64_t a, uint64_t b, unsigned bits);
TESS_RT_API int64_t tess_mul_i(int64_t a, int64_t b, unsigned bits);
TESS_RT_API uint64_t tess_mul_u(uint64_t a, uint64_t b, unsigned bits);
TESS_RT_API int64_t tess_div_i(int64_t a, int64_t b, unsigned bits);
TESS_RT_API uint64_t tess_div_u(uint64_t a, uint64_t b);
TESS_RT_API int64_t tess_rem_i(int64_t a, int64_t b, unsigned bits);
TESS_RT_API uint64_t tess_rem_u(uint64_t a, uint64_t b);
TESS_RT_API int64_t tess_neg_i(int64_t a, unsigned bits);
TESS_RT_API tess_eh_l tess_add_i_checked(int64_t a, int64_t b, unsigned bits);
TESS_RT_API tess_eh_l tess_add_u_checked(uint64_t a, uint64_t b, unsigned bits);
TESS_RT_API tess_eh_l tess_sub_i_checked(int64_t a, int64_t b, unsigned bits);
TESS_RT_API tess_eh_l tess_sub_u_checked(uint64_t a, uint64_t b, unsigned bits);
TESS_RT_API tess_eh_l tess_mul_i_checked(int64_t a, int64_t b, unsigned bits);
TESS_RT_API tess_eh_l tess_mul_u_checked(uint64_t a, uint64_t b, unsigned bits);
TESS_RT_API tess_eh_l tess_div_i_checked(int64_t a, int64_t b, unsigned bits);
TESS_RT_API tess_eh_l tess_div_u_checked(uint64_t a, uint64_t b);
TESS_RT_API tess_eh_l tess_rem_i_checked(int64_t a, int64_t b, unsigned bits);
TESS_RT_API tess_eh_l tess_rem_u_checked(uint64_t a, uint64_t b);
TESS_RT_API tess_eh_l tess_neg_i_checked(int64_t a, unsigned bits);
TESS_RT_API int64_t tess_add_sat_i(int64_t a, int64_t b, unsigned bits);
TESS_RT_API uint64_t tess_add_sat_u(uint64_t a, uint64_t b, unsigned bits);
TESS_RT_API int64_t tess_sub_sat_i(int64_t a, int64_t b, unsigned bits);
TESS_RT_API uint64_t tess_sub_sat_u(uint64_t a, uint64_t b);
TESS_RT_API int64_t tess_mul_sat_i(int64_t a, int64_t b, unsigned bits);
TESS_RT_API uint64_t tess_mul_sat_u(uint64_t a, uint64_t b, unsigned bits);
TESS_RT_API uint64_t tess_shl_u(uint64_t a, uint64_t s, unsigned bits);
TESS_RT_API int64_t tess_shl_i(int64_t a, uint64_t s, unsigned bits);
TESS_RT_API uint64_t tess_shr_u(uint64_t a, uint64_t s, unsigned bits);
TESS_RT_API int64_t tess_shr_i(int64_t a, uint64_t s, unsigned bits);
TESS_RT_API tess_eh_l tess_shl_u_checked(uint64_t a, uint64_t s, unsigned bits);
TESS_RT_API tess_eh_l tess_shl_i_checked(int64_t a, uint64_t s, unsigned bits);
TESS_RT_API tess_eh_l tess_shr_u_checked(uint64_t a, uint64_t s, unsigned bits);
TESS_RT_API tess_eh_l tess_shr_i_checked(int64_t a, uint64_t s, unsigned bits);
TESS_RT_API int64_t tess_pow_i(int64_t base, int64_t exp, unsigned bits);
TESS_RT_API uint64_t tess_pow_u(uint64_t base, uint64_t exp, unsigned bits);
TESS_RT_API tess_i128 tess_add_i128(tess_i128 a, tess_i128 b);
TESS_RT_API tess_u128 tess_add_u128(tess_u128 a, tess_u128 b);
TESS_RT_API tess_i128 tess_sub_i128(tess_i128 a, tess_i128 b);
TESS_RT_API tess_u128 tess_sub_u128(tess_u128 a, tess_u128 b);
TESS_RT_API tess_i128 tess_mul_i128(tess_i128 a, tess_i128 b);
TESS_RT_API tess_u128 tess_mul_u128(tess_u128 a, tess_u128 b);
TESS_RT_API uint8_t tess_add_i128_checked(tess_i128 a, tess_i128 b, tess_i128* out);
TESS_RT_API uint8_t tess_add_u128_checked(tess_u128 a, tess_u128 b, tess_u128* out);
TESS_RT_API uint8_t tess_sub_i128_checked(tess_i128 a, tess_i128 b, tess_i128* out);
TESS_RT_API uint8_t tess_sub_u128_checked(tess_u128 a, tess_u128 b, tess_u128* out);
TESS_RT_API uint8_t tess_mul_i128_checked(tess_i128 a, tess_i128 b, tess_i128* out);
TESS_RT_API uint8_t tess_mul_u128_checked(tess_u128 a, tess_u128 b, tess_u128* out);

/* ---- QBE C-ABI Bridge Helpers ---- */
TESS_RT_API int64_t tess_qbe_cast_i_trap(int64_t x, unsigned dst_bits, int dst_signed);
TESS_RT_API uint64_t tess_qbe_cast_u_trap(uint64_t x, unsigned dst_bits, int dst_signed);
TESS_RT_API tess_eh_l tess_qbe_cast_i_checked(int64_t x, unsigned dst_bits, int dst_signed);
TESS_RT_API tess_eh_l tess_qbe_cast_u_checked(uint64_t x, unsigned dst_bits, int dst_signed);
TESS_RT_API int64_t tess_qbe_cast_i_sat(int64_t x, unsigned dst_bits, int dst_signed);
TESS_RT_API uint64_t tess_qbe_cast_u_sat(uint64_t x, unsigned dst_bits, int dst_signed);
TESS_RT_API int64_t tess_qbe_f64_to_i64(double f, unsigned dst_bits, int mode);
TESS_RT_API uint64_t tess_qbe_f64_to_u64(double f, unsigned dst_bits, int mode);
TESS_RT_API tess_eh_l tess_qbe_f64_to_i64_checked(double f, unsigned dst_bits);
TESS_RT_API tess_eh_l tess_qbe_f64_to_u64_checked(double f, unsigned dst_bits);

/* QBE pointer-based 128-bit helpers (return uint32_t so full 32-bit `w` reg is zero-extended at -O0) */
TESS_RT_API uint32_t tess_qbe_add_i128(const void* a, const void* b, void* out, int checked);
TESS_RT_API uint32_t tess_qbe_add_u128(const void* a, const void* b, void* out, int checked);
TESS_RT_API uint32_t tess_qbe_sub_i128(const void* a, const void* b, void* out, int checked);
TESS_RT_API uint32_t tess_qbe_sub_u128(const void* a, const void* b, void* out, int checked);
TESS_RT_API uint32_t tess_qbe_mul_i128(const void* a, const void* b, void* out, int checked);
TESS_RT_API uint32_t tess_qbe_mul_u128(const void* a, const void* b, void* out, int checked);
TESS_RT_API uint8_t tess_qbe_binop_128_ex(uint8_t* a, uint8_t* b, uint8_t* out, int32_t op, int32_t is_signed, int32_t mode, uint32_t bits);
TESS_RT_API void tess_qbe_wrap_u128(const void* a, const void* b, void* out, int op);
TESS_RT_API uint32_t tess_qbe_shift_128(const void* a, const void* b, void* out, int is_signed, int is_shr, int mode, unsigned bits);
TESS_RT_API uint32_t tess_qbe_divrem_128(const void* a, const void* b, void* out, int is_signed, int is_rem, int checked);
TESS_RT_API void tess_qbe_minmax_128(const void* a, const void* b, void* out, int is_signed, int is_max);
TESS_RT_API uint32_t tess_qbe_unop_128(const void* a, void* out, int op, unsigned bits);
TESS_RT_API void tess_qbe_abs_128(const void* a, void* out, int is_signed);
TESS_RT_API uint32_t tess_qbe_cmp_128(const void* a, const void* b, int is_signed, int op);
TESS_RT_API uint8_t tess_qbe_cast_wide_check(uint8_t* src, uint32_t src_bits, int32_t src_signed, uint32_t dst_bits, int32_t dst_signed, int32_t mode, uint8_t* out);
TESS_RT_API void tess_qbe_load_bits_128(const uint8_t* ptr, uint64_t bit_off, unsigned bit_size, int is_signed, void* out);
TESS_RT_API void tess_qbe_store_bits_128(uint8_t* ptr, uint64_t bit_off, unsigned bit_size, const void* val);
TESS_RT_API double tess_qbe_128_to_f64(const void* a, int is_signed);
TESS_RT_API float tess_qbe_128_to_f32(const void* a, int is_signed);
TESS_RT_API void tess_qbe_f64_to_128(double f, int is_signed, void* out);
TESS_RT_API uint32_t tess_qbe_f64_to_128_ex(double f, unsigned dst_bits, int is_signed, int mode, void* out);
TESS_RT_API tess_f128 tess_f128_from_bits(uint64_t lo, uint64_t hi);
TESS_RT_API void tess_f128_from_bits_out(uint64_t lo, uint64_t hi, uint8_t* out);
TESS_RT_API void tess_f128_to_bits_out(uint8_t* src, uint8_t* lo_out, uint8_t* hi_out);
TESS_RT_API tess_f128 tess_f128_from_f64(double f);
TESS_RT_API double tess_f128_to_f64(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_from_f32(float f);
TESS_RT_API float tess_f128_to_f32(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_from_i64(int64_t v);
TESS_RT_API int64_t tess_f128_to_i64(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_neg(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_add(tess_f128 a, tess_f128 b);
TESS_RT_API tess_f128 tess_f128_sub(tess_f128 a, tess_f128 b);
TESS_RT_API tess_f128 tess_f128_mul(tess_f128 a, tess_f128 b);
TESS_RT_API tess_f128 tess_f128_div(tess_f128 a, tess_f128 b);
TESS_RT_API int tess_f128_eq(tess_f128 a, tess_f128 b);
TESS_RT_API int tess_f128_ne(tess_f128 a, tess_f128 b);
TESS_RT_API int tess_f128_lt(tess_f128 a, tess_f128 b);
TESS_RT_API int tess_f128_le(tess_f128 a, tess_f128 b);
TESS_RT_API int tess_f128_gt(tess_f128 a, tess_f128 b);
TESS_RT_API int tess_f128_ge(tess_f128 a, tess_f128 b);
TESS_RT_API tess_f128 tess_f128_fabs(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_floor(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_ceil(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_trunc(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_round(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_sqrt(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_rsqrt(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_sin(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_cos(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_tan(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_exp(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_exp2(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_log(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_log2(tess_f128 x);
TESS_RT_API tess_f128 tess_f128_fmod(tess_f128 x, tess_f128 y);
TESS_RT_API tess_f128 tess_f128_pow(tess_f128 x, tess_f128 y);
TESS_RT_API tess_f128 tess_f128_fmin(tess_f128 x, tess_f128 y);
TESS_RT_API tess_f128 tess_f128_fmax(tess_f128 x, tess_f128 y);
TESS_RT_API tess_f128 tess_f128_fma(tess_f128 a, tess_f128 b, tess_f128 c);
TESS_RT_API void tess_qbe_f128_from_f64(double f, void* out);
TESS_RT_API double tess_qbe_f128_to_f64(const void* a);
TESS_RT_API uint8_t tess_f128_to_int_ex(uint8_t* a, uint32_t dst_bits, int32_t dst_signed, int32_t mode, uint8_t* out);
TESS_RT_API void tess_int_to_f128(uint8_t* src, uint32_t src_bits, int32_t src_signed, uint8_t* out);
TESS_RT_API void tess_qbe_f128_unop(const void* a, void* out, int op);
TESS_RT_API void tess_qbe_f128_binop(const void* a, const void* b, void* out, int op);
TESS_RT_API void tess_qbe_f128_fma(const void* a, const void* b, const void* c, void* out);
TESS_RT_API uint32_t tess_qbe_f128_cmp(const void* a, const void* b, int op);

/* ---- 256-bit Integer Bridges (implemented in `runtime/soft_i256.tess`) ---- */
TESS_RT_API uint32_t tess_qbe_cmp_256(uint8_t* a, uint8_t* b, int32_t is_signed, int32_t op);
TESS_RT_API uint8_t tess_qbe_unop_256(uint8_t* a, uint8_t* out, int32_t op, uint32_t bits);
TESS_RT_API uint8_t tess_qbe_binop_256(uint8_t* a, uint8_t* b, uint8_t* out, int32_t op, int32_t is_signed, int32_t checked, uint32_t bits);
TESS_RT_API void tess_qbe_ext_to_256(uint8_t* src, uint8_t* out, int32_t src_bytes, int32_t is_signed);
TESS_RT_API double tess_qbe_256_to_f64(uint8_t* a, int32_t is_signed);
TESS_RT_API void tess_qbe_f64_to_256(double f, int32_t is_signed, uint8_t* out);
TESS_RT_API uint8_t tess_qbe_f64_to_256_ex(double f, uint32_t dst_bits, int32_t is_signed, int32_t mode, uint8_t* out);
TESS_RT_API void** tess_rt_ev_heads_ptr(size_t count);

/* ---- Native WasmFX One-Shot Fiber Runtime ---- */
#ifdef TESS_RT_ENABLE_FIBERS
#define TESS_FIBER_STACK_SIZE (64u * 1024u)

enum {
    TESS_CONT_NEW = 0,
    TESS_CONT_SUSPENDED = 1,
    TESS_CONT_DONE = 2
};

enum {
    TESS_OUTCOME_NONE = 0,
    TESS_OUTCOME_RETURNED = 1,
    TESS_OUTCOME_SUSPENDED = 2,
    TESS_OUTCOME_THROWN = 3
};

#if defined(__x86_64__) && defined(_WIN32)
typedef struct tess_ctx_t {
    void* rsp;
    void* rbp;
    void* rbx;
    void* rdi;
    void* rsi;
    void* r12;
    void* r13;
    void* r14;
    void* r15;
    void* rip;
    void* stack_base;
    void* stack_limit;
    _Alignas(16) uint8_t xmm[10 * 16];
} tess_ctx_t;
#elif defined(__x86_64__)
typedef struct tess_ctx_t {
    void* rsp;
    void* rbp;
    void* rbx;
    void* r12;
    void* r13;
    void* r14;
    void* r15;
    void* rip;
} tess_ctx_t;
#elif defined(__aarch64__)
typedef struct tess_ctx_t {
    uint64_t x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30;
    uint64_t sp;
    uint64_t d8, d9, d10, d11, d12, d13, d14, d15;
} tess_ctx_t;
#else
#error "Native WasmFX fibers require x86_64 or aarch64"
#endif

typedef struct tess_cont {
    tess_ctx_t ctx;
    tess_ctx_t* caller_ctx;
    uint8_t* stack_base;
    void** ev_heads;
    size_t ev_count;
    uint8_t (*entry_fn)(struct tess_cont*);
    uint32_t state;
    uint32_t outcome;
    uint32_t suspend_tag;
    uint32_t abort_throw;
    uint32_t abort_tag;
    size_t xfer_size;
    size_t bind_off;
    _Alignas(16) uint8_t xfer[256];
    _Alignas(16) uint8_t bind_buf[256];
    tess_exn_t thrown_exn;
    struct tess_cont* parent_cont;
    struct tess_cont* dbg_prev;
    struct tess_cont* dbg_next;
    uint64_t dbg_id;
} tess_cont_t;

extern void tess_ctx_switch(tess_ctx_t* from, tess_ctx_t* to);
extern void tess_fiber_entry_asm(void);
void tess_fiber_trampoline(tess_cont_t* c);

typedef void* (*tess_ev_base_fn_t)(void);
TESS_RT_API void tess_rt_set_ev_provider(tess_ev_base_fn_t fn, size_t count);

TESS_RT_API tess_cont_t* tess_cont_create(uint8_t (*entry_fn)(tess_cont_t*));
TESS_RT_API void tess_cont_destroy(tess_cont_t* c);
TESS_RT_API tess_cont_t* tess_cont_bind_val(tess_cont_t* c, const void* val, size_t sz);
TESS_RT_API uint32_t tess_cont_suspend(uint32_t tag, const void* payload, size_t payload_sz, void* reply_out, size_t reply_sz);
TESS_RT_API uint32_t tess_cont_step(tess_cont_t* c);
TESS_RT_API uint32_t tess_cont_abort(tess_cont_t* c, uint32_t abort_tag);
TESS_RT_API uint32_t tess_cont_suspend_tag(const tess_cont_t* c);
TESS_RT_API void* tess_cont_xfer_ptr(tess_cont_t* c);
TESS_RT_API void* tess_cont_bind_buf_ptr(tess_cont_t* c);
TESS_RT_API void tess_cont_set_xfer(tess_cont_t* c, const void* src, size_t sz);
TESS_RT_API void tess_cont_take_throw(tess_cont_t* c);
TESS_RT_API uint32_t tess_cont_propagate_suspend(tess_cont_t* c);
#endif /* TESS_RT_ENABLE_FIBERS */

/* ---- Fixed-ABI Host Runtime Primitives (`external "tess_rt"/"..."`) ---- */
TESS_RT_API void tess_rt_set_args(int argc, char** argv);

/* I/O */
TESS_RT_API void tess_rt_stdout_write(const uint8_t* ptr, size_t len);
TESS_RT_API void tess_rt_stderr_write(const uint8_t* ptr, size_t len);
TESS_RT_API size_t tess_rt_stdin_read(uint8_t* ptr, size_t len);

/* Host / Args / Clock / Env */
TESS_RT_API size_t tess_rt_args_count(void);
TESS_RT_API uint8_t* tess_rt_args_get(size_t idx, void* out_len);
TESS_RT_API uint8_t* tess_rt_argv0(void* out_len);
TESS_RT_API uint32_t tess_rt_host_os(void);
TESS_RT_API uint32_t tess_rt_host_arch(void);
TESS_RT_API uint32_t tess_rt_cpu_count(void);
TESS_RT_NORETURN void tess_rt_exit(int32_t code);
TESS_RT_API int64_t tess_rt_clock_now(void);
TESS_RT_API int64_t tess_rt_clock_wall_ns(void);
TESS_RT_API void tess_rt_clock_now_parts(void* out_sec, void* out_nsec);
TESS_RT_API void tess_rt_clock_wall_parts(void* out_sec, void* out_nsec);
TESS_RT_API void tess_rt_sleep_ms(uint64_t ms);
TESS_RT_API uint8_t tess_rt_isatty(int32_t fd);
TESS_RT_API int32_t tess_rt_env_get(const uint8_t* key_ptr, size_t key_len, void* out_ptr, void* out_len);

/* Filesystem */
TESS_RT_API int32_t tess_rt_fs_read_file(const uint8_t* path_ptr, size_t path_len, void* out_ptr, void* out_len);
TESS_RT_API int32_t tess_rt_fs_stat(const uint8_t* path_ptr, size_t path_len, void* out_stat);
TESS_RT_API int32_t tess_rt_fs_lstat(const uint8_t* path_ptr, size_t path_len, void* out_stat);
TESS_RT_API int32_t tess_rt_term_raw_enter(void);
TESS_RT_API void tess_rt_term_raw_exit(void);
TESS_RT_API int32_t tess_rt_fs_open_read(const uint8_t* path_ptr, size_t path_len, void* out_handle);
TESS_RT_API int32_t tess_rt_fs_open_write(const uint8_t* path_ptr, size_t path_len, void* out_handle);
TESS_RT_API int32_t tess_rt_fs_read(uint32_t handle, uint8_t* dst_ptr, size_t dst_len, void* out_count);
TESS_RT_API int32_t tess_rt_fs_write(uint32_t handle, const uint8_t* data_ptr, size_t data_len, void* out_count);
TESS_RT_API void tess_rt_fs_close(uint32_t handle);
TESS_RT_API int32_t tess_rt_fs_rename(const uint8_t* old_ptr, size_t old_len, const uint8_t* new_ptr, size_t new_len);
TESS_RT_API int32_t tess_rt_fs_remove(const uint8_t* path_ptr, size_t path_len);
TESS_RT_API int32_t tess_rt_fs_mkdir(const uint8_t* path_ptr, size_t path_len);
TESS_RT_API int32_t tess_rt_fs_cwd(uint8_t* dst_ptr, size_t dst_len, void* out_len);
TESS_RT_API int32_t tess_rt_fs_realpath(const uint8_t* path_ptr, size_t path_len, uint8_t* dst_ptr, size_t dst_len, void* out_len);
TESS_RT_API int32_t tess_rt_fs_readlink(const uint8_t* path_ptr, size_t path_len, uint8_t* dst_ptr, size_t dst_len, void* out_len);
TESS_RT_API int32_t tess_rt_fs_list_dir(const uint8_t* path_ptr, size_t path_len, uint8_t* dst_ptr, size_t dst_len, void* out_len);
TESS_RT_API int32_t tess_rt_fs_chmod(const uint8_t* path_ptr, size_t path_len, uint32_t mode);
TESS_RT_API int32_t tess_rt_fs_symlink(const uint8_t* target_ptr, size_t target_len, const uint8_t* link_ptr, size_t link_len);

/* Process */
TESS_RT_API int32_t tess_rt_proc_run_ext(const uint8_t* args_ptr, size_t args_len, const uint8_t* cwd_ptr, size_t cwd_len, const uint8_t* env_ptr, size_t env_len, const uint8_t* in_ptr, size_t in_len, uint8_t* out_ptr, size_t out_len, uint8_t* err_ptr, size_t err_len, uint8_t capture, void* out_meta);
TESS_RT_API int32_t tess_rt_proc_spawn(const uint8_t* args_ptr, size_t args_len, const uint8_t* cwd_ptr, size_t cwd_len, const uint8_t* env_ptr, size_t env_len, const uint8_t* log_ptr, size_t log_len, void* out_pid);
TESS_RT_API int32_t tess_rt_proc_spawn_files(const uint8_t* args_ptr, size_t args_len, const uint8_t* cwd_ptr, size_t cwd_len, const uint8_t* env_ptr, size_t env_len, const uint8_t* out_path_ptr, size_t out_path_len, const uint8_t* err_path_ptr, size_t err_path_len, void* out_pid);
TESS_RT_API int32_t tess_rt_proc_kill(int64_t pid);
TESS_RT_API int32_t tess_rt_proc_wait(int64_t pid, void* out_exit);
TESS_RT_API int32_t tess_rt_proc_wait_any(void* out_pid, void* out_exit);

/* Virtual Memory & Freestanding Heap Allocator */
TESS_RT_API uint8_t* tess_rt_vmem_map(size_t size);
TESS_RT_API void tess_rt_vmem_unmap(void* ptr, size_t size);
TESS_RT_API int32_t tess_rt_vmem_protect(void* ptr, size_t size, uint32_t flags);
TESS_RT_API size_t tess_rt_page_size(void);
TESS_RT_API void* tess_rt_alloc(size_t size);
TESS_RT_API void* tess_rt_calloc(size_t nmemb, size_t size);
TESS_RT_API void* tess_rt_realloc(void* ptr, size_t size);
TESS_RT_API void tess_rt_free(void* ptr);

/* Atomics (order: 0=relaxed, 1=acquire, 2=release, 3=acq_rel, 4=seq_cst; op: 0=add, 1=sub, 2=and, 3=or, 4=xor) */
TESS_RT_API uint8_t tess_rt_atomic_load_u8(const void* ptr, uint32_t order);
TESS_RT_API uint16_t tess_rt_atomic_load_u16(const void* ptr, uint32_t order);
TESS_RT_API uint32_t tess_rt_atomic_load_u32(const void* ptr, uint32_t order);
TESS_RT_API uint64_t tess_rt_atomic_load_u64(const void* ptr, uint32_t order);
TESS_RT_API void tess_rt_atomic_store_u8(void* ptr, uint8_t val, uint32_t order);
TESS_RT_API void tess_rt_atomic_store_u16(void* ptr, uint16_t val, uint32_t order);
TESS_RT_API void tess_rt_atomic_store_u32(void* ptr, uint32_t val, uint32_t order);
TESS_RT_API void tess_rt_atomic_store_u64(void* ptr, uint64_t val, uint32_t order);
TESS_RT_API uint8_t tess_rt_atomic_xchg_u8(void* ptr, uint8_t val, uint32_t order);
TESS_RT_API uint16_t tess_rt_atomic_xchg_u16(void* ptr, uint16_t val, uint32_t order);
TESS_RT_API uint32_t tess_rt_atomic_xchg_u32(void* ptr, uint32_t val, uint32_t order);
TESS_RT_API uint64_t tess_rt_atomic_xchg_u64(void* ptr, uint64_t val, uint32_t order);
TESS_RT_API uint8_t tess_rt_atomic_cas_u8(void* ptr, void* expected_ptr, uint8_t desired, uint32_t succ_order, uint32_t fail_order);
TESS_RT_API uint8_t tess_rt_atomic_cas_u16(void* ptr, void* expected_ptr, uint16_t desired, uint32_t succ_order, uint32_t fail_order);
TESS_RT_API uint8_t tess_rt_atomic_cas_u32(void* ptr, void* expected_ptr, uint32_t desired, uint32_t succ_order, uint32_t fail_order);
TESS_RT_API uint8_t tess_rt_atomic_cas_u64(void* ptr, void* expected_ptr, uint64_t desired, uint32_t succ_order, uint32_t fail_order);
TESS_RT_API uint8_t tess_rt_atomic_rmw_u8(void* ptr, uint32_t op, uint8_t val, uint32_t order);
TESS_RT_API uint16_t tess_rt_atomic_rmw_u16(void* ptr, uint32_t op, uint16_t val, uint32_t order);
TESS_RT_API uint32_t tess_rt_atomic_rmw_u32(void* ptr, uint32_t op, uint32_t val, uint32_t order);
TESS_RT_API uint64_t tess_rt_atomic_rmw_u64(void* ptr, uint32_t op, uint64_t val, uint32_t order);
TESS_RT_API void tess_rt_atomic_fence(uint32_t order);

/* OS Threads, Futex Wait/Wake & Readiness Polling */
TESS_RT_API int32_t tess_rt_thread_spawn(void (*entry)(uint8_t*), void* arg, void* out_handle);
TESS_RT_API int32_t tess_rt_thread_join(uint64_t handle);
TESS_RT_API int32_t tess_rt_thread_detach(uint64_t handle);
TESS_RT_API void tess_rt_thread_yield(void);
TESS_RT_API uint64_t tess_rt_thread_current_id(void);
TESS_RT_API uint8_t tess_rt_thread_is_main(void);
TESS_RT_API int32_t tess_rt_futex_wait(void* addr, uint32_t expected, int64_t timeout_ns);
TESS_RT_API void tess_rt_futex_wake(void* addr, uint32_t count);
TESS_RT_API int32_t tess_rt_poll_fd2(int32_t fd, uint32_t events, int32_t wake_fd, int64_t timeout_ms);
TESS_RT_API int32_t tess_rt_poll_create(void);
TESS_RT_API void tess_rt_poll_destroy(int32_t pfd);
TESS_RT_API int32_t tess_rt_poll_add(int32_t pfd, int32_t fd, uint32_t events, uint64_t token);
TESS_RT_API int32_t tess_rt_poll_del(int32_t pfd, int32_t fd);
TESS_RT_API int32_t tess_rt_poll_wait(int32_t pfd, void* out_events, uint32_t max_events, int64_t timeout_ms);
TESS_RT_API int32_t tess_rt_pipe_create(void* out_fds);
TESS_RT_API int32_t tess_rt_fd_read(int32_t fd, uint8_t* dst, size_t len, void* out_count);
TESS_RT_API int32_t tess_rt_fd_write(int32_t fd, const uint8_t* src, size_t len, void* out_count);
TESS_RT_API void tess_rt_fd_close(int32_t fd);

/* OS CSPRNG, Non-blocking Sockets, DNS & System Root Certificates */
TESS_RT_API int32_t tess_rt_random_bytes(uint8_t* dst, size_t len);
TESS_RT_API int32_t tess_rt_net_socket(uint8_t family, uint8_t kind);
TESS_RT_API void tess_rt_net_close(int32_t fd);
TESS_RT_API int32_t tess_rt_net_bind(int32_t fd, const void* addr);
TESS_RT_API int32_t tess_rt_net_listen(int32_t fd, int32_t backlog);
TESS_RT_API int32_t tess_rt_net_accept(int32_t fd, void* out_peer, void* out_fd);
TESS_RT_API int32_t tess_rt_net_connect(int32_t fd, const void* addr);
TESS_RT_API int32_t tess_rt_net_connect_status(int32_t fd);
TESS_RT_API int32_t tess_rt_net_send(int32_t fd, const uint8_t* src, size_t len, void* out_n);
TESS_RT_API int32_t tess_rt_net_recv(int32_t fd, uint8_t* dst, size_t len, void* out_n);
TESS_RT_API int32_t tess_rt_net_sendto(int32_t fd, const uint8_t* src, size_t len, const void* addr, void* out_n);
TESS_RT_API int32_t tess_rt_net_recvfrom(int32_t fd, uint8_t* dst, size_t len, void* out_peer, void* out_n);
TESS_RT_API int32_t tess_rt_net_shutdown(int32_t fd, uint8_t how);
TESS_RT_API int32_t tess_rt_net_local_addr(int32_t fd, void* out_addr);
TESS_RT_API int32_t tess_rt_net_peer_addr(int32_t fd, void* out_addr);
TESS_RT_API int32_t tess_rt_net_set_opt(int32_t fd, uint32_t opt, int32_t val);
TESS_RT_API int32_t tess_rt_net_dns_resolve(const uint8_t* host_ptr, size_t host_len, void* out_addrs, uint32_t max_addrs, void* out_count);
TESS_RT_API int32_t tess_rt_tls_system_roots(uint8_t* dst, size_t dst_cap, void* out_len);

#ifdef TESS_RT_ENABLE_DL
/* Dynamic Library Loading (`dlopen`/`dlsym`/`dlclose` on POSIX, `LoadLibraryA`/`GetProcAddress`/`FreeLibrary` on Windows) */
TESS_RT_API void* tess_rt_dl_open(const uint8_t* path_ptr, size_t path_len);
TESS_RT_API void* tess_rt_dl_sym(void* handle, const uint8_t* sym_ptr, size_t sym_len);
TESS_RT_API int32_t tess_rt_dl_close(void* handle);
TESS_RT_API int32_t tess_rt_dl_error(uint8_t* dst_ptr, size_t dst_len, void* out_len);
#endif /* TESS_RT_ENABLE_DL */

/* Native Debugger Process-Control Primitives (Linux ptrace on x86_64/aarch64; -1 on unsupported OS) */
TESS_RT_API int64_t tess_rt_dbg_spawn(const uint8_t* exe_ptr, size_t exe_len, const uint8_t* packed_args, size_t packed_len);
TESS_RT_API int32_t tess_rt_dbg_wait(int64_t pid, uint32_t* out_kind, uint32_t* out_code);
TESS_RT_API int32_t tess_rt_dbg_cont(int64_t pid, int32_t sig);
TESS_RT_API int32_t tess_rt_dbg_step(int64_t pid);
TESS_RT_API int32_t tess_rt_dbg_kill(int64_t pid);
TESS_RT_API int32_t tess_rt_dbg_get_regs(int64_t pid, uint64_t* out_regs, uint32_t max_regs);
TESS_RT_API int32_t tess_rt_dbg_set_regs(int64_t pid, const uint64_t* regs, uint32_t count);
TESS_RT_API int64_t tess_rt_dbg_read_mem(int64_t pid, uint64_t addr, uint8_t* dst, size_t len);
TESS_RT_API int64_t tess_rt_dbg_write_mem(int64_t pid, uint64_t addr, const uint8_t* src, size_t len);
TESS_RT_API int32_t tess_rt_dbg_proc_base(int64_t pid, uint64_t* out_base);

#endif /* TESS_RT_H */
