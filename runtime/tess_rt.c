/* Tess C11 Runtime Implementation
 *
 * Compiled either standalone into `libtess_rt.a` (QBE backend) or concatenated
 * after `tess_rt.h` with `#define TESS_RT_STATIC 1` (single-TU C11 / Stage 0).
 */
#ifndef TESS_RT_H
#include "tess_rt.h"
#endif

#ifndef TESS_RT_NO_LIBC
#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <time.h>
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif
#if !defined(_WIN32)
#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#ifdef TESS_RT_ENABLE_DL
#include <dlfcn.h>
#endif
#if defined(__linux__)
#include <linux/futex.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#elif defined(__APPLE__)
#include <sys/event.h>
#endif
#else
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <direct.h>
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <windows.h>
#endif
#if !defined(__GNUC__) && !defined(__clang__)
#include <stdatomic.h>
#endif
#endif /* !TESS_RT_NO_LIBC */

/* =========================================================================
 * Core Trap, Exception Handling & Test Runner
 * ========================================================================= */

_Static_assert(sizeof(tess_exn_t) <= 272, "tess_exn_t exceeds QBE 272-byte exception slot");
_Static_assert(offsetof(tess_eh_w, unwound) == 4, "tess_eh_w unwound offset mismatch");
_Static_assert(offsetof(tess_eh_l, unwound) == 8, "tess_eh_l unwound offset mismatch");
_Static_assert(offsetof(tess_eh_s, unwound) == 4, "tess_eh_s unwound offset mismatch");
_Static_assert(offsetof(tess_eh_d, unwound) == 8, "tess_eh_d unwound offset mismatch");

#if !(defined(_WIN32) && defined(TESS_RT_NO_LIBC))
TESS_RT_TLS tess_exn_t tess_eh_cur;
static _Thread_local uintptr_t tess_eh_bt[48];
static _Thread_local uint32_t tess_eh_bt_len = 0u;
#endif

#define TESS_TRACE_MAGIC 0x43525454u
#define TESS_DBG_RT_MAGIC 0x54444247u
#define TESS_BT_CONT_SENTINEL ((uintptr_t)1u)

typedef struct tess_trace_header {
    uint32_t magic;
    uint32_t version;
    uint32_t func_count;
    uint32_t file_count;
    const uint64_t* func_addrs;
    const uint8_t* ro_blob;
    uint64_t ro_size;
} tess_trace_header_t;

tess_dbg_runtime_t __tess_dbg_rt = {
    TESS_DBG_RT_MAGIC, 1u, NULL, NULL, NULL, NULL, 0u, 1u
};

static const tess_trace_header_t* tess_rt_trace_hdr = NULL;
static uint32_t tess_rt_error_tag = 0xFFFFFFFFu;
static uint32_t tess_rt_bt_mode = 0u;

#ifdef TESS_RT_ENABLE_FIBERS
#if defined(_WIN32) && defined(TESS_RT_NO_LIBC)
#define tess_cur_cont (*(tess_cont_t**)&tess_rt_tls_get()->cur_cont)
#else
static _Thread_local tess_cont_t* tess_cur_cont = NULL;
#endif
#endif

static void tess_rt_stderr_cstr(const char* s);
static void tess_rt_stderr_u32(uint32_t v);

static TESS_UNUSED void tess_rt_stderr_hex64(uint64_t v) {
    static const char hex[] = "0123456789abcdef";
    uint8_t buf[18];
    buf[0] = (uint8_t)'0';
    buf[1] = (uint8_t)'x';
    for (int i = 0; i < 16; ++i) {
        buf[2 + i] = (uint8_t)hex[(v >> ((15 - i) * 4)) & 0xFu];
    }
    tess_rt_stderr_write(buf, 18u);
}

static uint32_t tess_rd_u32_le(const uint8_t* p) {
    return (uint32_t)p[0]
        | ((uint32_t)p[1] << 8)
        | ((uint32_t)p[2] << 16)
        | ((uint32_t)p[3] << 24);
}

static int tess_rd_uleb128(const uint8_t* p, size_t len, size_t* pos, uint64_t* out) {
    uint64_t res = 0u;
    unsigned shift = 0u;
    while (*pos < len && shift < 64u) {
        uint8_t b = p[(*pos)++];
        res |= (uint64_t)(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0u) {
            *out = res;
            return 1;
        }
        shift += 7u;
    }
    return 0;
}

static int tess_rd_sleb128(const uint8_t* p, size_t len, size_t* pos, int64_t* out) {
    uint64_t res = 0u;
    unsigned shift = 0u;
    uint8_t b = 0u;
    while (*pos < len && shift < 64u) {
        b = p[(*pos)++];
        res |= (uint64_t)(b & 0x7Fu) << shift;
        shift += 7u;
        if ((b & 0x80u) == 0u) {
            if (shift < 64u && (b & 0x40u) != 0u) {
                res |= (~(uint64_t)0u) << shift;
            }
            *out = (int64_t)res;
            return 1;
        }
    }
    return 0;
}

static int tess_trace_lookup(
    uintptr_t pc,
    const char** out_fn,
    const char** out_file,
    uint32_t* out_line,
    uint32_t* out_col
) {
    const tess_trace_header_t* hdr = tess_rt_trace_hdr;
    if (!hdr || hdr->magic != TESS_TRACE_MAGIC || hdr->version != 1u || hdr->func_count == 0u) {
        return 0;
    }
    if (!hdr->func_addrs || !hdr->ro_blob || hdr->ro_size < 16u) return 0;

    const uint8_t* ro = hdr->ro_blob;
    uint64_t ro_sz = hdr->ro_size;
    uint32_t meta_off = tess_rd_u32_le(ro + 0u);
    uint32_t files_off = tess_rd_u32_le(ro + 4u);
    uint32_t lines_off = tess_rd_u32_le(ro + 8u);
    uint32_t strtab_off = tess_rd_u32_le(ro + 12u);
    if ((uint64_t)meta_off + (uint64_t)hdr->func_count * 20u > ro_sz) return 0;
    if ((uint64_t)files_off + (uint64_t)hdr->file_count * 4u > ro_sz) return 0;
    if ((uint64_t)lines_off > ro_sz || (uint64_t)strtab_off >= ro_sz) return 0;

    uint64_t target = (uint64_t)pc;
    uint32_t nf = hdr->func_count;
    uint32_t found = 0xFFFFFFFFu;

    /* Fast binary search assuming standard ascending .text placement. */
    uint32_t lo = 0u, hi = nf;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        uint64_t faddr = hdr->func_addrs[mid];
        if (target < faddr) {
            hi = mid;
        } else {
            uint32_t fsz = tess_rd_u32_le(ro + meta_off + (size_t)mid * 20u);
            if (target < faddr + (uint64_t)fsz) {
                found = mid;
                break;
            }
            lo = mid + 1u;
        }
    }
    /* Linear fallback handles arbitrary linker section reordering (e.g. split .text chunks). */
    if (found == 0xFFFFFFFFu) {
        for (uint32_t i = 0u; i < nf; ++i) {
            uint64_t faddr = hdr->func_addrs[i];
            uint32_t fsz = tess_rd_u32_le(ro + meta_off + (size_t)i * 20u);
            if (target >= faddr && target < faddr + (uint64_t)fsz) {
                found = i;
                break;
            }
        }
    }
    if (found == 0xFFFFFFFFu) return 0;

    const uint8_t* fm = ro + meta_off + (size_t)found * 20u;
    uint32_t name_off = tess_rd_u32_le(fm + 4u);
    uint32_t fn_file = tess_rd_u32_le(fm + 8u);
    uint32_t line_start = tess_rd_u32_le(fm + 12u);
    uint32_t line_len = tess_rd_u32_le(fm + 16u);

    const char* fn_name = ((uint64_t)strtab_off + name_off < ro_sz)
        ? (const char*)(ro + strtab_off + name_off)
        : "<unknown>";
    uint32_t cur_file = fn_file;
    uint32_t cur_line = 0u;
    uint32_t cur_col = 0u;

    uint32_t rel_pc = (uint32_t)(target - hdr->func_addrs[found]);
    if (line_len > 0u && (uint64_t)lines_off + line_start + line_len <= ro_sz) {
        const uint8_t* lp = ro + lines_off + line_start;
        size_t pos = 0u;
        uint32_t acc_pc = 0u;
        int64_t acc_line = 0;
        uint32_t acc_file = fn_file;
        while (pos < (size_t)line_len) {
            uint64_t hdr_v = 0u;
            int64_t d_line = 0;
            uint64_t col_v = 0u;
            if (!tess_rd_uleb128(lp, (size_t)line_len, &pos, &hdr_v)) break;
            acc_pc += (uint32_t)(hdr_v >> 1);
            if (hdr_v & 1u) {
                uint64_t nf_v = 0u;
                if (!tess_rd_uleb128(lp, (size_t)line_len, &pos, &nf_v)) break;
                acc_file = (uint32_t)nf_v;
            }
            if (!tess_rd_sleb128(lp, (size_t)line_len, &pos, &d_line)) break;
            if (!tess_rd_uleb128(lp, (size_t)line_len, &pos, &col_v)) break;
            acc_line += d_line;
            if (acc_pc > rel_pc && cur_line > 0u) break;
            cur_file = acc_file;
            cur_line = (acc_line > 0) ? (uint32_t)acc_line : 0u;
            cur_col = (uint32_t)col_v;
            if (acc_pc > rel_pc) break;
        }
    }

    const char* file_name = NULL;
    if (cur_file < hdr->file_count) {
        uint32_t foff = tess_rd_u32_le(ro + files_off + (size_t)cur_file * 4u);
        if ((uint64_t)strtab_off + foff < ro_sz) {
            file_name = (const char*)(ro + strtab_off + foff);
        }
    }
    *out_fn = fn_name;
    *out_file = file_name;
    *out_line = cur_line;
    *out_col = cur_col;
    return 1;
}

#if defined(_WIN32)
#ifdef TESS_RT_NO_LIBC
extern __declspec(dllimport) uint16_t __stdcall RtlCaptureStackBackTrace(
    uint32_t frames_to_skip, uint32_t frames_to_capture, void** backtrace, uint32_t* hash);
#endif
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static uint32_t tess_rt_capture_bt_win(uint32_t skip, uintptr_t* out_pcs, uint32_t max_frames) {
    if (max_frames == 0u) return 0u;
    if (max_frames > 60u) max_frames = 60u;
    void* raw[60];
    uint16_t got = RtlCaptureStackBackTrace(skip + 1u, max_frames, raw, NULL);
    uint32_t n = 0u;
    for (uint16_t i = 0u; i < got && n < max_frames; ++i) {
        uintptr_t pc = (uintptr_t)raw[i];
        if (pc != 0u) out_pcs[n++] = (pc > 0u) ? (pc - 1u) : pc;
    }
    return n;
}
#endif

static uint32_t tess_rt_capture_bt(void* start_fp, uintptr_t start_pc, uintptr_t* out_pcs, uint32_t max_frames) {
#if defined(_WIN32)
    (void)start_fp;
    (void)start_pc;
    return tess_rt_capture_bt_win(1u, out_pcs, max_frames);
#else
    uint32_t n = 0u;
    if (start_pc != 0u && n < max_frames) {
        out_pcs[n++] = start_pc;
    }
    uintptr_t fp = (uintptr_t)start_fp;
#ifdef TESS_RT_ENABLE_FIBERS
    tess_cont_t* cur_cont = tess_cur_cont;
#endif
    uint32_t guard = 0u;
    uintptr_t sp_anchor = (uintptr_t)&guard;
    int on_main_stack = 1;
#ifdef TESS_RT_ENABLE_FIBERS
    if (cur_cont && cur_cont->stack_base) on_main_stack = 0;
#endif
    while (n < max_frames && guard < 128u) {
        ++guard;
        int fp_ok = (fp != 0u && (fp & 7u) == 0u && fp >= 4096u);
#ifdef TESS_RT_ENABLE_FIBERS
        if (fp_ok && cur_cont && cur_cont->stack_base) {
            uintptr_t sb = (uintptr_t)cur_cont->stack_base;
            uintptr_t se = sb + (uintptr_t)TESS_FIBER_STACK_SIZE;
            if (fp < sb || fp + 16u > se) fp_ok = 0;
        } else
#endif
        if (fp_ok && on_main_stack) {
            if (guard == 1u) {
                if (fp < sp_anchor || fp - sp_anchor >= (uintptr_t)(8u * 1024u * 1024u)) fp_ok = 0;
            } else {
                if (fp < sp_anchor || fp - sp_anchor >= (uintptr_t)(32u * 1024u * 1024u)) fp_ok = 0;
            }
        }
        if (fp_ok) {
            const uintptr_t* frame = (const uintptr_t*)fp;
            uintptr_t next_fp = frame[0];
            uintptr_t ret_pc = frame[1];
            if (ret_pc != 0u && n < max_frames) {
                out_pcs[n++] = ret_pc > 0u ? (ret_pc - 1u) : ret_pc;
            }
            if (next_fp > fp && next_fp - fp < (uintptr_t)(8u * 1024u * 1024u)) {
                fp = next_fp;
                continue;
            }
        }
#ifdef TESS_RT_ENABLE_FIBERS
        if (cur_cont && cur_cont->caller_ctx) {
            if (n + 2u <= max_frames) {
                out_pcs[n++] = TESS_BT_CONT_SENTINEL;
                out_pcs[n++] = (uintptr_t)cur_cont->dbg_id;
            }
            tess_ctx_t* cctx = cur_cont->caller_ctx;
#if defined(__x86_64__)
            uintptr_t c_pc = (uintptr_t)cctx->rip;
            fp = (uintptr_t)cctx->rbp;
#elif defined(__aarch64__)
            uintptr_t c_pc = (uintptr_t)cctx->x30;
            fp = (uintptr_t)cctx->x29;
#else
            uintptr_t c_pc = 0u;
            fp = 0u;
#endif
            cur_cont = cur_cont->parent_cont;
            on_main_stack = 0;
            if (c_pc != 0u && n < max_frames) {
                out_pcs[n++] = c_pc > 0u ? (c_pc - 1u) : c_pc;
            }
            continue;
        }
#endif
        break;
    }
    return n;
#endif
}

static void tess_rt_print_bt_pcs(const uintptr_t* pcs, uint32_t count) {
    if (count == 0u) return;
    tess_rt_stderr_cstr("stack backtrace:\n");
    uint32_t frame_idx = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        if (pcs[i] == TESS_BT_CONT_SENTINEL && i + 1u < count) {
            uint32_t cid = (uint32_t)pcs[++i];
            tess_rt_stderr_cstr("   --- continuation boundary (cont #");
            tess_rt_stderr_u32(cid);
            tess_rt_stderr_cstr(") ---\n");
            continue;
        }
        tess_rt_stderr_cstr("  ");
        tess_rt_stderr_u32(frame_idx++);
        tess_rt_stderr_cstr(": ");
        const char* fn_name = NULL;
        const char* file_name = NULL;
        uint32_t line = 0u, col = 0u;
        if (tess_trace_lookup(pcs[i], &fn_name, &file_name, &line, &col)) {
            tess_rt_stderr_cstr(fn_name ? fn_name : "<unknown>");
            if (file_name && line > 0u) {
                tess_rt_stderr_cstr(" (");
                tess_rt_stderr_cstr(file_name);
                tess_rt_stderr_cstr(":");
                tess_rt_stderr_u32(line);
                if (col > 0u) {
                    tess_rt_stderr_cstr(":");
                    tess_rt_stderr_u32(col);
                }
                tess_rt_stderr_cstr(")");
            }
        } else {
            tess_rt_stderr_hex64((uint64_t)pcs[i]);
        }
        tess_rt_stderr_cstr("\n");
    }
}

TESS_RT_API void tess_rt_register_trace(const void* trace_header) {
    tess_rt_trace_hdr = (const tess_trace_header_t*)trace_header;
    __tess_dbg_rt.trace_header = trace_header;
}

TESS_RT_API void tess_rt_register_dbg_meta(const void* dbg_meta) {
    __tess_dbg_rt.dbg_meta = dbg_meta;
}

TESS_RT_API void tess_rt_set_error_tag(uint32_t tag) {
    tess_rt_error_tag = tag;
}

TESS_RT_API void tess_rt_set_backtrace_mode(uint32_t enabled) {
    tess_rt_bt_mode = enabled;
}

TESS_RT_API void tess_rt_print_backtrace(void* fp, uintptr_t pc) {
    uintptr_t pcs[48];
    uint32_t n = tess_rt_capture_bt(fp, pc, pcs, 48u);
    tess_rt_print_bt_pcs(pcs, n);
}

static const char* tess_trap_reason_str(uint32_t reason) {
    switch (reason) {
        case TESS_TRAP_NULL_PTR: return "null pointer dereference";
        case TESS_TRAP_UNALIGNED_PTR: return "unaligned pointer dereference";
        case TESS_TRAP_OOB_INDEX: return "index out of bounds";
        case TESS_TRAP_OOB_SLICE: return "slice range out of bounds";
        case TESS_TRAP_INT_OVERFLOW: return "integer overflow";
        case TESS_TRAP_DIV_BY_ZERO: return "division or remainder by zero";
        case TESS_TRAP_INVALID_BOOL: return "invalid Bool value (poison or out of range)";
        case TESS_TRAP_INVALID_NICHE: return "invalid optional niche value (poison)";
        case TESS_TRAP_UNREACHABLE: return "reached unreachable code";
        case TESS_TRAP_UNHANDLED_UNWIND: return "unhandled effect unwind";
        default: return "runtime trap";
    }
}

static TESS_NORETURN TESS_UNUSED void tess_trap_raw(void) {
#if defined(__GNUC__) || defined(__clang__)
    __builtin_trap();
#else
    abort();
#endif
}

TESS_RT_NORETURN void tess_rt_trap_reason(uint32_t reason) {
    tess_rt_stderr_cstr("panic: ");
    tess_rt_stderr_cstr(tess_trap_reason_str(reason));
    tess_rt_stderr_cstr("\n");
    if (tess_rt_trace_hdr != NULL || tess_rt_bt_mode != 0u) {
#if defined(_WIN32)
        uintptr_t pcs[48];
        uint32_t n = tess_rt_capture_bt_win(1u, pcs, 48u);
        tess_rt_print_bt_pcs(pcs, n);
#elif defined(__GNUC__) || defined(__clang__)
        void* fp = __builtin_frame_address(0);
        uintptr_t ret_pc = (uintptr_t)__builtin_return_address(0);
        if (ret_pc > 0u) ret_pc -= 1u;
        if (fp && (((uintptr_t)fp) & 7u) == 0u) {
            const uintptr_t* cur = (const uintptr_t*)fp;
            tess_rt_print_backtrace((void*)cur[0], ret_pc);
        }
#endif
    }
    tess_trap_raw();
}

TESS_RT_NORETURN void tess_trap(void) {
    tess_rt_trap_reason(TESS_TRAP_GENERIC);
}

TESS_RT_NORETURN void tess_rt_unhandled_unwind(void) {
    if (tess_eh_cur.tag == tess_rt_error_tag && tess_eh_cur.payload_size == 16u) {
        const uint8_t* msg_ptr = NULL;
        uint64_t msg_len = 0u;
        memcpy(&msg_ptr, tess_eh_cur.payload, sizeof(msg_ptr));
        memcpy(&msg_len, tess_eh_cur.payload + 8u, sizeof(msg_len));
        tess_rt_stderr_cstr("panic: unhandled /ctrl/Error: ");
        if (msg_ptr && msg_len > 0u && msg_len < (1u << 20)) {
            tess_rt_stderr_write(msg_ptr, (size_t)msg_len);
        }
        tess_rt_stderr_cstr("\n");
    } else {
        tess_rt_stderr_cstr("panic: unhandled effect unwind (tag=");
        tess_rt_stderr_u32(tess_eh_cur.tag);
        tess_rt_stderr_cstr(")\n");
    }
    if (tess_eh_bt_len > 0u) {
        tess_rt_print_bt_pcs(tess_eh_bt, tess_eh_bt_len);
    } else if (tess_rt_trace_hdr != NULL) {
#if defined(_WIN32)
        uintptr_t pcs[48];
        uint32_t n = tess_rt_capture_bt_win(1u, pcs, 48u);
        tess_rt_print_bt_pcs(pcs, n);
#elif defined(__GNUC__) || defined(__clang__)
        void* fp = __builtin_frame_address(0);
        uintptr_t ret_pc = (uintptr_t)__builtin_return_address(0);
        if (ret_pc > 0u) ret_pc -= 1u;
        if (fp && (((uintptr_t)fp) & 7u) == 0u) {
            const uintptr_t* cur = (const uintptr_t*)fp;
            tess_rt_print_backtrace((void*)cur[0], ret_pc);
        }
#endif
    }
    tess_rt_exit(1);
}

TESS_RT_NORETURN void tess_unreachable(void) {
#if defined(__GNUC__) || defined(__clang__)
    __builtin_unreachable();
#else
    abort();
#endif
}

#ifndef TESS_RT_STATIC
TESS_RT_API void tess_check_ptr(const void* p, size_t align) {
    uintptr_t u = (uintptr_t)p;
    if (TESS_UNLIKELY(u == 0u || (align > 1u && (u & (align - 1u)) != 0u))) {
        tess_trap();
    }
}

TESS_RT_API void tess_check_niche_opt(uint64_t p, unsigned ptr_bytes) {
    if (ptr_bytes < 4u) return;
    uint64_t poison = (ptr_bytes <= 4u) ? 0xAAAAAAAAULL : 0xAAAAAAAAAAAAAAAAULL;
    if (TESS_UNLIKELY(p == poison)) {
        tess_trap();
    }
}
#endif

TESS_RT_API void tess_eh_set(uint32_t tag, const void* payload, uint64_t size) {
    if (size > sizeof(tess_eh_cur.payload)) tess_trap();
    tess_eh_cur.tag = tag;
    tess_eh_cur.payload_size = size;
    if (payload && size > 0u) {
        memcpy(tess_eh_cur.payload, payload, (size_t)size);
    }
    tess_eh_bt_len = 0u;
    if (TESS_UNLIKELY(tag == tess_rt_error_tag && tess_rt_bt_mode != 0u)) {
#if defined(_WIN32)
        tess_eh_bt_len = tess_rt_capture_bt_win(1u, tess_eh_bt, 48u);
#elif defined(__GNUC__) || defined(__clang__)
        void* fp = __builtin_frame_address(0);
        uintptr_t rpc = (uintptr_t)__builtin_return_address(0);
        if (rpc > 0u) rpc -= 1u;
        if (fp && (((uintptr_t)fp) & 7u) == 0u) {
            const uintptr_t* cur = (const uintptr_t*)fp;
            tess_eh_bt_len = tess_rt_capture_bt((void*)cur[0], rpc, tess_eh_bt, 48u);
        }
#endif
    }
}

TESS_RT_API void tess_eh_set_ref(tess_exn_t exn) {
    tess_eh_cur = exn;
}

TESS_RT_API void tess_eh_set_ref_ptr(const void* exn_ptr) {
    memcpy(&tess_eh_cur, exn_ptr, sizeof(tess_exn_t));
}

TESS_RT_API void tess_eh_set_reject(void) {
    tess_eh_cur.tag = 0u;
    tess_eh_cur.payload_size = 0u;
}

TESS_RT_API uint32_t tess_eh_take_cur(void* exn_out) {
    memcpy(exn_out, &tess_eh_cur, sizeof(tess_exn_t));
    return tess_eh_cur.tag;
}

TESS_RT_API const void* tess_eh_exn_payload(const void* exn_ptr) {
    return ((const tess_exn_t*)exn_ptr)->payload;
}

static TESS_UNUSED void tess_rt_stderr_cstr(const char* s) {
    if (!s) return;
    tess_rt_stderr_write((const uint8_t*)s, strlen(s));
}

static TESS_UNUSED void tess_rt_stderr_u32(uint32_t v) {
    uint8_t buf[16];
    size_t n = 0u;
    if (v == 0u) {
        buf[n++] = (uint8_t)'0';
    } else {
        uint8_t rev[16];
        size_t rn = 0u;
        while (v > 0u) {
            rev[rn++] = (uint8_t)('0' + (v % 10u));
            v /= 10u;
        }
        while (rn > 0u) buf[n++] = rev[--rn];
    }
    tess_rt_stderr_write(buf, n);
}

TESS_RT_API int tess_run_one_test(void (*fn)(void), const char* name) {
    (void)name;
    fn();
    return 0;
}

TESS_RT_API int tess_run_one_test_eh(uint8_t (*fn)(void), const char* name) {
    tess_eh_bt_len = 0u;
    if (fn() == 0u) {
        return 0;
    } else {
        tess_rt_stderr_cstr("test '");
        tess_rt_stderr_cstr(name ? name : "");
        if (tess_eh_cur.tag == tess_rt_error_tag && tess_eh_cur.payload_size == 16u) {
            const uint8_t* msg_ptr = NULL;
            uint64_t msg_len = 0u;
            memcpy(&msg_ptr, tess_eh_cur.payload, sizeof(msg_ptr));
            memcpy(&msg_len, tess_eh_cur.payload + 8u, sizeof(msg_len));
            tess_rt_stderr_cstr("' failed: ");
            if (msg_ptr && msg_len > 0u && msg_len < (1u << 20)) {
                tess_rt_stderr_write(msg_ptr, (size_t)msg_len);
            }
            tess_rt_stderr_cstr("\n");
        } else {
            tess_rt_stderr_cstr("' failed (unhandled exception tag=");
            tess_rt_stderr_u32(tess_eh_cur.tag);
            tess_rt_stderr_cstr(")\n");
        }
        if (tess_eh_bt_len > 0u) {
            tess_rt_print_bt_pcs(tess_eh_bt, tess_eh_bt_len);
        }
        return 1;
    }
}

TESS_RT_API void tess_rt_report_unknown_test(const char* name) {
    tess_rt_stderr_cstr("unknown test '");
    tess_rt_stderr_cstr(name ? name : "");
    tess_rt_stderr_cstr("'\n");
}

TESS_RT_API int32_t tess_rt_run_test_suite(int32_t argc, char** argv, const tess_test_entry_t* entries, size_t count) {
    const char* target = (argc > 1) ? argv[1] : NULL;
    int32_t failures = 0;
    int32_t ran = 0;
    for (size_t i = 0u; i < count; i++) {
        if (!target || strcmp(target, entries[i].name) == 0) {
            ran = 1;
            if (entries[i].is_eh != 0u) {
                failures += tess_run_one_test_eh((uint8_t (*)(void))entries[i].fn, entries[i].name);
            } else {
                failures += tess_run_one_test((void (*)(void))entries[i].fn, entries[i].name);
            }
        }
    }
    if (target && !ran) {
        tess_rt_report_unknown_test(target);
        return 2;
    }
    return failures == 0 ? 0 : 1;
}

/* =========================================================================
 * Bit-width Mask / Sign-Extend / 128-bit Bit Manipulation
 * (f16, clz/ctz/popcnt/rotl/rotr u64, load/store bits u64, i64_min/max,
 *  pow, and qbe_cast trap/sat live in `runtime/soft_*.tess`.)
 * ========================================================================= */

TESS_RT_API uint64_t tess_mask_u64(uint64_t v, unsigned bits) {
    if (bits >= 64u) return v;
    return v & (((uint64_t)1u << bits) - 1u);
}

TESS_RT_API int64_t tess_sext_i64(uint64_t v, unsigned bits) {
    if (bits >= 64u) return (int64_t)v;
    unsigned sh = 64u - bits;
    return (int64_t)(v << sh) >> sh;
}

TESS_RT_API tess_u128 tess_mask_u128(tess_u128 v, unsigned bits) {
    if (bits >= 128u) return v;
    return v & ((((tess_u128)1u) << bits) - 1u);
}

TESS_RT_API tess_i128 tess_sext_i128(tess_u128 v, unsigned bits) {
    if (bits >= 128u) return (tess_i128)v;
    unsigned sh = 128u - bits;
    return (tess_i128)(v << sh) >> sh;
}

TESS_RT_API tess_u128 tess_clz_u128(tess_u128 v, unsigned bits) {
    v = tess_mask_u128(v, bits);
    if (v == 0u) return bits;
    uint64_t hi = (uint64_t)(v >> 64);
    uint64_t lo = (uint64_t)v;
    unsigned c = hi ? (unsigned)__builtin_clzll(hi) : (64u + (unsigned)__builtin_clzll(lo));
    return (tess_u128)(c - (128u - bits));
}

TESS_RT_API tess_u128 tess_ctz_u128(tess_u128 v, unsigned bits) {
    v = tess_mask_u128(v, bits);
    if (v == 0u) return bits;
    uint64_t lo = (uint64_t)v;
    uint64_t hi = (uint64_t)(v >> 64);
    return lo ? (tess_u128)__builtin_ctzll(lo) : (tess_u128)(64u + (unsigned)__builtin_ctzll(hi));
}

TESS_RT_API tess_u128 tess_popcnt_u128(tess_u128 v, unsigned bits) {
    v = tess_mask_u128(v, bits);
    return (tess_u128)(__builtin_popcountll((uint64_t)v) + __builtin_popcountll((uint64_t)(v >> 64)));
}

/* =========================================================================
 * Bitpacked Struct Bitfield Load / Store (64-bit ops in `runtime/soft_bits.tess`)
 * ========================================================================= */

TESS_RT_API tess_u128 tess_load_bits_u128(const uint8_t* ptr, uint64_t bit_off, unsigned bit_size) {
    if (bit_size <= 64u) return (tess_u128)tess_load_bits_u64((uint8_t*)ptr, bit_off, (uint32_t)bit_size);
    uint64_t lo = tess_load_bits_u64((uint8_t*)ptr, bit_off, 64u);
    uint64_t hi = tess_load_bits_u64((uint8_t*)ptr, bit_off + 64u, (uint32_t)(bit_size - 64u));
    return ((tess_u128)hi << 64) | (tess_u128)lo;
}

TESS_RT_API tess_i128 tess_load_bits_i128(const uint8_t* ptr, uint64_t bit_off, unsigned bit_size) {
    return tess_sext_i128(tess_load_bits_u128(ptr, bit_off, bit_size), bit_size);
}

TESS_RT_API void tess_store_bits_u128(uint8_t* ptr, uint64_t bit_off, unsigned bit_size, tess_u128 val) {
    if (bit_size <= 64u) {
        tess_store_bits_u64(ptr, bit_off, bit_size, (uint64_t)val);
        return;
    }
    tess_store_bits_u64(ptr, bit_off, 64u, (uint64_t)val);
    tess_store_bits_u64(ptr, bit_off + 64u, bit_size - 64u, (uint64_t)(val >> 64));
}

/* =========================================================================
 * Checked / Trapping / Saturating Integer Arithmetic
 * ========================================================================= */

TESS_RT_API int64_t tess_add_i(int64_t a, int64_t b, unsigned bits) {
    tess_i128 r = (tess_i128)a + (tess_i128)b;
    if (r < (tess_i128)tess_i64_min(bits) || r > (tess_i128)tess_i64_max(bits)) tess_trap();
    return (int64_t)r;
}

TESS_RT_API uint64_t tess_add_u(uint64_t a, uint64_t b, unsigned bits) {
    tess_u128 r = (tess_u128)a + (tess_u128)b;
    if (r > (tess_u128)tess_u64_max(bits)) tess_trap();
    return (uint64_t)r;
}

TESS_RT_API int64_t tess_sub_i(int64_t a, int64_t b, unsigned bits) {
    tess_i128 r = (tess_i128)a - (tess_i128)b;
    if (r < (tess_i128)tess_i64_min(bits) || r > (tess_i128)tess_i64_max(bits)) tess_trap();
    return (int64_t)r;
}

TESS_RT_API uint64_t tess_sub_u(uint64_t a, uint64_t b, unsigned bits) {
    (void)bits;
    if (a < b) tess_trap();
    return a - b;
}

TESS_RT_API int64_t tess_mul_i(int64_t a, int64_t b, unsigned bits) {
    tess_i128 r = (tess_i128)a * (tess_i128)b;
    if (r < (tess_i128)tess_i64_min(bits) || r > (tess_i128)tess_i64_max(bits)) tess_trap();
    return (int64_t)r;
}

TESS_RT_API uint64_t tess_mul_u(uint64_t a, uint64_t b, unsigned bits) {
    tess_u128 r = (tess_u128)a * (tess_u128)b;
    if (r > (tess_u128)tess_u64_max(bits)) tess_trap();
    return (uint64_t)r;
}

TESS_RT_API int64_t tess_div_i(int64_t a, int64_t b, unsigned bits) {
    if (b == 0 || (a == tess_i64_min(bits) && b == -1)) tess_trap();
    return a / b;
}

TESS_RT_API uint64_t tess_div_u(uint64_t a, uint64_t b) {
    if (b == 0u) tess_trap();
    return a / b;
}

TESS_RT_API int64_t tess_rem_i(int64_t a, int64_t b, unsigned bits) {
    if (b == 0 || (a == tess_i64_min(bits) && b == -1)) tess_trap();
    return a % b;
}

TESS_RT_API uint64_t tess_rem_u(uint64_t a, uint64_t b) {
    if (b == 0u) tess_trap();
    return a % b;
}

TESS_RT_API int64_t tess_neg_i(int64_t a, unsigned bits) {
    if (a == tess_i64_min(bits)) tess_trap();
    return -a;
}

TESS_RT_API tess_eh_l tess_add_i_checked(int64_t a, int64_t b, unsigned bits) {
    tess_i128 r = (tess_i128)a + (tess_i128)b;
    if (r < (tess_i128)tess_i64_min(bits) || r > (tess_i128)tess_i64_max(bits)) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)(int64_t)r, 0u };
}

TESS_RT_API tess_eh_l tess_add_u_checked(uint64_t a, uint64_t b, unsigned bits) {
    tess_u128 r = (tess_u128)a + (tess_u128)b;
    if (r > (tess_u128)tess_u64_max(bits)) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)r, 0u };
}

TESS_RT_API tess_eh_l tess_sub_i_checked(int64_t a, int64_t b, unsigned bits) {
    tess_i128 r = (tess_i128)a - (tess_i128)b;
    if (r < (tess_i128)tess_i64_min(bits) || r > (tess_i128)tess_i64_max(bits)) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)(int64_t)r, 0u };
}

TESS_RT_API tess_eh_l tess_sub_u_checked(uint64_t a, uint64_t b, unsigned bits) {
    (void)bits;
    if (a < b) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ a - b, 0u };
}

TESS_RT_API tess_eh_l tess_mul_i_checked(int64_t a, int64_t b, unsigned bits) {
    tess_i128 r = (tess_i128)a * (tess_i128)b;
    if (r < (tess_i128)tess_i64_min(bits) || r > (tess_i128)tess_i64_max(bits)) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)(int64_t)r, 0u };
}

TESS_RT_API tess_eh_l tess_mul_u_checked(uint64_t a, uint64_t b, unsigned bits) {
    tess_u128 r = (tess_u128)a * (tess_u128)b;
    if (r > (tess_u128)tess_u64_max(bits)) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)r, 0u };
}

TESS_RT_API tess_eh_l tess_div_i_checked(int64_t a, int64_t b, unsigned bits) {
    if (b == 0 || (a == tess_i64_min(bits) && b == -1)) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)(a / b), 0u };
}

TESS_RT_API tess_eh_l tess_div_u_checked(uint64_t a, uint64_t b) {
    if (b == 0u) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ a / b, 0u };
}

TESS_RT_API tess_eh_l tess_rem_i_checked(int64_t a, int64_t b, unsigned bits) {
    if (b == 0 || (a == tess_i64_min(bits) && b == -1)) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)(a % b), 0u };
}

TESS_RT_API tess_eh_l tess_rem_u_checked(uint64_t a, uint64_t b) {
    if (b == 0u) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ a % b, 0u };
}

TESS_RT_API tess_eh_l tess_neg_i_checked(int64_t a, unsigned bits) {
    if (a == tess_i64_min(bits)) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)(-a), 0u };
}

TESS_RT_API int64_t tess_add_sat_i(int64_t a, int64_t b, unsigned bits) {
    tess_i128 r = (tess_i128)a + (tess_i128)b;
    int64_t lo = tess_i64_min(bits), hi = tess_i64_max(bits);
    return r < lo ? lo : (r > hi ? hi : (int64_t)r);
}

TESS_RT_API uint64_t tess_add_sat_u(uint64_t a, uint64_t b, unsigned bits) {
    tess_u128 r = (tess_u128)a + (tess_u128)b;
    uint64_t hi = tess_u64_max(bits);
    return r > hi ? hi : (uint64_t)r;
}

TESS_RT_API int64_t tess_sub_sat_i(int64_t a, int64_t b, unsigned bits) {
    tess_i128 r = (tess_i128)a - (tess_i128)b;
    int64_t lo = tess_i64_min(bits), hi = tess_i64_max(bits);
    return r < lo ? lo : (r > hi ? hi : (int64_t)r);
}

TESS_RT_API uint64_t tess_sub_sat_u(uint64_t a, uint64_t b) {
    return a < b ? 0u : a - b;
}

TESS_RT_API int64_t tess_mul_sat_i(int64_t a, int64_t b, unsigned bits) {
    tess_i128 r = (tess_i128)a * (tess_i128)b;
    int64_t lo = tess_i64_min(bits), hi = tess_i64_max(bits);
    return r < lo ? lo : (r > hi ? hi : (int64_t)r);
}

TESS_RT_API uint64_t tess_mul_sat_u(uint64_t a, uint64_t b, unsigned bits) {
    tess_u128 r = (tess_u128)a * (tess_u128)b;
    uint64_t hi = tess_u64_max(bits);
    return r > hi ? hi : (uint64_t)r;
}

TESS_RT_API uint64_t tess_shl_u(uint64_t a, uint64_t s, unsigned bits) {
    if (s >= bits) tess_trap();
    return tess_mask_u64(a << s, bits);
}

TESS_RT_API int64_t tess_shl_i(int64_t a, uint64_t s, unsigned bits) {
    if (s >= bits) tess_trap();
    return tess_sext_i64(((uint64_t)a) << s, bits);
}

TESS_RT_API uint64_t tess_shr_u(uint64_t a, uint64_t s, unsigned bits) {
    if (s >= bits) tess_trap();
    return tess_mask_u64(a, bits) >> s;
}

TESS_RT_API int64_t tess_shr_i(int64_t a, uint64_t s, unsigned bits) {
    if (s >= bits) tess_trap();
    return tess_sext_i64((uint64_t)a, bits) >> s;
}

TESS_RT_API tess_eh_l tess_shl_u_checked(uint64_t a, uint64_t s, unsigned bits) {
    if (s >= bits) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ tess_mask_u64(a << s, bits), 0u };
}

TESS_RT_API tess_eh_l tess_shl_i_checked(int64_t a, uint64_t s, unsigned bits) {
    if (s >= bits) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)tess_sext_i64(((uint64_t)a) << s, bits), 0u };
}

TESS_RT_API tess_eh_l tess_shr_u_checked(uint64_t a, uint64_t s, unsigned bits) {
    if (s >= bits) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ tess_mask_u64(a, bits) >> s, 0u };
}

TESS_RT_API tess_eh_l tess_shr_i_checked(int64_t a, uint64_t s, unsigned bits) {
    if (s >= bits) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)(tess_sext_i64((uint64_t)a, bits) >> s), 0u };
}

TESS_RT_API tess_i128 tess_add_i128(tess_i128 a, tess_i128 b) {
    tess_i128 r;
    if (__builtin_add_overflow(a, b, &r)) tess_trap();
    return r;
}

TESS_RT_API tess_u128 tess_add_u128(tess_u128 a, tess_u128 b) {
    tess_u128 r;
    if (__builtin_add_overflow(a, b, &r)) tess_trap();
    return r;
}

TESS_RT_API tess_i128 tess_sub_i128(tess_i128 a, tess_i128 b) {
    tess_i128 r;
    if (__builtin_sub_overflow(a, b, &r)) tess_trap();
    return r;
}

TESS_RT_API tess_u128 tess_sub_u128(tess_u128 a, tess_u128 b) {
    tess_u128 r;
    if (__builtin_sub_overflow(a, b, &r)) tess_trap();
    return r;
}

TESS_RT_API tess_i128 tess_mul_i128(tess_i128 a, tess_i128 b) {
    tess_i128 r;
    if (__builtin_mul_overflow(a, b, &r)) tess_trap();
    return r;
}

TESS_RT_API tess_u128 tess_mul_u128(tess_u128 a, tess_u128 b) {
    tess_u128 r;
    if (__builtin_mul_overflow(a, b, &r)) tess_trap();
    return r;
}

TESS_RT_API uint8_t tess_add_i128_checked(tess_i128 a, tess_i128 b, tess_i128* out) {
    tess_i128 r;
    if (__builtin_add_overflow(a, b, &r)) { tess_eh_set_reject(); return 1u; }
    *out = r;
    return 0u;
}

TESS_RT_API uint8_t tess_add_u128_checked(tess_u128 a, tess_u128 b, tess_u128* out) {
    tess_u128 r;
    if (__builtin_add_overflow(a, b, &r)) { tess_eh_set_reject(); return 1u; }
    *out = r;
    return 0u;
}

TESS_RT_API uint8_t tess_sub_i128_checked(tess_i128 a, tess_i128 b, tess_i128* out) {
    tess_i128 r;
    if (__builtin_sub_overflow(a, b, &r)) { tess_eh_set_reject(); return 1u; }
    *out = r;
    return 0u;
}

TESS_RT_API uint8_t tess_sub_u128_checked(tess_u128 a, tess_u128 b, tess_u128* out) {
    tess_u128 r;
    if (__builtin_sub_overflow(a, b, &r)) { tess_eh_set_reject(); return 1u; }
    *out = r;
    return 0u;
}

TESS_RT_API uint8_t tess_mul_i128_checked(tess_i128 a, tess_i128 b, tess_i128* out) {
    tess_i128 r;
    if (__builtin_mul_overflow(a, b, &r)) { tess_eh_set_reject(); return 1u; }
    *out = r;
    return 0u;
}

TESS_RT_API uint8_t tess_mul_u128_checked(tess_u128 a, tess_u128 b, tess_u128* out) {
    tess_u128 r;
    if (__builtin_mul_overflow(a, b, &r)) { tess_eh_set_reject(); return 1u; }
    *out = r;
    return 0u;
}

/* =========================================================================
 * QBE C-ABI Bridge Helpers
 * ========================================================================= */

TESS_RT_API tess_eh_l tess_qbe_cast_i_checked(int64_t x, unsigned dst_bits, int dst_signed) {
    tess_i128 v = (tess_i128)x;
    tess_i128 lo = dst_signed ? (tess_i128)tess_i64_min(dst_bits) : 0;
    tess_i128 hi = dst_signed ? (tess_i128)tess_i64_max(dst_bits) : (tess_i128)tess_u64_max(dst_bits);
    if (v < lo || v > hi) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)(int64_t)v, 0u };
}

TESS_RT_API tess_eh_l tess_qbe_cast_u_checked(uint64_t x, unsigned dst_bits, int dst_signed) {
    tess_u128 v = (tess_u128)x;
    tess_u128 hi = dst_signed ? (tess_u128)tess_i64_max(dst_bits) : (tess_u128)tess_u64_max(dst_bits);
    if (v > hi) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)v, 0u };
}

TESS_RT_API int64_t tess_qbe_f64_to_i64(double f, unsigned dst_bits, int mode) {
    double lo = (double)tess_i64_min(dst_bits);
    double hi = (double)tess_i64_max(dst_bits);
    if (mode == 2) {
        if (isnan(f)) return 0;
        if (f <= lo) return tess_i64_min(dst_bits);
        if (f >= hi) return tess_i64_max(dst_bits);
        return (int64_t)f;
    }
    if (isnan(f) || isinf(f)) tess_trap();
    double tf = trunc(f);
    if (tf < lo || tf >= hi + 1.0) tess_trap();
    return (int64_t)tf;
}

TESS_RT_API uint64_t tess_qbe_f64_to_u64(double f, unsigned dst_bits, int mode) {
    double hi = (double)tess_u64_max(dst_bits);
    if (mode == 2) {
        if (isnan(f) || f <= 0.0) return 0u;
        if (f >= hi) return tess_u64_max(dst_bits);
        return (uint64_t)f;
    }
    if (isnan(f) || isinf(f)) tess_trap();
    double tf = trunc(f);
    if (tf < 0.0 || tf >= hi + 1.0) tess_trap();
    return (tf == 0.0) ? 0u : (uint64_t)tf;
}

TESS_RT_API tess_eh_l tess_qbe_f64_to_i64_checked(double f, unsigned dst_bits) {
    double lo = (double)tess_i64_min(dst_bits);
    double hi = (double)tess_i64_max(dst_bits);
    if (isnan(f) || isinf(f)) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    double tf = trunc(f);
    if (tf < lo || tf >= hi + 1.0) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (uint64_t)(int64_t)tf, 0u };
}

TESS_RT_API tess_eh_l tess_qbe_f64_to_u64_checked(double f, unsigned dst_bits) {
    double hi = (double)tess_u64_max(dst_bits);
    if (isnan(f) || isinf(f)) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    double tf = trunc(f);
    if (tf < 0.0 || tf >= hi + 1.0) {
        tess_eh_set_reject();
        return (tess_eh_l){ 0u, 1u };
    }
    return (tess_eh_l){ (tf == 0.0) ? 0u : (uint64_t)tf, 0u };
}

/* Pointer-based 128-bit Integer & f128 Bridges for QBE */

TESS_RT_API uint32_t tess_qbe_add_i128(const void* a, const void* b, void* out, int checked) {
    tess_i128 x, y, r;
    memcpy(&x, a, 16);
    memcpy(&y, b, 16);
    if (checked) {
        if (tess_add_i128_checked(x, y, &r)) return 1u;
    } else {
        r = tess_add_i128(x, y);
    }
    memcpy(out, &r, 16);
    return 0u;
}

TESS_RT_API uint32_t tess_qbe_add_u128(const void* a, const void* b, void* out, int checked) {
    tess_u128 x, y, r;
    memcpy(&x, a, 16);
    memcpy(&y, b, 16);
    if (checked) {
        if (tess_add_u128_checked(x, y, &r)) return 1u;
    } else {
        r = tess_add_u128(x, y);
    }
    memcpy(out, &r, 16);
    return 0u;
}

TESS_RT_API uint32_t tess_qbe_sub_i128(const void* a, const void* b, void* out, int checked) {
    tess_i128 x, y, r;
    memcpy(&x, a, 16);
    memcpy(&y, b, 16);
    if (checked) {
        if (tess_sub_i128_checked(x, y, &r)) return 1u;
    } else {
        r = tess_sub_i128(x, y);
    }
    memcpy(out, &r, 16);
    return 0u;
}

TESS_RT_API uint32_t tess_qbe_sub_u128(const void* a, const void* b, void* out, int checked) {
    tess_u128 x, y, r;
    memcpy(&x, a, 16);
    memcpy(&y, b, 16);
    if (checked) {
        if (tess_sub_u128_checked(x, y, &r)) return 1u;
    } else {
        r = tess_sub_u128(x, y);
    }
    memcpy(out, &r, 16);
    return 0u;
}

TESS_RT_API uint32_t tess_qbe_mul_i128(const void* a, const void* b, void* out, int checked) {
    tess_i128 x, y, r;
    memcpy(&x, a, 16);
    memcpy(&y, b, 16);
    if (checked) {
        if (tess_mul_i128_checked(x, y, &r)) return 1u;
    } else {
        r = tess_mul_i128(x, y);
    }
    memcpy(out, &r, 16);
    return 0u;
}

TESS_RT_API uint32_t tess_qbe_mul_u128(const void* a, const void* b, void* out, int checked) {
    tess_u128 x, y, r;
    memcpy(&x, a, 16);
    memcpy(&y, b, 16);
    if (checked) {
        if (tess_mul_u128_checked(x, y, &r)) return 1u;
    } else {
        r = tess_mul_u128(x, y);
    }
    memcpy(out, &r, 16);
    return 0u;
}

TESS_RT_API void tess_qbe_wrap_u128(const void* a, const void* b, void* out, int op) {
    tess_u128 x, y, r = 0;
    memcpy(&x, a, 16);
    memcpy(&y, b, 16);
    if (op == 0) r = x + y;
    else if (op == 1) r = x - y;
    else if (op == 2) r = x * y;
    else if (op == 3) r = x & y;
    else if (op == 4) r = x | y;
    else if (op == 5) r = x ^ y;
    else if (op == 6) r = x << ((unsigned)y & 127u);
    else if (op == 7) r = x >> ((unsigned)y & 127u);
    else if (op == 8) r = (tess_u128)(((tess_i128)x) >> ((unsigned)y & 127u));
    memcpy(out, &r, 16);
}

TESS_RT_API uint32_t tess_qbe_shift_128(const void* a, const void* b, void* out, int is_signed, int is_shr, int mode, unsigned bits) {
    tess_u128 x, y, r = 0;
    memcpy(&x, a, 16);
    memcpy(&y, b, 16);
    if (bits == 0u || bits > 128u) bits = 128u;
    if (mode != 0 && y >= (tess_u128)bits) {
        if (mode == 2) { tess_eh_set_reject(); return 1u; }
        tess_trap();
    }
    unsigned sh = (unsigned)(y % (tess_u128)bits);
    if (is_shr) {
        if (is_signed) {
            tess_i128 sx = tess_sext_i128(x, bits);
            r = (tess_u128)(sx >> sh);
        } else {
            r = tess_mask_u128(x, bits) >> sh;
        }
    } else {
        r = x << sh;
    }
    if (bits < 128u) {
        r = is_signed ? (tess_u128)tess_sext_i128(r, bits) : tess_mask_u128(r, bits);
    }
    memcpy(out, &r, 16);
    return 0u;
}

TESS_RT_API uint32_t tess_qbe_divrem_128(const void* a, const void* b, void* out, int is_signed, int is_rem, int checked) {
    if (is_signed) {
        tess_i128 x, y, r;
        memcpy(&x, a, 16);
        memcpy(&y, b, 16);
        tess_i128 min_i128 = (tess_i128)((tess_u128)1u << 127);
        if (y == 0 || (x == min_i128 && y == -1)) {
            if (checked) { tess_eh_set_reject(); return 1u; } else tess_trap();
        }
        r = is_rem ? (x % y) : (x / y);
        memcpy(out, &r, 16);
    } else {
        tess_u128 x, y, r;
        memcpy(&x, a, 16);
        memcpy(&y, b, 16);
        if (y == 0) {
            if (checked) { tess_eh_set_reject(); return 1u; } else tess_trap();
        }
        r = is_rem ? (x % y) : (x / y);
        memcpy(out, &r, 16);
    }
    return 0u;
}

TESS_RT_API void tess_qbe_minmax_128(const void* a, const void* b, void* out, int is_signed, int is_max) {
    if (is_signed) {
        tess_i128 x, y, r;
        memcpy(&x, a, 16);
        memcpy(&y, b, 16);
        r = is_max ? (x > y ? x : y) : (x < y ? x : y);
        memcpy(out, &r, 16);
    } else {
        tess_u128 x, y, r;
        memcpy(&x, a, 16);
        memcpy(&y, b, 16);
        r = is_max ? (x > y ? x : y) : (x < y ? x : y);
        memcpy(out, &r, 16);
    }
}

TESS_RT_API uint32_t tess_qbe_unop_128(const void* a, void* out, int op, unsigned bits) {
    tess_u128 x, r = 0;
    memcpy(&x, a, 16);
    if (op == 0) r = (tess_u128)tess_sub_i128(0, (tess_i128)x);
    else if (op == 1) {
        tess_i128 sr;
        if (tess_sub_i128_checked(0, (tess_i128)x, &sr)) return 1u;
        r = (tess_u128)sr;
    }
    else if (op == 2) r = -x;
    else if (op == 3) {
        tess_i128 min_i128 = (tess_i128)((tess_u128)1u << 127);
        tess_i128 sx = (tess_i128)x;
        if (sx == min_i128) tess_trap();
        r = (tess_u128)(sx < 0 ? -sx : sx);
    }
    else if (op == 4) r = ~x;
    else if (op == 5) r = tess_clz_u128(x, bits);
    else if (op == 6) r = tess_ctz_u128(x, bits);
    else if (op == 7) r = tess_popcnt_u128(x, bits);
    else if (op == 8) r = tess_mask_u128(x, bits);
    else if (op == 9) r = (tess_u128)tess_sext_i128(x, bits);
    memcpy(out, &r, 16);
    return 0u;
}

TESS_RT_API void tess_qbe_abs_128(const void* a, void* out, int is_signed) {
    tess_u128 x;
    memcpy(&x, a, 16);
    if (!is_signed) {
        memcpy(out, &x, 16);
        return;
    }
    tess_i128 min_i128 = (tess_i128)((tess_u128)1u << 127);
    tess_i128 sx = (tess_i128)x;
    if (sx == min_i128) tess_trap();
    tess_u128 r = (tess_u128)(sx < 0 ? -sx : sx);
    memcpy(out, &r, 16);
}

/* `tess_qbe_cast_wide_check` is defined in the 256-bit section below so it supports 1..256 bits uniformly. */

TESS_RT_API uint32_t tess_qbe_cmp_128(const void* a, const void* b, int is_signed, int op) {
    if (is_signed) {
        tess_i128 x, y;
        memcpy(&x, a, 16);
        memcpy(&y, b, 16);
        switch (op) {
            case 0: return x == y;
            case 1: return x != y;
            case 2: return x < y;
            case 3: return x <= y;
            case 4: return x > y;
            default: return x >= y;
        }
    } else {
        tess_u128 x, y;
        memcpy(&x, a, 16);
        memcpy(&y, b, 16);
        switch (op) {
            case 0: return x == y;
            case 1: return x != y;
            case 2: return x < y;
            case 3: return x <= y;
            case 4: return x > y;
            default: return x >= y;
        }
    }
}

TESS_RT_API void tess_qbe_load_bits_128(const uint8_t* ptr, uint64_t bit_off, unsigned bit_size, int is_signed, void* out) {
    tess_u128 r = is_signed ? (tess_u128)tess_load_bits_i128(ptr, bit_off, bit_size) : tess_load_bits_u128(ptr, bit_off, bit_size);
    memcpy(out, &r, 16);
}

TESS_RT_API void tess_qbe_store_bits_128(uint8_t* ptr, uint64_t bit_off, unsigned bit_size, const void* val) {
    tess_u128 v;
    memcpy(&v, val, 16);
    tess_store_bits_u128(ptr, bit_off, bit_size, v);
}

TESS_RT_API double tess_qbe_128_to_f64(const void* a, int is_signed) {
    if (is_signed) {
        tess_i128 x;
        memcpy(&x, a, 16);
        return (double)x;
    }
    tess_u128 x;
    memcpy(&x, a, 16);
    return (double)x;
}

TESS_RT_API float tess_qbe_128_to_f32(const void* a, int is_signed) {
    if (is_signed) {
        tess_i128 x;
        memcpy(&x, a, 16);
        return (float)x;
    }
    tess_u128 x;
    memcpy(&x, a, 16);
    return (float)x;
}

TESS_RT_API uint32_t tess_qbe_f64_to_128_ex(double f, unsigned dst_bits, int is_signed, int mode, void* out) {
    /* mode: 0 = trap, 1 = checked, 2 = sat */
    if (dst_bits == 0u || dst_bits > 128u) dst_bits = 128u;
    tess_u128 umax = (dst_bits >= 128u) ? ~(tess_u128)0u : (((tess_u128)1u << dst_bits) - 1u);
    tess_i128 smin = (dst_bits >= 128u) ? (tess_i128)((tess_u128)1u << 127) : -(tess_i128)((tess_u128)1u << (dst_bits - 1u));
    tess_i128 smax = (dst_bits >= 128u) ? (tess_i128)(((tess_u128)1u << 127) - 1u) : (tess_i128)(((tess_u128)1u << (dst_bits - 1u)) - 1u);
    tess_u128 res = 0u;
    if (isnan(f)) {
        if (mode == 2) { memcpy(out, &res, 16); return 0u; }
        if (mode == 1) { tess_eh_set_reject(); return 1u; }
        tess_trap();
    }
    uint64_t fb = 0u;
    memcpy(&fb, &f, 8u);
    int neg = (int)(fb >> 63);
    int exp = (int)((fb >> 52) & 0x7FFu) - 1023;
    uint64_t mant = (fb & 0x000FFFFFFFFFFFFFULL) | (1ULL << 52);
    if (isinf(f) || exp >= (is_signed ? (int)dst_bits - 1 : (int)dst_bits)) {
        /* Special case: exact -2^(dst_bits-1) fits in signed int */
        if (is_signed && neg && !isinf(f) && exp == (int)dst_bits - 1 && (fb & 0x000FFFFFFFFFFFFFULL) == 0ULL) {
            res = (tess_u128)smin;
            memcpy(out, &res, 16);
            return 0u;
        }
        if (mode == 2) {
            res = is_signed ? (neg ? (tess_u128)smin : (tess_u128)smax) : (neg ? 0u : umax);
            memcpy(out, &res, 16);
            return 0u;
        }
        if (mode == 1) { tess_eh_set_reject(); return 1u; }
        tess_trap();
    }
    if (!is_signed && neg && f <= -1.0) {
        if (mode == 2) { memcpy(out, &res, 16); return 0u; }
        if (mode == 1) { tess_eh_set_reject(); return 1u; }
        tess_trap();
    }
    if (exp < 0) {
        memcpy(out, &res, 16);
        return 0u;
    }
    tess_u128 mag = (exp >= 52) ? ((tess_u128)mant << (unsigned)(exp - 52)) : ((tess_u128)mant >> (unsigned)(52 - exp));
    res = (is_signed && neg) ? (tess_u128)(-(tess_i128)mag) : mag;
    memcpy(out, &res, 16);
    return 0u;
}

TESS_RT_API void tess_qbe_f64_to_128(double f, int is_signed, void* out) {
    (void)tess_qbe_f64_to_128_ex(f, 128u, is_signed, 0, out);
}

/* ---- IEEE-754 Binary128 (F128) Exact Bitwise & 113-bit Math Helpers ---- */

TESS_RT_API tess_f128 tess_f128_from_bits(uint64_t lo, uint64_t hi) {
#ifdef TESS_F128_NATIVE
    uint64_t limbs[2] = { lo, hi };
    tess_f128 r;
    memcpy(&r, limbs, 16u);
    return r;
#else
    tess_f128 r;
    r.lo = lo;
    r.hi = hi;
    return r;
#endif
}

static inline void tess_f128_to_bits(tess_f128 x, uint64_t* lo_out, uint64_t* hi_out) {
#ifdef TESS_F128_NATIVE
    uint64_t limbs[2];
    memcpy(limbs, &x, 16u);
    *lo_out = limbs[0];
    *hi_out = limbs[1];
#else
    *lo_out = x.lo;
    *hi_out = x.hi;
#endif
}

TESS_RT_API void tess_f128_from_bits_out(uint64_t lo, uint64_t hi, uint8_t* out) {
    tess_f128 v = tess_f128_from_bits(lo, hi);
    memcpy(out, &v, 16u);
}

TESS_RT_API void tess_f128_to_bits_out(uint8_t* src, uint8_t* lo_out, uint8_t* hi_out) {
    tess_f128 v;
    memcpy(&v, src, 16u);
    uint64_t lo = 0u, hi = 0u;
    tess_f128_to_bits(v, &lo, &hi);
    memcpy(lo_out, &lo, 8u);
    memcpy(hi_out, &hi, 8u);
}

#ifdef TESS_F128_NATIVE
TESS_RT_API tess_f128 tess_f128_from_f64(double f) { return (tess_f128)f; }
TESS_RT_API double tess_f128_to_f64(tess_f128 x) { return (double)x; }
TESS_RT_API tess_f128 tess_f128_from_f32(float f) { return (tess_f128)f; }
TESS_RT_API float tess_f128_to_f32(tess_f128 x) { return (float)x; }
TESS_RT_API tess_f128 tess_f128_from_i64(int64_t v) { return (tess_f128)v; }
TESS_RT_API int64_t tess_f128_to_i64(tess_f128 x) { return (int64_t)x; }
TESS_RT_API tess_f128 tess_f128_neg(tess_f128 x) { return -x; }
TESS_RT_API tess_f128 tess_f128_add(tess_f128 a, tess_f128 b) { return a + b; }
TESS_RT_API tess_f128 tess_f128_sub(tess_f128 a, tess_f128 b) { return a - b; }
TESS_RT_API tess_f128 tess_f128_mul(tess_f128 a, tess_f128 b) { return a * b; }
TESS_RT_API tess_f128 tess_f128_div(tess_f128 a, tess_f128 b) { return a / b; }
TESS_RT_API int tess_f128_eq(tess_f128 a, tess_f128 b) { return a == b; }
TESS_RT_API int tess_f128_ne(tess_f128 a, tess_f128 b) { return a != b; }
TESS_RT_API int tess_f128_lt(tess_f128 a, tess_f128 b) { return a < b; }
TESS_RT_API int tess_f128_le(tess_f128 a, tess_f128 b) { return a <= b; }
TESS_RT_API int tess_f128_gt(tess_f128 a, tess_f128 b) { return a > b; }
TESS_RT_API int tess_f128_ge(tess_f128 a, tess_f128 b) { return a >= b; }
#else
static inline int tess_u128_msb(tess_u128 v) {
    uint64_t hi = (uint64_t)(v >> 64);
    if (hi != 0ULL) return 127 - __builtin_clzll(hi);
    uint64_t lo = (uint64_t)v;
    if (lo != 0ULL) return 63 - __builtin_clzll(lo);
    return -1;
}

static inline tess_f128 tess_f128_qnan(void) {
    return tess_f128_from_bits(0ULL, 0x7FFF800000000000ULL);
}

static inline tess_f128 tess_f128_inf(int sign) {
    return tess_f128_from_bits(0ULL, (sign ? (1ULL << 63) : 0ULL) | 0x7FFF000000000000ULL);
}

static inline tess_f128 tess_f128_zero(int sign) {
    return tess_f128_from_bits(0ULL, sign ? (1ULL << 63) : 0ULL);
}

/* Classify & unpack binary128: returns 0=zero, 1=finite nonzero, 2=inf, 3=nan.
 * For finite nonzero, *sig has bit 112 set (113-bit normalized significand). */
static int tess_f128_unpack(tess_f128 x, int* sign, int32_t* exp, tess_u128* sig) {
    *sign = (int)(x.hi >> 63);
    int32_t bexp = (int32_t)((x.hi >> 48) & 0x7FFFu);
    tess_u128 frac = (((tess_u128)(x.hi & 0x0000FFFFFFFFFFFFULL)) << 64) | (tess_u128)x.lo;
    if (bexp == 0x7FFF) {
        *exp = 0;
        *sig = frac;
        return (frac != 0u) ? 3 : 2;
    }
    if (bexp == 0) {
        if (frac == 0u) {
            *exp = 0;
            *sig = 0u;
            return 0;
        }
        int msb = tess_u128_msb(frac);
        int shift = 112 - msb;
        *sig = frac << shift;
        *exp = -16382 - shift;
        return 1;
    }
    *sig = frac | ((tess_u128)1u << 112);
    *exp = bexp - 16383;
    return 1;
}

/* Pack with RNE rounding. `sig` has 3 low GRS bits (normal MSB at bit 115). */
static tess_f128 tess_f128_pack_rne(int sign, int32_t exp, tess_u128 sig) {
    if (sig == 0u) return tess_f128_zero(sign);
    while (sig >= ((tess_u128)1u << 116)) {
        int low = (int)(sig & 1u);
        sig = (sig >> 1) | (tess_u128)low;
        exp++;
    }
    if (sig < ((tess_u128)1u << 115)) {
        int msb = tess_u128_msb(sig);
        int shift = 115 - msb;
        sig <<= shift;
        exp -= shift;
    }
    int32_t bexp = exp + 16383;
    if (bexp <= 0) {
        int32_t sh = 1 - bexp;
        if (sh >= 117) {
            sig = (sig != 0u) ? (tess_u128)1u : (tess_u128)0u;
        } else {
            tess_u128 lost_mask = ((tess_u128)1u << sh) - 1u;
            int st = ((sig & lost_mask) != 0u);
            sig = (sig >> sh) | (tess_u128)st;
        }
        bexp = 0;
    }
    uint32_t grs = (uint32_t)(sig & 7u);
    tess_u128 mant = sig >> 3;
    if (grs > 4u || (grs == 4u && (mant & 1u))) {
        mant += 1u;
    }
    if (bexp == 0) {
        if (mant >= ((tess_u128)1u << 112)) {
            bexp = 1;
        }
    } else if (mant >= ((tess_u128)1u << 113)) {
        mant >>= 1;
        bexp += 1;
    }
    if (bexp >= 0x7FFF) return tess_f128_inf(sign);
    mant &= (((tess_u128)1u << 112) - 1u);
    uint64_t lo = (uint64_t)mant;
    uint64_t hi = (sign ? (1ULL << 63) : 0ULL) | ((uint64_t)bexp << 48) | (uint64_t)(mant >> 64);
    return tess_f128_from_bits(lo, hi);
}

TESS_RT_API tess_f128 tess_f128_from_f64(double f) {
    uint64_t u = 0ULL;
    memcpy(&u, &f, 8u);
    int sign = (int)(u >> 63);
    int32_t bexp = (int32_t)((u >> 52) & 0x7FFu);
    uint64_t frac = u & 0x000FFFFFFFFFFFFFULL;
    if (bexp == 0x7FF) {
        if (frac != 0ULL) return tess_f128_qnan();
        return tess_f128_inf(sign);
    }
    int32_t qexp = 0;
    if (bexp == 0) {
        if (frac == 0ULL) return tess_f128_zero(sign);
        int lz = __builtin_clzll(frac);
        int shift = lz - 11;
        frac = (frac << shift) & 0x000FFFFFFFFFFFFFULL;
        qexp = (-1022 - shift) + 16383;
    } else {
        qexp = (bexp - 1023) + 16383;
    }
    tess_u128 m112 = (tess_u128)frac << 60;
    uint64_t lo = (uint64_t)m112;
    uint64_t hi = (sign ? (1ULL << 63) : 0ULL) | ((uint64_t)qexp << 48) | (uint64_t)(m112 >> 64);
    return tess_f128_from_bits(lo, hi);
}

TESS_RT_API double tess_f128_to_f64(tess_f128 x) {
    int sign = 0;
    int32_t exp = 0;
    tess_u128 sig = 0u;
    int cls = tess_f128_unpack(x, &sign, &exp, &sig);
    uint64_t u = 0ULL;
    if (cls == 3) {
        u = 0x7FF8000000000000ULL;
    } else if (cls == 2) {
        u = (sign ? (1ULL << 63) : 0ULL) | 0x7FF0000000000000ULL;
    } else if (cls == 0) {
        u = sign ? (1ULL << 63) : 0ULL;
    } else {
        uint64_t s56 = (uint64_t)(sig >> 57) | (uint64_t)((sig & (((tess_u128)1u << 57) - 1u)) != 0u);
        int32_t bexp = exp + 1023;
        if (bexp <= 0) {
            int32_t sh = 1 - bexp;
            if (sh >= 57) {
                s56 = (s56 != 0ULL) ? 1ULL : 0ULL;
            } else {
                uint64_t lm = (1ULL << sh) - 1ULL;
                s56 = (s56 >> sh) | (uint64_t)((s56 & lm) != 0ULL);
            }
            bexp = 0;
        }
        uint32_t grs = (uint32_t)(s56 & 7ULL);
        uint64_t m = s56 >> 3;
        if (grs > 4u || (grs == 4u && (m & 1ULL))) {
            m += 1ULL;
        }
        if (bexp == 0) {
            if (m >= (1ULL << 52)) bexp = 1;
        } else if (m >= (1ULL << 53)) {
            m >>= 1;
            bexp += 1;
        }
        if (bexp >= 0x7FF) {
            u = (sign ? (1ULL << 63) : 0ULL) | 0x7FF0000000000000ULL;
        } else {
            u = (sign ? (1ULL << 63) : 0ULL) | ((uint64_t)bexp << 52) | (m & 0x000FFFFFFFFFFFFFULL);
        }
    }
    double d = 0.0;
    memcpy(&d, &u, 8u);
    return d;
}

TESS_RT_API tess_f128 tess_f128_from_f32(float f) {
    return tess_f128_from_f64((double)f);
}

TESS_RT_API float tess_f128_to_f32(tess_f128 x) {
    int sign = 0;
    int32_t exp = 0;
    tess_u128 sig = 0u;
    int cls = tess_f128_unpack(x, &sign, &exp, &sig);
    uint32_t u = 0u;
    if (cls == 3) {
        u = 0x7FC00000u;
    } else if (cls == 2) {
        u = (sign ? (1u << 31) : 0u) | 0x7F800000u;
    } else if (cls == 0) {
        u = sign ? (1u << 31) : 0u;
    } else {
        uint32_t s27 = (uint32_t)(sig >> 86) | (uint32_t)((sig & (((tess_u128)1u << 86) - 1u)) != 0u);
        int32_t bexp = exp + 127;
        if (bexp <= 0) {
            int32_t sh = 1 - bexp;
            if (sh >= 28) {
                s27 = (s27 != 0u) ? 1u : 0u;
            } else {
                uint32_t lm = (1u << sh) - 1u;
                s27 = (s27 >> sh) | (uint32_t)((s27 & lm) != 0u);
            }
            bexp = 0;
        }
        uint32_t grs = s27 & 7u;
        uint32_t m = s27 >> 3;
        if (grs > 4u || (grs == 4u && (m & 1u))) {
            m += 1u;
        }
        if (bexp == 0) {
            if (m >= (1u << 23)) bexp = 1;
        } else if (m >= (1u << 24)) {
            m >>= 1;
            bexp += 1;
        }
        if (bexp >= 0xFF) {
            u = (sign ? (1u << 31) : 0u) | 0x7F800000u;
        } else {
            u = (sign ? (1u << 31) : 0u) | ((uint32_t)bexp << 23) | (m & 0x007FFFFFu);
        }
    }
    float f = 0.0f;
    memcpy(&f, &u, 4u);
    return f;
}

TESS_RT_API tess_f128 tess_f128_from_i64(int64_t v) {
    if (v == 0) return tess_f128_zero(0);
    int sign = (v < 0);
    uint64_t mag = sign ? (uint64_t)(-(uint64_t)v) : (uint64_t)v;
    int msb = 63 - __builtin_clzll(mag);
    tess_u128 m112 = ((tess_u128)mag << (112 - msb)) & (((tess_u128)1u << 112) - 1u);
    uint64_t bexp = (uint64_t)(msb + 16383);
    return tess_f128_from_bits((uint64_t)m112, (sign ? (1ULL << 63) : 0ULL) | (bexp << 48) | (uint64_t)(m112 >> 64));
}

TESS_RT_API int64_t tess_f128_to_i64(tess_f128 x) {
    int sign = 0;
    int32_t exp = 0;
    tess_u128 sig = 0u;
    int cls = tess_f128_unpack(x, &sign, &exp, &sig);
    if (cls != 1 || exp < 0) return 0;
    if (exp >= 63) return sign ? INT64_MIN : INT64_MAX;
    uint64_t mag = (uint64_t)(sig >> (112 - exp));
    return sign ? -(int64_t)mag : (int64_t)mag;
}

TESS_RT_API tess_f128 tess_f128_neg(tess_f128 x) {
    return tess_f128_from_bits(x.lo, x.hi ^ (1ULL << 63));
}

TESS_RT_API tess_f128 tess_f128_add(tess_f128 a, tess_f128 b) {
    int sa = 0, sb = 0;
    int32_t ea = 0, eb = 0;
    tess_u128 ma = 0u, mb = 0u;
    int ca = tess_f128_unpack(a, &sa, &ea, &ma);
    int cb = tess_f128_unpack(b, &sb, &eb, &mb);
    if (ca == 3 || cb == 3) return tess_f128_qnan();
    if (ca == 2 && cb == 2) return (sa == sb) ? tess_f128_inf(sa) : tess_f128_qnan();
    if (ca == 2) return tess_f128_inf(sa);
    if (cb == 2) return tess_f128_inf(sb);
    if (ca == 0 && cb == 0) return tess_f128_zero(sa && sb);
    if (ca == 0) return b;
    if (cb == 0) return a;
    if (ea < eb || (ea == eb && ma < mb)) {
        int ts = sa; sa = sb; sb = ts;
        int32_t te = ea; ea = eb; eb = te;
        tess_u128 tm = ma; ma = mb; mb = tm;
    }
    tess_u128 sa116 = ma << 3;
    tess_u128 sb116 = mb << 3;
    int32_t diff = ea - eb;
    if (diff >= 117) {
        sb116 = 1u;
    } else if (diff > 0) {
        tess_u128 mask = ((tess_u128)1u << diff) - 1u;
        int st = ((sb116 & mask) != 0u);
        sb116 = (sb116 >> diff) | (tess_u128)st;
    }
    if (sa == sb) {
        return tess_f128_pack_rne(sa, ea, sa116 + sb116);
    }
    if (sa116 == sb116) return tess_f128_zero(0);
    return tess_f128_pack_rne(sa, ea, sa116 - sb116);
}

TESS_RT_API tess_f128 tess_f128_sub(tess_f128 a, tess_f128 b) {
    return tess_f128_add(a, tess_f128_neg(b));
}

TESS_RT_API tess_f128 tess_f128_mul(tess_f128 a, tess_f128 b) {
    int sa = 0, sb = 0;
    int32_t ea = 0, eb = 0;
    tess_u128 ma = 0u, mb = 0u;
    int ca = tess_f128_unpack(a, &sa, &ea, &ma);
    int cb = tess_f128_unpack(b, &sb, &eb, &mb);
    int rsign = sa ^ sb;
    if (ca == 3 || cb == 3) return tess_f128_qnan();
    if ((ca == 2 && cb == 0) || (ca == 0 && cb == 2)) return tess_f128_qnan();
    if (ca == 2 || cb == 2) return tess_f128_inf(rsign);
    if (ca == 0 || cb == 0) return tess_f128_zero(rsign);
    uint64_t a0 = (uint64_t)ma, a1 = (uint64_t)(ma >> 64);
    uint64_t b0 = (uint64_t)mb, b1 = (uint64_t)(mb >> 64);
    tess_u128 p00 = (tess_u128)a0 * (tess_u128)b0;
    tess_u128 p01 = (tess_u128)a0 * (tess_u128)b1;
    tess_u128 p10 = (tess_u128)a1 * (tess_u128)b0;
    tess_u128 p11 = (tess_u128)a1 * (tess_u128)b1;
    tess_u128 mid = (p00 >> 64) + (uint64_t)p01 + (uint64_t)p10;
    uint64_t w0 = (uint64_t)p00;
    uint64_t w1 = (uint64_t)mid;
    tess_u128 p_hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    tess_u128 p_lo = ((tess_u128)w1 << 64) | (tess_u128)w0;
    tess_u128 sig = (p_hi << 19) | (p_lo >> 109);
    if ((p_lo & (((tess_u128)1u << 109) - 1u)) != 0u) sig |= 1u;
    return tess_f128_pack_rne(rsign, ea + eb, sig);
}

TESS_RT_API tess_f128 tess_f128_div(tess_f128 a, tess_f128 b) {
    int sa = 0, sb = 0;
    int32_t ea = 0, eb = 0;
    tess_u128 ma = 0u, mb = 0u;
    int ca = tess_f128_unpack(a, &sa, &ea, &ma);
    int cb = tess_f128_unpack(b, &sb, &eb, &mb);
    int rsign = sa ^ sb;
    if (ca == 3 || cb == 3) return tess_f128_qnan();
    if ((ca == 2 && cb == 2) || (ca == 0 && cb == 0)) return tess_f128_qnan();
    if (ca == 2 || cb == 0) return tess_f128_inf(rsign);
    if (ca == 0 || cb == 2) return tess_f128_zero(rsign);
    int32_t rexp = ea - eb;
    tess_u128 rem = ma;
    if (rem < mb) {
        rem <<= 1;
        rexp--;
    }
    tess_u128 q = 0u;
    for (int k = 0; k < 115; k++) {
        q <<= 1;
        if (rem >= mb) {
            rem -= mb;
            q |= 1u;
        }
        rem <<= 1;
    }
    tess_u128 sig = (q << 1) | (tess_u128)(rem != 0u);
    return tess_f128_pack_rne(rsign, rexp, sig);
}

static int tess_f128_cmp_ord(tess_f128 a, tess_f128 b) {
    uint64_t am_hi = a.hi & ~(1ULL << 63);
    uint64_t bm_hi = b.hi & ~(1ULL << 63);
    if ((am_hi > 0x7FFF000000000000ULL) || (am_hi == 0x7FFF000000000000ULL && a.lo != 0ULL)) return 2;
    if ((bm_hi > 0x7FFF000000000000ULL) || (bm_hi == 0x7FFF000000000000ULL && b.lo != 0ULL)) return 2;
    if ((am_hi | a.lo) == 0ULL && (bm_hi | b.lo) == 0ULL) return 0;
    int sa = (int)(a.hi >> 63);
    int sb = (int)(b.hi >> 63);
    if (sa != sb) return sa ? -1 : 1;
    int mag_cmp = 0;
    if (am_hi != bm_hi) mag_cmp = (am_hi < bm_hi) ? -1 : 1;
    else if (a.lo != b.lo) mag_cmp = (a.lo < b.lo) ? -1 : 1;
    return sa ? -mag_cmp : mag_cmp;
}

TESS_RT_API int tess_f128_eq(tess_f128 a, tess_f128 b) { return tess_f128_cmp_ord(a, b) == 0; }
TESS_RT_API int tess_f128_ne(tess_f128 a, tess_f128 b) { return tess_f128_cmp_ord(a, b) != 0; }
TESS_RT_API int tess_f128_lt(tess_f128 a, tess_f128 b) { return tess_f128_cmp_ord(a, b) == -1; }
TESS_RT_API int tess_f128_le(tess_f128 a, tess_f128 b) { int c = tess_f128_cmp_ord(a, b); return c == -1 || c == 0; }
TESS_RT_API int tess_f128_gt(tess_f128 a, tess_f128 b) { return tess_f128_cmp_ord(a, b) == 1; }
TESS_RT_API int tess_f128_ge(tess_f128 a, tess_f128 b) { int c = tess_f128_cmp_ord(a, b); return c == 1 || c == 0; }
#endif

static inline int tess_f128_isnan(tess_f128 x) {
    uint64_t lo, hi;
    tess_f128_to_bits(x, &lo, &hi);
    uint64_t mh = hi & 0x7FFFFFFFFFFFFFFFULL;
    return (mh > 0x7FFF000000000000ULL) || (mh == 0x7FFF000000000000ULL && lo != 0ULL);
}

static inline int tess_f128_isinf(tess_f128 x) {
    uint64_t lo, hi;
    tess_f128_to_bits(x, &lo, &hi);
    return ((hi & 0x7FFF000000000000ULL) == 0x7FFF000000000000ULL) &&
           ((hi & 0x0000FFFFFFFFFFFFULL) == 0ULL && lo == 0ULL);
}

static inline int tess_f128_signbit(tess_f128 x) {
    uint64_t lo, hi;
    tess_f128_to_bits(x, &lo, &hi);
    return (int)(hi >> 63);
}

static tess_f128 tess_f128_ldexp(tess_f128 x, int k) {
    tess_f128 z0 = tess_f128_from_bits(0ULL, 0ULL);
    if (tess_f128_eq(x, z0) || tess_f128_isnan(x) || tess_f128_isinf(x) || k == 0) return x;
    while (k > 10000) { x = tess_f128_mul(x, tess_f128_from_bits(0ULL, (uint64_t)(16383 + 10000) << 48)); k -= 10000; }
    while (k < -10000) { x = tess_f128_mul(x, tess_f128_from_bits(0ULL, (uint64_t)(16383 - 10000) << 48)); k += 10000; }
    return tess_f128_mul(x, tess_f128_from_bits(0ULL, (uint64_t)(16383 + k) << 48));
}

static tess_f128 tess_f128_frexp(tess_f128 x, int* exp_out) {
    uint64_t lo, hi;
    tess_f128_to_bits(x, &lo, &hi);
    uint64_t sign_bit = hi & (1ULL << 63);
    int be = (int)((hi >> 48) & 0x7FFFu);
    if (be == 0) {
        if ((hi & 0x0000FFFFFFFFFFFFULL) == 0ULL && lo == 0ULL) { *exp_out = 0; return x; }
        /* subnormal: normalize by multiplying by 2^120 */
        x = tess_f128_mul(x, tess_f128_from_bits(0ULL, (uint64_t)(16383 + 120) << 48));
        tess_f128_to_bits(x, &lo, &hi);
        be = (int)((hi >> 48) & 0x7FFFu);
        *exp_out = be - 16383 - 120 + 1;
        return tess_f128_from_bits(lo, sign_bit | ((uint64_t)16382 << 48) | (hi & 0x0000FFFFFFFFFFFFULL));
    }
    if (be == 0x7FFF) { *exp_out = 0; return x; }
    *exp_out = be - 16383 + 1;
    return tess_f128_from_bits(lo, sign_bit | ((uint64_t)16382 << 48) | (hi & 0x0000FFFFFFFFFFFFULL));
}

TESS_RT_API tess_f128 tess_f128_fabs(tess_f128 x) {
    uint64_t lo, hi;
    tess_f128_to_bits(x, &lo, &hi);
    return tess_f128_from_bits(lo, hi & ~(1ULL << 63));
}

TESS_RT_API tess_f128 tess_f128_trunc(tess_f128 x) {
    uint64_t lo, hi;
    tess_f128_to_bits(x, &lo, &hi);
    uint64_t sign_bit = hi & (1ULL << 63);
    int e = (int)((hi >> 48) & 0x7FFFu) - 16383;
    if (e >= 112) return x; /* already integral, Inf, or NaN */
    if (e < 0) return tess_f128_from_bits(0ULL, sign_bit);
    if (e < 48) {
        uint64_t mask = ~((1ULL << (48 - e)) - 1ULL);
        return tess_f128_from_bits(0ULL, hi & mask);
    }
    int lo_drop = 112 - e; /* 1..64 */
    uint64_t lo_mask = (lo_drop >= 64) ? 0ULL : ~((1ULL << lo_drop) - 1ULL);
    return tess_f128_from_bits(lo & lo_mask, hi);
}

TESS_RT_API tess_f128 tess_f128_floor(tess_f128 x) {
    if (tess_f128_isnan(x) || tess_f128_isinf(x)) return x;
    tess_f128 t = tess_f128_trunc(x);
    if (tess_f128_lt(x, t)) return tess_f128_sub(t, tess_f128_from_f64(1.0));
    return t;
}

TESS_RT_API tess_f128 tess_f128_ceil(tess_f128 x) {
    if (tess_f128_isnan(x) || tess_f128_isinf(x)) return x;
    tess_f128 t = tess_f128_trunc(x);
    if (tess_f128_gt(x, t)) return tess_f128_add(t, tess_f128_from_f64(1.0));
    return t;
}

TESS_RT_API tess_f128 tess_f128_round(tess_f128 x) {
    if (tess_f128_isnan(x) || tess_f128_isinf(x)) return x;
    tess_f128 t = tess_f128_trunc(x);
    tess_f128 diff = tess_f128_sub(x, t);
    if (tess_f128_ge(diff, tess_f128_from_f64(0.5))) return tess_f128_add(t, tess_f128_from_f64(1.0));
    if (tess_f128_le(diff, tess_f128_from_f64(-0.5))) return tess_f128_sub(t, tess_f128_from_f64(1.0));
    return t;
}

TESS_RT_API tess_f128 tess_f128_fmin(tess_f128 x, tess_f128 y) {
    if (tess_f128_isnan(x)) return y;
    if (tess_f128_isnan(y)) return x;
    tess_f128 z0 = tess_f128_from_bits(0ULL, 0ULL);
    if (tess_f128_eq(x, z0) && tess_f128_eq(y, z0)) {
        return tess_f128_signbit(x) ? x : y;
    }
    return tess_f128_lt(x, y) ? x : y;
}

TESS_RT_API tess_f128 tess_f128_fmax(tess_f128 x, tess_f128 y) {
    if (tess_f128_isnan(x)) return y;
    if (tess_f128_isnan(y)) return x;
    tess_f128 z0 = tess_f128_from_bits(0ULL, 0ULL);
    if (tess_f128_eq(x, z0) && tess_f128_eq(y, z0)) {
        return tess_f128_signbit(x) ? y : x;
    }
    return tess_f128_gt(x, y) ? x : y;
}

TESS_RT_API tess_f128 tess_f128_sqrt(tess_f128 x) {
    tess_f128 z0 = tess_f128_from_bits(0ULL, 0ULL);
    if (tess_f128_isnan(x) || tess_f128_eq(x, z0)) return x;
    if (tess_f128_lt(x, z0)) return tess_f128_from_bits(0ULL, 0x7FFF800000000000ULL);
    if (tess_f128_isinf(x)) return x;
    int e = 0;
    tess_f128 m = tess_f128_frexp(x, &e);
    if (e & 1) { m = tess_f128_mul(m, tess_f128_from_f64(2.0)); e -= 1; }
    tess_f128 y = tess_f128_from_f64(sqrt(tess_f128_to_f64(m)));
    tess_f128 half = tess_f128_from_f64(0.5);
    for (int i = 0; i < 3; i++) {
        y = tess_f128_mul(half, tess_f128_add(y, tess_f128_div(m, y)));
    }
    return tess_f128_ldexp(y, e / 2);
}

TESS_RT_API tess_f128 tess_f128_rsqrt(tess_f128 x) {
    return tess_f128_div(tess_f128_from_f64(1.0), tess_f128_sqrt(x));
}

TESS_RT_API tess_f128 tess_f128_fma(tess_f128 a, tess_f128 b, tess_f128 c) {
    tess_f128 z0 = tess_f128_from_bits(0ULL, 0ULL);
    if (tess_f128_isnan(a) || tess_f128_isnan(b) || tess_f128_isnan(c)) {
        return tess_f128_add(tess_f128_mul(a, b), c);
    }
    if (tess_f128_isinf(a) || tess_f128_isinf(b) || tess_f128_isinf(c) ||
        tess_f128_eq(a, z0) || tess_f128_eq(b, z0)) {
        return tess_f128_add(tess_f128_mul(a, b), c);
    }
    /* Veltkamp/Dekker two-product split for 113-bit binary128 (s = 2^57 + 1) */
    int ea = 0, eb = 0;
    tess_f128 ma = tess_f128_frexp(a, &ea);
    tess_f128 mb = tess_f128_frexp(b, &eb);
    const tess_f128 split = tess_f128_add(tess_f128_from_bits(0ULL, ((uint64_t)(16383 + 57) << 48)), tess_f128_from_f64(1.0));
    tess_f128 pa = tess_f128_mul(ma, split);
    tess_f128 ah = tess_f128_sub(pa, tess_f128_sub(pa, ma));
    tess_f128 al = tess_f128_sub(ma, ah);
    tess_f128 pb = tess_f128_mul(mb, split);
    tess_f128 bh = tess_f128_sub(pb, tess_f128_sub(pb, mb));
    tess_f128 bl = tess_f128_sub(mb, bh);
    tess_f128 p_hi = tess_f128_mul(ma, mb);
    tess_f128 p_lo = tess_f128_add(
        tess_f128_add(tess_f128_add(tess_f128_sub(tess_f128_mul(ah, bh), p_hi), tess_f128_mul(ah, bl)), tess_f128_mul(al, bh)),
        tess_f128_mul(al, bl));
    int ep = ea + eb;
    tess_f128 hi_s = tess_f128_ldexp(p_hi, ep);
    tess_f128 lo_s = tess_f128_ldexp(p_lo, ep);
    /* TwoSum(hi_s, c) + lo_s */
    tess_f128 s = tess_f128_add(hi_s, c);
    tess_f128 v = tess_f128_sub(s, hi_s);
    tess_f128 e = tess_f128_add(tess_f128_sub(hi_s, tess_f128_sub(s, v)), tess_f128_sub(c, v));
    return tess_f128_add(s, tess_f128_add(e, lo_s));
}

TESS_RT_API tess_f128 tess_f128_fmod(tess_f128 x, tess_f128 y) {
    tess_f128 z0 = tess_f128_from_bits(0ULL, 0ULL);
    if (tess_f128_isnan(x) || tess_f128_isnan(y) || tess_f128_isinf(x) || tess_f128_eq(y, z0)) {
        return tess_f128_from_bits(0ULL, 0x7FFF800000000000ULL);
    }
    int neg = tess_f128_signbit(x);
    tess_f128 ax = tess_f128_fabs(x);
    tess_f128 ay = tess_f128_fabs(y);
    if (tess_f128_isinf(ay) || tess_f128_lt(ax, ay)) return x;
    if (tess_f128_eq(ax, ay)) return neg ? tess_f128_neg(z0) : z0;
    int ex = 0, ey = 0;
    (void)tess_f128_frexp(ax, &ex);
    (void)tess_f128_frexp(ay, &ey);
    int d = ex - ey;
    while (d >= 0 && tess_f128_ge(ax, ay)) {
        tess_f128 scaled = tess_f128_ldexp(ay, d);
        if (tess_f128_ge(ax, scaled)) ax = tess_f128_sub(ax, scaled);
        d--;
    }
    return neg ? tess_f128_neg(ax) : ax;
}

TESS_RT_API tess_f128 tess_f128_exp(tess_f128 x) {
    if (tess_f128_isnan(x)) return x;
    if (tess_f128_gt(x, tess_f128_from_f64(11356.523406294144))) return tess_f128_from_bits(0ULL, 0x7FFF000000000000ULL);
    if (tess_f128_lt(x, tess_f128_from_f64(-11433.0))) return tess_f128_from_bits(0ULL, 0ULL);
    const tess_f128 inv_ln2 = tess_f128_from_bits(0xe1777d0ffda0d23aULL, 0x3fff71547652b82fULL);
    const tess_f128 ln2_hi  = tess_f128_from_bits(0xf35793c7673007e6ULL, 0x3ffe62e42fefa39eULL);
    const tess_f128 ln2_lo  = tess_f128_from_bits(0xace93a4ebe5d148fULL, 0xbf8a2a17e1979b31ULL);
    tess_f128 kf = tess_f128_round(tess_f128_mul(x, inv_ln2));
    int k = (int)tess_f128_to_i64(kf);
    tess_f128 r = tess_f128_sub(tess_f128_sub(x, tess_f128_mul(kf, ln2_hi)), tess_f128_mul(kf, ln2_lo));
    tess_f128 sum = tess_f128_add(tess_f128_from_f64(1.0), r);
    tess_f128 term = r;
    for (int n = 2; n <= 30; n++) {
        term = tess_f128_div(tess_f128_mul(term, r), tess_f128_from_i64(n));
        sum = tess_f128_add(sum, term);
    }
    return tess_f128_ldexp(sum, k);
}

TESS_RT_API tess_f128 tess_f128_exp2(tess_f128 x) {
    if (tess_f128_isnan(x)) return x;
    if (tess_f128_ge(x, tess_f128_from_f64(16384.0))) return tess_f128_from_bits(0ULL, 0x7FFF000000000000ULL);
    if (tess_f128_lt(x, tess_f128_from_f64(-16495.0))) return tess_f128_from_bits(0ULL, 0ULL);
    const tess_f128 ln2_hi = tess_f128_from_bits(0xf35793c7673007e6ULL, 0x3ffe62e42fefa39eULL);
    const tess_f128 ln2_lo = tess_f128_from_bits(0xace93a4ebe5d148fULL, 0xbf8a2a17e1979b31ULL);
    tess_f128 kf = tess_f128_round(x);
    int k = (int)tess_f128_to_i64(kf);
    tess_f128 f = tess_f128_sub(x, kf);
    tess_f128 r = tess_f128_add(tess_f128_mul(f, ln2_hi), tess_f128_mul(f, ln2_lo));
    tess_f128 sum = tess_f128_add(tess_f128_from_f64(1.0), r);
    tess_f128 term = r;
    for (int n = 2; n <= 30; n++) {
        term = tess_f128_div(tess_f128_mul(term, r), tess_f128_from_i64(n));
        sum = tess_f128_add(sum, term);
    }
    return tess_f128_ldexp(sum, k);
}

TESS_RT_API tess_f128 tess_f128_log(tess_f128 x) {
    tess_f128 z0 = tess_f128_from_bits(0ULL, 0ULL);
    if (tess_f128_isnan(x)) return x;
    if (tess_f128_lt(x, z0)) return tess_f128_from_bits(0ULL, 0x7FFF800000000000ULL);
    if (tess_f128_eq(x, z0)) return tess_f128_from_bits(0ULL, 0xFFFF000000000000ULL);
    if (tess_f128_isinf(x)) return x;
    const tess_f128 sqrt1_2 = tess_f128_from_bits(0xc908b2fb1366ea95ULL, 0x3ffe6a09e667f3bcULL);
    const tess_f128 ln2_hi  = tess_f128_from_bits(0xf35793c7673007e6ULL, 0x3ffe62e42fefa39eULL);
    const tess_f128 ln2_lo  = tess_f128_from_bits(0xace93a4ebe5d148fULL, 0xbf8a2a17e1979b31ULL);
    const tess_f128 one = tess_f128_from_f64(1.0);
    const tess_f128 two = tess_f128_from_f64(2.0);
    int k = 0;
    tess_f128 m = tess_f128_frexp(x, &k);
    if (tess_f128_lt(m, sqrt1_2)) { m = tess_f128_mul(m, two); k -= 1; }
    tess_f128 t = tess_f128_div(tess_f128_sub(m, one), tess_f128_add(m, one));
    tess_f128 t2 = tess_f128_mul(t, t);
    tess_f128 sum = z0;
    tess_f128 p = t;
    for (int n = 1; n <= 45; n += 2) {
        sum = tess_f128_add(sum, tess_f128_div(p, tess_f128_from_i64(n)));
        p = tess_f128_mul(p, t2);
    }
    tess_f128 kf = tess_f128_from_i64(k);
    return tess_f128_add(tess_f128_add(tess_f128_mul(two, sum), tess_f128_mul(kf, ln2_lo)), tess_f128_mul(kf, ln2_hi));
}

TESS_RT_API tess_f128 tess_f128_log2(tess_f128 x) {
    tess_f128 z0 = tess_f128_from_bits(0ULL, 0ULL);
    if (tess_f128_isnan(x)) return x;
    if (tess_f128_lt(x, z0)) return tess_f128_from_bits(0ULL, 0x7FFF800000000000ULL);
    if (tess_f128_eq(x, z0)) return tess_f128_from_bits(0ULL, 0xFFFF000000000000ULL);
    if (tess_f128_isinf(x)) return x;
    const tess_f128 sqrt1_2 = tess_f128_from_bits(0xc908b2fb1366ea95ULL, 0x3ffe6a09e667f3bcULL);
    const tess_f128 inv_ln2 = tess_f128_from_bits(0xe1777d0ffda0d23aULL, 0x3fff71547652b82fULL);
    const tess_f128 one = tess_f128_from_f64(1.0);
    const tess_f128 two = tess_f128_from_f64(2.0);
    int k = 0;
    tess_f128 m = tess_f128_frexp(x, &k);
    if (tess_f128_lt(m, sqrt1_2)) { m = tess_f128_mul(m, two); k -= 1; }
    tess_f128 t = tess_f128_div(tess_f128_sub(m, one), tess_f128_add(m, one));
    tess_f128 t2 = tess_f128_mul(t, t);
    tess_f128 sum = z0;
    tess_f128 p = t;
    for (int n = 1; n <= 45; n += 2) {
        sum = tess_f128_add(sum, tess_f128_div(p, tess_f128_from_i64(n)));
        p = tess_f128_mul(p, t2);
    }
    return tess_f128_add(tess_f128_from_i64(k), tess_f128_mul(tess_f128_mul(two, sum), inv_ln2));
}

static void tess_f128_sincos_kernel(tess_f128 r, tess_f128* s_out, tess_f128* c_out) {
    tess_f128 r2 = tess_f128_mul(r, r);
    tess_f128 s = r, st = r;
    tess_f128 c = tess_f128_from_f64(1.0), ct = tess_f128_from_f64(1.0);
    for (int k = 1; k <= 18; k++) {
        ct = tess_f128_div(tess_f128_mul(tess_f128_neg(ct), r2), tess_f128_from_i64((int64_t)(2 * k - 1) * (2 * k)));
        c = tess_f128_add(c, ct);
        st = tess_f128_div(tess_f128_mul(tess_f128_neg(st), r2), tess_f128_from_i64((int64_t)(2 * k) * (2 * k + 1)));
        s = tess_f128_add(s, st);
    }
    *s_out = s;
    *c_out = c;
}

static int tess_f128_trig_reduce(tess_f128 x, tess_f128* r_out) {
    const tess_f128 inv_pio2 = tess_f128_from_bits(0x2a53f84eafa3ea6aULL, 0x3ffe45f306dc9c88ULL);
    const tess_f128 pio2_hi  = tess_f128_from_bits(0x8469898cc51701b8ULL, 0x3fff921fb54442d1ULL);
    const tess_f128 pio2_lo  = tess_f128_from_bits(0xa67cc74020bbea64ULL, 0x3f8ccd129024e088ULL);
    tess_f128 qf = tess_f128_round(tess_f128_mul(x, inv_pio2));
    *r_out = tess_f128_sub(tess_f128_sub(x, tess_f128_mul(qf, pio2_hi)), tess_f128_mul(qf, pio2_lo));
    tess_f128 qmod = tess_f128_fmod(qf, tess_f128_from_f64(4.0));
    int q = (int)tess_f128_to_i64(qmod);
    return q & 3;
}

TESS_RT_API tess_f128 tess_f128_sin(tess_f128 x) {
    tess_f128 z0 = tess_f128_from_bits(0ULL, 0ULL);
    if (tess_f128_isnan(x) || tess_f128_isinf(x)) return tess_f128_from_bits(0ULL, 0x7FFF800000000000ULL);
    if (tess_f128_eq(x, z0)) return x;
    tess_f128 r = z0;
    int q = tess_f128_trig_reduce(x, &r);
    tess_f128 s, c;
    tess_f128_sincos_kernel(r, &s, &c);
    if (q == 0) return s;
    if (q == 1) return c;
    if (q == 2) return tess_f128_neg(s);
    return tess_f128_neg(c);
}

TESS_RT_API tess_f128 tess_f128_cos(tess_f128 x) {
    if (tess_f128_isnan(x) || tess_f128_isinf(x)) return tess_f128_from_bits(0ULL, 0x7FFF800000000000ULL);
    tess_f128 r = tess_f128_from_bits(0ULL, 0ULL);
    int q = tess_f128_trig_reduce(x, &r);
    tess_f128 s, c;
    tess_f128_sincos_kernel(r, &s, &c);
    if (q == 0) return c;
    if (q == 1) return tess_f128_neg(s);
    if (q == 2) return tess_f128_neg(c);
    return s;
}

TESS_RT_API tess_f128 tess_f128_tan(tess_f128 x) {
    tess_f128 z0 = tess_f128_from_bits(0ULL, 0ULL);
    if (tess_f128_isnan(x) || tess_f128_isinf(x)) return tess_f128_from_bits(0ULL, 0x7FFF800000000000ULL);
    if (tess_f128_eq(x, z0)) return x;
    tess_f128 r = z0;
    int q = tess_f128_trig_reduce(x, &r);
    tess_f128 s, c;
    tess_f128_sincos_kernel(r, &s, &c);
    if ((q & 1) == 0) return tess_f128_div(s, c);
    return tess_f128_div(tess_f128_neg(c), s);
}

TESS_RT_API tess_f128 tess_f128_pow(tess_f128 x, tess_f128 y) {
    tess_f128 z0 = tess_f128_from_bits(0ULL, 0ULL);
    tess_f128 one = tess_f128_from_f64(1.0);
    if (tess_f128_eq(y, z0) || tess_f128_eq(x, one)) return one;
    if (tess_f128_isnan(x) || tess_f128_isnan(y)) return tess_f128_from_bits(0ULL, 0x7FFF800000000000ULL);
    int y_is_int = (!tess_f128_isinf(y) && tess_f128_eq(tess_f128_trunc(y), y));
    int y_is_odd = y_is_int && tess_f128_eq(tess_f128_fmod(tess_f128_fabs(y), tess_f128_from_f64(2.0)), one);
    if (tess_f128_eq(x, z0)) {
        if (tess_f128_lt(y, z0)) {
            tess_f128 inf = tess_f128_from_bits(0ULL, 0x7FFF000000000000ULL);
            return (y_is_odd && tess_f128_signbit(x)) ? tess_f128_neg(inf) : inf;
        }
        return (y_is_odd && tess_f128_signbit(x)) ? tess_f128_neg(z0) : z0;
    }
    if (tess_f128_eq(x, tess_f128_from_f64(-1.0)) && tess_f128_isinf(y)) return one;
    if (tess_f128_isinf(y)) {
        tess_f128 ax = tess_f128_fabs(x);
        if (tess_f128_gt(ax, one)) return tess_f128_gt(y, z0) ? tess_f128_from_bits(0ULL, 0x7FFF000000000000ULL) : z0;
        return tess_f128_gt(y, z0) ? z0 : tess_f128_from_bits(0ULL, 0x7FFF000000000000ULL);
    }
    if (tess_f128_isinf(x)) {
        if (tess_f128_gt(y, z0)) {
            tess_f128 inf = tess_f128_from_bits(0ULL, 0x7FFF000000000000ULL);
            return (y_is_odd && tess_f128_signbit(x)) ? tess_f128_neg(inf) : inf;
        }
        return (y_is_odd && tess_f128_signbit(x)) ? tess_f128_neg(z0) : z0;
    }
    int neg_res = 0;
    if (tess_f128_lt(x, z0)) {
        if (!y_is_int) return tess_f128_from_bits(0ULL, 0x7FFF800000000000ULL);
        neg_res = y_is_odd;
        x = tess_f128_neg(x);
    }
    tess_f128 r = tess_f128_exp2(tess_f128_mul(y, tess_f128_log2(x)));
    return neg_res ? tess_f128_neg(r) : r;
}

TESS_RT_API void tess_qbe_f128_from_f64(double f, void* out) {
    tess_f128 r = tess_f128_from_f64(f);
    memcpy(out, &r, 16u);
}

TESS_RT_API double tess_qbe_f128_to_f64(const void* a) {
    tess_f128 x;
    memcpy(&x, a, 16u);
    return tess_f128_to_f64(x);
}

TESS_RT_API void tess_qbe_f128_unop(const void* a, void* out, int op) {
    /* op: 0=neg, 1=abs, 2=sqrt, 3=floor, 4=ceil, 5=round, 6=trunc, 7=sin, 8=cos, 9=tan, 10=exp, 11=exp2, 12=log, 13=log2, 14=rsqrt */
    if (op == 0 || op == 1) {
        uint64_t limbs[2];
        memcpy(limbs, a, 16u);
        if (op == 0) limbs[1] ^= (1ULL << 63);
        else limbs[1] &= ~(1ULL << 63);
        memcpy(out, limbs, 16u);
        return;
    }
    tess_f128 x, r = tess_f128_from_bits(0ULL, 0ULL);
    memcpy(&x, a, 16u);
    if (op == 2) r = tess_f128_sqrt(x);
    else if (op == 3) r = tess_f128_floor(x);
    else if (op == 4) r = tess_f128_ceil(x);
    else if (op == 5) r = tess_f128_round(x);
    else if (op == 6) r = tess_f128_trunc(x);
    else if (op == 7) r = tess_f128_sin(x);
    else if (op == 8) r = tess_f128_cos(x);
    else if (op == 9) r = tess_f128_tan(x);
    else if (op == 10) r = tess_f128_exp(x);
    else if (op == 11) r = tess_f128_exp2(x);
    else if (op == 12) r = tess_f128_log(x);
    else if (op == 13) r = tess_f128_log2(x);
    else if (op == 14) r = tess_f128_rsqrt(x);
    memcpy(out, &r, 16u);
}

TESS_RT_API void tess_qbe_f128_binop(const void* a, const void* b, void* out, int op) {
    tess_f128 x, y, r = tess_f128_from_bits(0ULL, 0ULL);
    memcpy(&x, a, 16u);
    memcpy(&y, b, 16u);
    if (op == 0) r = tess_f128_add(x, y);
    else if (op == 1) r = tess_f128_sub(x, y);
    else if (op == 2) r = tess_f128_mul(x, y);
    else if (op == 3) r = tess_f128_div(x, y);
    else if (op == 4) r = tess_f128_fmod(x, y);
    else if (op == 5) r = tess_f128_pow(x, y);
    else if (op == 6) r = tess_f128_fmin(x, y);
    else if (op == 7) r = tess_f128_fmax(x, y);
    memcpy(out, &r, 16u);
}

TESS_RT_API void tess_qbe_f128_fma(const void* a, const void* b, const void* c, void* out) {
    tess_f128 x, y, z, r;
    memcpy(&x, a, 16u);
    memcpy(&y, b, 16u);
    memcpy(&z, c, 16u);
    r = tess_f128_fma(x, y, z);
    memcpy(out, &r, 16u);
}

TESS_RT_API uint32_t tess_qbe_f128_cmp(const void* a, const void* b, int op) {
    tess_f128 x, y;
    memcpy(&x, a, 16u);
    memcpy(&y, b, 16u);
    switch (op) {
        case 0: return (uint32_t)tess_f128_eq(x, y);
        case 1: return (uint32_t)tess_f128_ne(x, y);
        case 2: return (uint32_t)tess_f128_lt(x, y);
        case 3: return (uint32_t)tess_f128_le(x, y);
        case 4: return (uint32_t)tess_f128_gt(x, y);
        default: return (uint32_t)tess_f128_ge(x, y);
    }
}

/* Portable thread-local evidence heads storage (used on Windows amd64_win where QBE lacks TLS) */
#if !(defined(_WIN32) && defined(TESS_RT_NO_LIBC))
static _Thread_local void** tess_rt_ev_heads_buf = NULL;
static _Thread_local size_t tess_rt_ev_heads_cap = 0u;
#endif

TESS_RT_API void** tess_rt_ev_heads_ptr(size_t count) {
    if (count > tess_rt_ev_heads_cap) {
        void** nb = (void**)tess_rt_realloc(tess_rt_ev_heads_buf, count * sizeof(void*));
        if (!nb) tess_trap();
        memset(nb + tess_rt_ev_heads_cap, 0, (count - tess_rt_ev_heads_cap) * sizeof(void*));
        tess_rt_ev_heads_buf = nb;
        tess_rt_ev_heads_cap = count;
    }
    return tess_rt_ev_heads_buf;
}

/* =========================================================================
 * Native WasmFX One-Shot Fiber Runtime
 * ========================================================================= */

#ifdef TESS_RT_ENABLE_FIBERS
#if defined(__x86_64__) && defined(_WIN32)
_Static_assert(offsetof(tess_ctx_t, rsp) == 0, "win64 tess_ctx_t rsp offset");
_Static_assert(offsetof(tess_ctx_t, rip) == 72, "win64 tess_ctx_t rip offset");
_Static_assert(offsetof(tess_ctx_t, stack_base) == 80, "win64 tess_ctx_t stack_base offset");
_Static_assert(offsetof(tess_ctx_t, stack_limit) == 88, "win64 tess_ctx_t stack_limit offset");
_Static_assert(offsetof(tess_ctx_t, xmm) == 96, "win64 tess_ctx_t xmm offset");
__asm__(
    ".text\n"
    ".globl tess_ctx_switch\n"
    "tess_ctx_switch:\n"
    "    movq (%rsp), %rax\n"
    "    leaq 8(%rsp), %r8\n"
    "    movq %r8, 0(%rcx)\n"
    "    movq %rbp, 8(%rcx)\n"
    "    movq %rbx, 16(%rcx)\n"
    "    movq %rdi, 24(%rcx)\n"
    "    movq %rsi, 32(%rcx)\n"
    "    movq %r12, 40(%rcx)\n"
    "    movq %r13, 48(%rcx)\n"
    "    movq %r14, 56(%rcx)\n"
    "    movq %r15, 64(%rcx)\n"
    "    movq %rax, 72(%rcx)\n"
    "    movq %gs:8, %rax\n"
    "    movq %rax, 80(%rcx)\n"
    "    movq %gs:16, %rax\n"
    "    movq %rax, 88(%rcx)\n"
    "    movups %xmm6, 96(%rcx)\n"
    "    movups %xmm7, 112(%rcx)\n"
    "    movups %xmm8, 128(%rcx)\n"
    "    movups %xmm9, 144(%rcx)\n"
    "    movups %xmm10, 160(%rcx)\n"
    "    movups %xmm11, 176(%rcx)\n"
    "    movups %xmm12, 192(%rcx)\n"
    "    movups %xmm13, 208(%rcx)\n"
    "    movups %xmm14, 224(%rcx)\n"
    "    movups %xmm15, 240(%rcx)\n"
    "    movq 0(%rdx), %rsp\n"
    "    movq 8(%rdx), %rbp\n"
    "    movq 16(%rdx), %rbx\n"
    "    movq 24(%rdx), %rdi\n"
    "    movq 32(%rdx), %rsi\n"
    "    movq 40(%rdx), %r12\n"
    "    movq 48(%rdx), %r13\n"
    "    movq 56(%rdx), %r14\n"
    "    movq 64(%rdx), %r15\n"
    "    movq 80(%rdx), %rax\n"
    "    movq %rax, %gs:8\n"
    "    movq 88(%rdx), %rax\n"
    "    movq %rax, %gs:16\n"
    "    movups 96(%rdx), %xmm6\n"
    "    movups 112(%rdx), %xmm7\n"
    "    movups 128(%rdx), %xmm8\n"
    "    movups 144(%rdx), %xmm9\n"
    "    movups 160(%rdx), %xmm10\n"
    "    movups 176(%rdx), %xmm11\n"
    "    movups 192(%rdx), %xmm12\n"
    "    movups 208(%rdx), %xmm13\n"
    "    movups 224(%rdx), %xmm14\n"
    "    movups 240(%rdx), %xmm15\n"
    "    jmp *72(%rdx)\n"
    ".globl tess_fiber_entry_asm\n"
    "tess_fiber_entry_asm:\n"
    "    movq %r12, %rcx\n"
    "    subq $32, %rsp\n"
    "    call tess_fiber_trampoline\n"
    "    ud2\n"
);
#elif defined(__x86_64__)
#if defined(__APPLE__)
#define TESS_ASM_SYM(name) "_" name
#define TESS_ASM_ELF_TYPE(name) ""
#define TESS_ASM_ELF_SIZE(name) ""
#else
#define TESS_ASM_SYM(name) name
#define TESS_ASM_ELF_TYPE(name) ".type " name ", @function\n"
#define TESS_ASM_ELF_SIZE(name) ".size " name ", .-" name "\n"
#endif
__asm__(
    ".text\n"
    ".globl " TESS_ASM_SYM("tess_ctx_switch") "\n"
    TESS_ASM_ELF_TYPE("tess_ctx_switch")
    TESS_ASM_SYM("tess_ctx_switch") ":\n"
    "    movq (%rsp), %rax\n"
    "    leaq 8(%rsp), %rcx\n"
    "    movq %rcx, 0(%rdi)\n"
    "    movq %rbp, 8(%rdi)\n"
    "    movq %rbx, 16(%rdi)\n"
    "    movq %r12, 24(%rdi)\n"
    "    movq %r13, 32(%rdi)\n"
    "    movq %r14, 40(%rdi)\n"
    "    movq %r15, 48(%rdi)\n"
    "    movq %rax, 56(%rdi)\n"
    "    movq 0(%rsi), %rsp\n"
    "    movq 8(%rsi), %rbp\n"
    "    movq 16(%rsi), %rbx\n"
    "    movq 24(%rsi), %r12\n"
    "    movq 32(%rsi), %r13\n"
    "    movq 40(%rsi), %r14\n"
    "    movq 48(%rsi), %r15\n"
    "    jmp *56(%rsi)\n"
    TESS_ASM_ELF_SIZE("tess_ctx_switch")
    ".globl " TESS_ASM_SYM("tess_fiber_entry_asm") "\n"
    TESS_ASM_ELF_TYPE("tess_fiber_entry_asm")
    TESS_ASM_SYM("tess_fiber_entry_asm") ":\n"
    "    .cfi_startproc\n"
    "    .cfi_undefined rip\n"
    "    xorq %rbp, %rbp\n"
    "    movq %r12, %rdi\n"
    "    call " TESS_ASM_SYM("tess_fiber_trampoline") "\n"
    "    ud2\n"
    "    .cfi_endproc\n"
    TESS_ASM_ELF_SIZE("tess_fiber_entry_asm")
);
#undef TESS_ASM_SYM
#undef TESS_ASM_ELF_TYPE
#undef TESS_ASM_ELF_SIZE
#elif defined(__aarch64__)
#if defined(__APPLE__)
#define TESS_ASM_SYM(name) "_" name
#define TESS_ASM_ELF_TYPE(name) ""
#else
#define TESS_ASM_SYM(name) name
#define TESS_ASM_ELF_TYPE(name) ".type " name ", %function\n"
#endif
__asm__(
    ".text\n"
    ".globl " TESS_ASM_SYM("tess_ctx_switch") "\n"
    TESS_ASM_ELF_TYPE("tess_ctx_switch")
    TESS_ASM_SYM("tess_ctx_switch") ":\n"
    "    stp x19, x20, [x0, #0]\n"
    "    stp x21, x22, [x0, #16]\n"
    "    stp x23, x24, [x0, #32]\n"
    "    stp x25, x26, [x0, #48]\n"
    "    stp x27, x28, [x0, #64]\n"
    "    stp x29, x30, [x0, #80]\n"
    "    mov x9, sp\n"
    "    str x9, [x0, #96]\n"
    "    stp d8, d9, [x0, #104]\n"
    "    stp d10, d11, [x0, #120]\n"
    "    stp d12, d13, [x0, #136]\n"
    "    stp d14, d15, [x0, #152]\n"
    "    ldp x19, x20, [x1, #0]\n"
    "    ldp x21, x22, [x1, #16]\n"
    "    ldp x23, x24, [x1, #32]\n"
    "    ldp x25, x26, [x1, #48]\n"
    "    ldp x27, x28, [x1, #64]\n"
    "    ldp x29, x30, [x1, #80]\n"
    "    ldr x9, [x1, #96]\n"
    "    mov sp, x9\n"
    "    ldp d8, d9, [x1, #104]\n"
    "    ldp d10, d11, [x1, #120]\n"
    "    ldp d12, d13, [x1, #136]\n"
    "    ldp d14, d15, [x1, #152]\n"
    "    ret\n"
    ".globl " TESS_ASM_SYM("tess_fiber_entry_asm") "\n"
    TESS_ASM_ELF_TYPE("tess_fiber_entry_asm")
    TESS_ASM_SYM("tess_fiber_entry_asm") ":\n"
    "    .cfi_startproc\n"
    "    .cfi_undefined x30\n"
    "    mov x29, xzr\n"
    "    mov x0, x19\n"
    "    bl " TESS_ASM_SYM("tess_fiber_trampoline") "\n"
    "    brk #0\n"
    "    .cfi_endproc\n"
);
#undef TESS_ASM_SYM
#undef TESS_ASM_ELF_TYPE
#endif

static tess_ev_base_fn_t tess_ev_base_fn = NULL;
static size_t tess_ev_count = 0u;

static int tess_dbg_cont_lock = 0;

static void tess_dbg_lock_acquire(void) {
#if defined(__GNUC__) || defined(__clang__)
    while (__atomic_test_and_set(&tess_dbg_cont_lock, __ATOMIC_ACQUIRE)) {}
#endif
}

static void tess_dbg_lock_release(void) {
#if defined(__GNUC__) || defined(__clang__)
    __atomic_clear(&tess_dbg_cont_lock, __ATOMIC_RELEASE);
#endif
}

TESS_RT_API void tess_rt_set_ev_provider(tess_ev_base_fn_t fn, size_t count) {
    tess_ev_base_fn = fn;
    tess_ev_count = count;
    __tess_dbg_rt.ev_provider_fn = (void*)(uintptr_t)fn;
    __tess_dbg_rt.ev_count = count;
}

static void tess_ev_swap(tess_cont_t* c) {
    if (!c->ev_heads || !tess_ev_base_fn || c->ev_count == 0u) return;
    void** tls_heads = (void**)tess_ev_base_fn();
    for (size_t i = 0u; i < c->ev_count; i++) {
        void* tmp = tls_heads[i];
        tls_heads[i] = c->ev_heads[i];
        c->ev_heads[i] = tmp;
    }
}

void tess_fiber_trampoline(tess_cont_t* c) {
    if (c->entry_fn(c) != 0u) {
        c->outcome = TESS_OUTCOME_THROWN;
        c->thrown_exn = tess_eh_cur;
    } else {
        c->outcome = TESS_OUTCOME_RETURNED;
    }
    c->state = TESS_CONT_DONE;
    tess_ctx_switch(&c->ctx, c->caller_ctx);
    tess_trap();
}

static size_t tess_fiber_guard_size(void) {
    return tess_rt_page_size();
}

TESS_RT_API tess_cont_t* tess_cont_create(uint8_t (*entry_fn)(tess_cont_t*)) {
    tess_cont_t* c = (tess_cont_t*)tess_rt_calloc(1u, sizeof(tess_cont_t));
    if (!c) tess_trap();
    size_t guard = tess_fiber_guard_size();
    size_t total_sz = TESS_FIBER_STACK_SIZE + guard;
    uint8_t* raw_map = tess_rt_vmem_map(total_sz);
    if (!raw_map) tess_trap();
    (void)tess_rt_vmem_protect(raw_map, guard, 0u);
    c->stack_base = raw_map + guard;
    c->entry_fn = entry_fn;
    c->state = TESS_CONT_NEW;
    if (tess_ev_base_fn && tess_ev_count > 0u) {
        c->ev_heads = (void**)tess_rt_alloc(tess_ev_count * sizeof(void*));
        if (!c->ev_heads) tess_trap();
        c->ev_count = tess_ev_count;
        memcpy(c->ev_heads, tess_ev_base_fn(), tess_ev_count * sizeof(void*));
    }
    uintptr_t top = ((uintptr_t)(c->stack_base + TESS_FIBER_STACK_SIZE)) & ~(uintptr_t)15u;
#if defined(__x86_64__)
    c->ctx.rsp = (void*)top;
    c->ctx.r12 = (void*)c;
    c->ctx.rip = (void*)(uintptr_t)&tess_fiber_entry_asm;
#if defined(_WIN32)
    c->ctx.stack_base = (void*)top;
    c->ctx.stack_limit = (void*)c->stack_base;
#endif
#elif defined(__aarch64__)
    c->ctx.sp = (uint64_t)top;
    c->ctx.x19 = (uint64_t)(uintptr_t)c;
    c->ctx.x30 = (uint64_t)(uintptr_t)&tess_fiber_entry_asm;
#endif
    tess_dbg_lock_acquire();
    c->dbg_id = __tess_dbg_rt.next_cont_id++;
    tess_cont_t* head = (tess_cont_t*)__tess_dbg_rt.cont_list_head;
    c->dbg_prev = NULL;
    c->dbg_next = head;
    if (head) head->dbg_prev = c;
    __tess_dbg_rt.cont_list_head = c;
    tess_dbg_lock_release();
    return c;
}

TESS_RT_API void tess_cont_destroy(tess_cont_t* c) {
    if (!c) return;
    tess_dbg_lock_acquire();
    if (c->dbg_prev) c->dbg_prev->dbg_next = c->dbg_next;
    else if (__tess_dbg_rt.cont_list_head == c) __tess_dbg_rt.cont_list_head = c->dbg_next;
    if (c->dbg_next) c->dbg_next->dbg_prev = c->dbg_prev;
    c->dbg_prev = NULL;
    c->dbg_next = NULL;
    tess_dbg_lock_release();
    tess_rt_free(c->ev_heads);
    if (c->stack_base) {
        size_t guard = tess_fiber_guard_size();
        tess_rt_vmem_unmap(c->stack_base - guard, TESS_FIBER_STACK_SIZE + guard);
    }
    tess_rt_free(c);
}

TESS_RT_API tess_cont_t* tess_cont_bind_val(tess_cont_t* c, const void* val, size_t sz) {
    if (!c) tess_trap();
    if (val && sz > 0u) {
        if (c->state == TESS_CONT_NEW) {
            if (c->bind_off + sz > sizeof(c->bind_buf)) tess_trap();
            memcpy(c->bind_buf + c->bind_off, val, sz);
            c->bind_off += sz;
        } else {
            if (sz > sizeof(c->xfer)) tess_trap();
            memcpy(c->xfer, val, sz);
            c->xfer_size = sz;
        }
    }
    return c;
}

TESS_RT_API uint32_t tess_cont_suspend(uint32_t tag, const void* payload, size_t payload_sz, void* reply_out, size_t reply_sz) {
#if defined(__GNUC__) || defined(__clang__)
    /* Preserve frame pointer so `tess debug` (`bt --cont`) and backtraces walk out of suspended fibers. */
    (void)__builtin_frame_address(0);
#endif
    tess_cont_t* c = tess_cur_cont;
    if (!c) tess_trap();
    if (payload_sz > sizeof(c->xfer) || reply_sz > sizeof(c->xfer)) tess_trap();
    c->suspend_tag = tag;
    c->xfer_size = payload_sz;
    if (payload && payload_sz > 0u) {
        memcpy(c->xfer, payload, payload_sz);
    }
    c->state = TESS_CONT_SUSPENDED;
    c->outcome = TESS_OUTCOME_SUSPENDED;
    tess_ctx_switch(&c->ctx, c->caller_ctx);
    if (c->abort_throw) {
        uint32_t atag = c->abort_tag;
        uint64_t dummy = 0;
        c->abort_throw = 0;
        tess_eh_set(atag, &dummy, sizeof(dummy));
        return 1u;
    }
    if (reply_out && reply_sz > 0u) {
        memcpy(reply_out, c->xfer, reply_sz);
    }
    return 0u;
}

TESS_RT_API uint32_t tess_cont_step(tess_cont_t* c) {
    if (!c || c->state == TESS_CONT_DONE) tess_trap();
#if defined(__GNUC__) || defined(__clang__)
    /* Force frame pointer preservation so stack traces can unwind cleanly across fiber boundaries. */
    void* _fp_keep = __builtin_frame_address(0);
    __asm__ __volatile__("" : "+r"(_fp_keep));
#endif
    tess_ctx_t caller_ctx;
    tess_cont_t* prev_cont = tess_cur_cont;
    c->caller_ctx = &caller_ctx;
    c->parent_cont = prev_cont;
    tess_cur_cont = c;
    tess_ev_swap(c);
    tess_ctx_switch(&caller_ctx, &c->ctx);
    tess_ev_swap(c);
    c->caller_ctx = NULL;
    c->parent_cont = NULL;
    tess_cur_cont = prev_cont;
    return c->outcome;
}

TESS_RT_API uint32_t tess_cont_abort(tess_cont_t* c, uint32_t abort_tag) {
    if (!c) return 0u;
    if (c->state == TESS_CONT_DONE || c->state == TESS_CONT_NEW) {
        tess_cont_destroy(c);
        return 0u;
    }
    c->abort_throw = 1;
    c->abort_tag = abort_tag;
    uint32_t out = tess_cont_step(c);
    tess_exn_t exn = c->thrown_exn;
    tess_cont_destroy(c);
    if (out == TESS_OUTCOME_THROWN && exn.tag != abort_tag) {
        tess_eh_set_ref(exn);
        return 1u;
    }
    return 0u;
}

TESS_RT_API uint32_t tess_cont_suspend_tag(const tess_cont_t* c) {
    return c->suspend_tag;
}

TESS_RT_API void* tess_cont_xfer_ptr(tess_cont_t* c) {
    return c->xfer;
}

TESS_RT_API void* tess_cont_bind_buf_ptr(tess_cont_t* c) {
    return c->bind_buf;
}

TESS_RT_API void tess_cont_set_xfer(tess_cont_t* c, const void* src, size_t sz) {
    if (sz > sizeof(c->xfer)) tess_trap();
    if (sz > 0u && src) memcpy(c->xfer, src, sz);
    c->xfer_size = sz;
}

TESS_RT_API void tess_cont_take_throw(tess_cont_t* c) {
    tess_exn_t exn = c->thrown_exn;
    tess_cont_destroy(c);
    tess_eh_set_ref(exn);
}

TESS_RT_API uint32_t tess_cont_propagate_suspend(tess_cont_t* c) {
    _Alignas(16) uint8_t prop_reply[256];
    if (tess_cont_suspend(c->suspend_tag, c->xfer, c->xfer_size, prop_reply, sizeof(prop_reply)) != 0u) {
        tess_exn_t outer_exn = tess_eh_cur;
        if (tess_cont_abort(c, outer_exn.tag) != 0u) {
            return 1u;
        }
        tess_eh_cur = outer_exn;
        return 1u;
    }
    memcpy(c->xfer, prop_reply, sizeof(prop_reply));
    return 0u;
}
#endif /* TESS_RT_ENABLE_FIBERS */

/* =========================================================================
 * Fixed-ABI Host Runtime Primitives (`external "tess_rt"/"..."`)
 * ========================================================================= */

#ifndef TESS_RT_NO_LIBC

static int tess_rt_argc = 0;
static char** tess_rt_argv = NULL;

static FILE** tess_rt_files = NULL;
static uint8_t* tess_rt_file_modes = NULL;
static uint32_t tess_rt_files_cap = 0u;

TESS_RT_TLS uint64_t tess_rt_tls_tid = 0u;
static uint32_t tess_rt_main_claimed = 0u;
static uint64_t tess_rt_next_tid = 2u;

TESS_RT_API void tess_rt_set_args(int argc, char** argv) {
    tess_rt_argc = argc;
    tess_rt_argv = argv;
    if (tess_rt_tls_tid == 0u) {
        tess_rt_atomic_store_u32(&tess_rt_main_claimed, 1u, 2u);
        tess_rt_tls_tid = 1u;
    }
#if defined(_WIN32)
    (void)_setmode(_fileno(stdin), _O_BINARY);
    (void)_setmode(_fileno(stdout), _O_BINARY);
    (void)_setmode(_fileno(stderr), _O_BINARY);
#endif
}

static uint32_t tess_rt_files_lock = 0u;

static inline void tess_rt_files_acquire(void) {
    while (tess_rt_atomic_xchg_u32(&tess_rt_files_lock, 1u, 1u) != 0u) {}
}

static inline void tess_rt_files_release(void) {
    tess_rt_atomic_store_u32(&tess_rt_files_lock, 0u, 2u);
}

static TESS_UNUSED uint32_t tess_rt_file_alloc(FILE* fp, uint8_t mode) {
    tess_rt_files_acquire();
    for (uint32_t i = 0u; i < tess_rt_files_cap; i++) {
        if (tess_rt_files[i] == NULL) {
            tess_rt_files[i] = fp;
            tess_rt_file_modes[i] = mode;
            tess_rt_files_release();
            return i + 1u;
        }
    }
    uint32_t new_cap = tess_rt_files_cap == 0u ? 64u : tess_rt_files_cap * 2u;
    FILE** new_files = (FILE**)realloc(tess_rt_files, (size_t)new_cap * sizeof(FILE*));
    if (!new_files) {
        tess_rt_files_release();
        return 0u;
    }
    tess_rt_files = new_files;
    uint8_t* new_modes = (uint8_t*)realloc(tess_rt_file_modes, (size_t)new_cap * sizeof(uint8_t));
    if (!new_modes) {
        tess_rt_files_release();
        return 0u;
    }
    tess_rt_file_modes = new_modes;
    for (uint32_t i = tess_rt_files_cap; i < new_cap; i++) {
        tess_rt_files[i] = NULL;
        tess_rt_file_modes[i] = 0u;
    }
    uint32_t idx = tess_rt_files_cap;
    tess_rt_files_cap = new_cap;
    tess_rt_files[idx] = fp;
    tess_rt_file_modes[idx] = mode;
    tess_rt_files_release();
    return idx + 1u;
}

static TESS_UNUSED char* tess_rt_cstr(const uint8_t* ptr, size_t len) {
    if (len > 0u && ptr && memchr(ptr, 0, len) != NULL) return NULL;
    char* buf = (char*)malloc(len + 1u);
    if (!buf) tess_trap();
    if (len > 0u && ptr) memcpy(buf, ptr, len);
    buf[len] = '\0';
    return buf;
}

#if !defined(_WIN32)
static TESS_UNUSED void tess_rt_apply_env(const uint8_t* ptr, size_t len) {
    size_t pos = 0u;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && ptr[pos] != 0u) pos++;
        size_t elen = pos - start;
        if (elen > 0u) {
            char* entry = tess_rt_cstr(ptr + start, elen);
            if (!entry) {
                if (pos < len) pos++;
                continue;
            }
            if (entry[0] == '!' && elen > 1u) {
                unsetenv(entry + 1);
            } else {
                char* eq = strchr(entry, '=');
                if (eq) {
                    *eq = '\0';
                    setenv(entry, eq + 1, 1);
                }
            }
            free(entry);
        }
        if (pos < len) pos++;
    }
}
#endif

static TESS_UNUSED int tess_rt_parse_argv(const uint8_t* args_ptr, size_t args_len, char** out_copy, char*** out_argv) {
    if (args_len == 0u || !args_ptr) return 1;
    size_t argc = 0u;
    for (size_t i = 0u; i < args_len; i++) {
        if (args_ptr[i] == 0u) argc++;
    }
    if (argc == 0u) return 1;
    char* copy = (char*)malloc(args_len + 1u);
    if (!copy) return 1;
    memcpy(copy, args_ptr, args_len);
    copy[args_len] = '\0';
    char** argv = (char**)malloc((argc + 1u) * sizeof(char*));
    if (!argv) {
        free(copy);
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

/* ---- I/O ---- */

TESS_RT_API void tess_rt_stdout_write(const uint8_t* ptr, size_t len) {
    if (len > 0u && ptr) (void)fwrite(ptr, 1u, len, stdout);
    fflush(stdout);
}

TESS_RT_API void tess_rt_stderr_write(const uint8_t* ptr, size_t len) {
    if (len > 0u && ptr) (void)fwrite(ptr, 1u, len, stderr);
    fflush(stderr);
}

TESS_RT_API size_t tess_rt_stdin_read(uint8_t* ptr, size_t len) {
    if (len == 0u || !ptr) return 0u;
#if !defined(_WIN32)
    ssize_t n;
    do {
        n = read(0, ptr, len);
    } while (n < 0 && errno == EINTR);
    return n > 0 ? (size_t)n : 0u;
#else
    int n = _read(0, ptr, len > 0x7fffffffu ? 0x7fffffffu : (unsigned int)len);
    return n > 0 ? (size_t)n : 0u;
#endif
}

/* ---- Host / Args / Clock / Env ---- */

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

TESS_RT_API uint32_t tess_rt_cpu_count(void) {
#if defined(_WIN32)
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors > 0 ? (uint32_t)si.dwNumberOfProcessors : 1u;
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (uint32_t)n : 1u;
#endif
}

TESS_RT_NORETURN void tess_rt_exit(int32_t code) {
    exit((int)(code & 0xFF));
}

TESS_RT_API void tess_rt_clock_now_parts(void* out_sec, void* out_nsec) {
    int64_t sec = 0;
    uint32_t nsec = 0u;
#if defined(_WIN32)
    LARGE_INTEGER freq, counter;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    if (freq.QuadPart > 0) {
        int64_t q = counter.QuadPart / freq.QuadPart;
        int64_t r = counter.QuadPart % freq.QuadPart;
        if (r < 0) {
            q -= 1;
            r += freq.QuadPart;
        }
        sec = q;
        nsec = (uint32_t)(((uint64_t)r * 1000000000ULL) / (uint64_t)freq.QuadPart);
    }
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        sec = (int64_t)ts.tv_sec;
        nsec = (uint32_t)ts.tv_nsec;
    }
#endif
    if (out_sec) memcpy(out_sec, &sec, sizeof(sec));
    if (out_nsec) memcpy(out_nsec, &nsec, sizeof(nsec));
}

TESS_RT_API void tess_rt_clock_wall_parts(void* out_sec, void* out_nsec) {
    int64_t sec = 0;
    uint32_t nsec = 0u;
#if !defined(_WIN32)
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        sec = (int64_t)ts.tv_sec;
        nsec = (uint32_t)ts.tv_nsec;
    }
#else
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    const uint64_t epoch_100ns = 116444736000000000ULL;
    if (t >= epoch_100ns) {
        uint64_t diff = t - epoch_100ns;
        sec = (int64_t)(diff / 10000000ULL);
        nsec = (uint32_t)((diff % 10000000ULL) * 100ULL);
    } else {
        uint64_t diff = epoch_100ns - t;
        uint64_t s = diff / 10000000ULL;
        uint64_t rem = diff % 10000000ULL;
        if (rem == 0ULL) {
            sec = -(int64_t)s;
            nsec = 0u;
        } else {
            sec = -(int64_t)(s + 1ULL);
            nsec = (uint32_t)((10000000ULL - rem) * 100ULL);
        }
    }
#endif
    if (out_sec) memcpy(out_sec, &sec, sizeof(sec));
    if (out_nsec) memcpy(out_nsec, &nsec, sizeof(nsec));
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

TESS_RT_API void tess_rt_sleep_ms(uint64_t ms) {
#if !defined(_WIN32)
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
#else
    Sleep((DWORD)(ms > 0xffffffffu ? 0xffffffffu : ms));
#endif
}

TESS_RT_API uint8_t tess_rt_isatty(int32_t fd) {
#if !defined(_WIN32)
    return isatty((int)fd) != 0 ? 1u : 0u;
#else
    return _isatty((int)fd) != 0 ? 1u : 0u;
#endif
}

TESS_RT_API int32_t tess_rt_env_get(const uint8_t* key_ptr, size_t key_len, void* out_ptr, void* out_len) {
    uint8_t* p = NULL;
    size_t n = 0u;
    char* key = tess_rt_cstr(key_ptr, key_len);
    if (!key) {
        if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    const char* val = getenv(key);
    free(key);
    if (!val) {
        if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    p = (uint8_t*)val;
    n = strlen(val);
    if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
    if (out_len) memcpy(out_len, &n, sizeof(n));
    return 0;
}

/* ---- Filesystem ---- */

TESS_RT_API int32_t tess_rt_fs_read_file(const uint8_t* path_ptr, size_t path_len, void* out_ptr, void* out_len) {
    uint8_t* p = NULL;
    size_t n = 0u;
    char* path = tess_rt_cstr(path_ptr, path_len);
    if (!path) {
        if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    FILE* fp = fopen(path, "rb");
    free(path);
    if (!fp) {
        if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    int seek_ok = (fseek(fp, 0, SEEK_END) == 0);
#if defined(_WIN32)
    int64_t sz = seek_ok ? _ftelli64(fp) : -1;
#else
    long sz = seek_ok ? ftell(fp) : -1;
#endif
    uint8_t* buf = NULL;
    if (seek_ok && sz > 0) {
        rewind(fp);
        buf = (uint8_t*)malloc((size_t)sz + 1u);
        if (!buf) {
            fclose(fp);
            if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
            if (out_len) memcpy(out_len, &n, sizeof(n));
            return 1;
        }
        n = fread(buf, 1u, (size_t)sz, fp);
        if (ferror(fp)) {
            free(buf);
            fclose(fp);
            if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
            if (out_len) memcpy(out_len, &n, sizeof(n));
            return 1;
        }
        buf[n] = 0u;
    } else {
        /* Streaming fallback for procfs, sysfs, FIFOs, or empty files */
        if (seek_ok) rewind(fp);
        size_t cap = 4096u;
        buf = (uint8_t*)malloc(cap + 1u);
        if (!buf) {
            fclose(fp);
            if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
            if (out_len) memcpy(out_len, &n, sizeof(n));
            return 1;
        }
        for (;;) {
            if (n == cap) {
                size_t new_cap = cap * 2u;
                uint8_t* nb = (uint8_t*)realloc(buf, new_cap + 1u);
                if (!nb) {
                    free(buf);
                    fclose(fp);
                    if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
                    if (out_len) memcpy(out_len, &n, sizeof(n));
                    return 1;
                }
                buf = nb;
                cap = new_cap;
            }
            size_t got = fread(buf + n, 1u, cap - n, fp);
            n += got;
            if (got == 0u) break;
        }
        if (ferror(fp)) {
            free(buf);
            fclose(fp);
            if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
            if (out_len) memcpy(out_len, &n, sizeof(n));
            return 1;
        }
        buf[n] = 0u;
    }
    fclose(fp);
    p = buf;
    if (out_ptr) memcpy(out_ptr, &p, sizeof(p));
    if (out_len) memcpy(out_len, &n, sizeof(n));
    return 0;
}

static int32_t tess_rt_fs_stat_impl(const uint8_t* path_ptr, size_t path_len, void* out_stat, int follow_links) {
    if (!out_stat) return 1;
    char* path = tess_rt_cstr(path_ptr, path_len);
    if (!path) return 1;
#if defined(_WIN32)
    DWORD attrs = GetFileAttributesA(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        DWORD err = GetLastError();
        free(path);
        return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? 4 : 1;
    }
    int is_reparse = !follow_links && ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0);
    struct _stat64 st;
    int rc = _stat64(path, &st);
    free(path);
    if (rc != 0 && !is_reparse) return (errno == ENOENT) ? 4 : 1;
    uint64_t fsize = (rc == 0 && st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
    int64_t mtime_sec = (rc == 0) ? (int64_t)st.st_mtime : 0LL;
    uint32_t mtime_nsec = 0u;
    uint32_t kind = 0u;
    if (is_reparse) kind = 3u;
    else if ((st.st_mode & _S_IFREG) != 0) kind = 1u;
    else if ((st.st_mode & _S_IFDIR) != 0) kind = 2u;
#else
    struct stat st;
    int rc = follow_links ? stat(path, &st) : lstat(path, &st);
    int saved_errno = errno;
    free(path);
    if (rc != 0) return (saved_errno == ENOENT) ? 4 : (saved_errno == EACCES ? 2 : 1);
    uint64_t fsize = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
#if defined(__APPLE__)
    int64_t mtime_sec = (int64_t)st.st_mtimespec.tv_sec;
    uint32_t mtime_nsec = (uint32_t)st.st_mtimespec.tv_nsec;
#else
    int64_t mtime_sec = (int64_t)st.st_mtim.tv_sec;
    uint32_t mtime_nsec = (uint32_t)st.st_mtim.tv_nsec;
#endif
    uint32_t kind = 0u;
    if (S_ISLNK(st.st_mode)) kind = 3u;
    else if (S_ISREG(st.st_mode)) kind = 1u;
    else if (S_ISDIR(st.st_mode)) kind = 2u;
#endif
    uint8_t* out = (uint8_t*)out_stat;
    memcpy(out + 0u, &fsize, 8u);
    memcpy(out + 8u, &mtime_sec, 8u);
    memcpy(out + 16u, &mtime_nsec, 4u);
    memcpy(out + 20u, &kind, 4u);
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_stat(const uint8_t* path_ptr, size_t path_len, void* out_stat) {
    return tess_rt_fs_stat_impl(path_ptr, path_len, out_stat, 1);
}

TESS_RT_API int32_t tess_rt_fs_lstat(const uint8_t* path_ptr, size_t path_len, void* out_stat) {
    return tess_rt_fs_stat_impl(path_ptr, path_len, out_stat, 0);
}

/* Portable raw terminal mode for REPL (`driver/line_edit.tess` — fixes macOS stack overflow & Windows link) */
#if !defined(_WIN32)
static struct termios tess_rt_saved_termios;
static int tess_rt_termios_active = 0;

TESS_RT_API int32_t tess_rt_term_raw_enter(void) {
    if (!isatty(STDIN_FILENO)) return 1;
    if (tcgetattr(STDIN_FILENO, &tess_rt_saved_termios) != 0) return 1;
    struct termios raw = tess_rt_saved_termios;
    raw.c_lflag &= (tcflag_t)~(ECHO | ICANON | ISIG);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) != 0) return 1;
    tess_rt_termios_active = 1;
    return 0;
}

TESS_RT_API void tess_rt_term_raw_exit(void) {
    if (tess_rt_termios_active) {
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &tess_rt_saved_termios);
        tess_rt_termios_active = 0;
    }
}
#else
static DWORD tess_rt_saved_console_mode = 0;
static int tess_rt_console_active = 0;

TESS_RT_API int32_t tess_rt_term_raw_enter(void) {
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    if (h == INVALID_HANDLE_VALUE || !GetConsoleMode(h, &tess_rt_saved_console_mode)) return 1;
    DWORD raw = tess_rt_saved_console_mode & ~(DWORD)(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    raw |= ENABLE_VIRTUAL_TERMINAL_INPUT;
    if (!SetConsoleMode(h, raw)) return 1;
    tess_rt_console_active = 1;
    return 0;
}

TESS_RT_API void tess_rt_term_raw_exit(void) {
    if (tess_rt_console_active) {
        HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
        if (h != INVALID_HANDLE_VALUE) (void)SetConsoleMode(h, tess_rt_saved_console_mode);
        tess_rt_console_active = 0;
    }
}
#endif

static TESS_UNUSED int32_t tess_rt_fs_open_impl(const uint8_t* path_ptr, size_t path_len, const char* mode_str, uint8_t mode_id, void* out_handle) {
    uint32_t h = 0u;
    char* path = tess_rt_cstr(path_ptr, path_len);
    if (!path) {
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    FILE* fp = fopen(path, mode_str);
    free(path);
    if (!fp) {
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    h = tess_rt_file_alloc(fp, mode_id);
    if (h == 0u) {
        fclose(fp);
        if (out_handle) memcpy(out_handle, &h, sizeof(h));
        return 1;
    }
    if (out_handle) memcpy(out_handle, &h, sizeof(h));
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_open_read(const uint8_t* path_ptr, size_t path_len, void* out_handle) {
    return tess_rt_fs_open_impl(path_ptr, path_len, "rb", 1u, out_handle);
}

TESS_RT_API int32_t tess_rt_fs_open_write(const uint8_t* path_ptr, size_t path_len, void* out_handle) {
    return tess_rt_fs_open_impl(path_ptr, path_len, "wb", 2u, out_handle);
}

TESS_RT_API int32_t tess_rt_fs_read(uint32_t handle, uint8_t* dst_ptr, size_t dst_len, void* out_count) {
    size_t n = 0u;
    tess_rt_files_acquire();
    FILE* fp = NULL;
    if (handle != 0u && handle <= tess_rt_files_cap && tess_rt_file_modes[handle - 1u] == 1u) {
        fp = tess_rt_files[handle - 1u];
    }
    tess_rt_files_release();
    if (!fp) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 1;
    }
    if (dst_len == 0u || !dst_ptr) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 0;
    }
    n = fread(dst_ptr, 1u, dst_len, fp);
    if (n == 0u && ferror(fp)) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 1;
    }
    if (out_count) memcpy(out_count, &n, sizeof(n));
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_write(uint32_t handle, const uint8_t* data_ptr, size_t data_len, void* out_count) {
    size_t n = 0u;
    tess_rt_files_acquire();
    FILE* fp = NULL;
    if (handle != 0u && handle <= tess_rt_files_cap && tess_rt_file_modes[handle - 1u] == 2u) {
        fp = tess_rt_files[handle - 1u];
    }
    tess_rt_files_release();
    if (!fp) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 1;
    }
    if (data_len == 0u || !data_ptr) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 0;
    }
    n = fwrite(data_ptr, 1u, data_len, fp);
    if (n == 0u && ferror(fp)) {
        if (out_count) memcpy(out_count, &n, sizeof(n));
        return 1;
    }
    if (out_count) memcpy(out_count, &n, sizeof(n));
    return 0;
}

TESS_RT_API void tess_rt_fs_close(uint32_t handle) {
    tess_rt_files_acquire();
    FILE* fp = NULL;
    if (handle != 0u && handle <= tess_rt_files_cap) {
        fp = tess_rt_files[handle - 1u];
        if (fp) {
            tess_rt_files[handle - 1u] = NULL;
            tess_rt_file_modes[handle - 1u] = 0u;
        }
    }
    tess_rt_files_release();
    if (fp) {
        fclose(fp);
    }
}

TESS_RT_API int32_t tess_rt_fs_rename(const uint8_t* old_ptr, size_t old_len, const uint8_t* new_ptr, size_t new_len) {
    char* old_p = tess_rt_cstr(old_ptr, old_len);
    char* new_p = tess_rt_cstr(new_ptr, new_len);
    if (!old_p || !new_p) {
        free(old_p);
        free(new_p);
        return 1;
    }
#if defined(_WIN32)
    int ok = MoveFileExA(old_p, new_p, MOVEFILE_REPLACE_EXISTING) ? 0 : 1;
    free(old_p);
    free(new_p);
    return ok;
#else
    int rc = rename(old_p, new_p);
    free(old_p);
    free(new_p);
    return rc == 0 ? 0 : 1;
#endif
}

TESS_RT_API int32_t tess_rt_fs_remove(const uint8_t* path_ptr, size_t path_len) {
    char* p = tess_rt_cstr(path_ptr, path_len);
    if (!p) return 1;
    int rc = remove(p);
#if defined(_WIN32)
    if (rc != 0) rc = _rmdir(p);
#endif
    free(p);
    return rc == 0 ? 0 : 1;
}

TESS_RT_API int32_t tess_rt_fs_mkdir(const uint8_t* path_ptr, size_t path_len) {
    if (path_len == 0u || !path_ptr) return 1;
    char* p = tess_rt_cstr(path_ptr, path_len);
    if (!p) return 1;
#if defined(_WIN32)
    int rc = _mkdir(p);
    if (rc != 0 && errno == EEXIST) {
        struct _stat64 st;
        if (_stat64(p, &st) == 0 && (st.st_mode & _S_IFDIR) != 0) rc = 0;
    }
#else
    int rc = mkdir(p, 0755);
    if (rc != 0 && errno == EEXIST) {
        struct stat st;
        if (stat(p, &st) == 0 && S_ISDIR(st.st_mode)) rc = 0;
    }
#endif
    free(p);
    return rc == 0 ? 0 : 1;
}

TESS_RT_API int32_t tess_rt_fs_cwd(uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t n = 0u;
    size_t cap = 4096u;
    char* buf = (char*)malloc(cap);
    if (!buf) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    for (;;) {
#if defined(_WIN32)
        char* res = _getcwd(buf, (int)cap);
#else
        char* res = getcwd(buf, cap);
#endif
        if (res != NULL) break;
        if (errno != ERANGE || cap >= 1048576u) {
            free(buf);
            if (out_len) memcpy(out_len, &n, sizeof(n));
            return 1;
        }
        cap *= 2u;
        char* next = (char*)realloc(buf, cap);
        if (!next) {
            free(buf);
            if (out_len) memcpy(out_len, &n, sizeof(n));
            return 1;
        }
        buf = next;
    }
    n = strlen(buf);
    if (out_len) memcpy(out_len, &n, sizeof(n));
    if (n > dst_len) {
        free(buf);
        return 3;
    }
    if (n > 0u && dst_ptr) memcpy(dst_ptr, buf, n);
    free(buf);
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_realpath(const uint8_t* path_ptr, size_t path_len, uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t n = 0u;
    if (path_len == 0u || !path_ptr) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    char* path = tess_rt_cstr(path_ptr, path_len);
    if (!path) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
#if defined(__APPLE__)
    char* resolved = NULL;
    if (strcmp(path, "/proc/self/exe") == 0) {
        uint32_t cap = 4096u;
        char* buf = (char*)malloc((size_t)cap);
        if (buf) {
            if (_NSGetExecutablePath(buf, &cap) != 0) {
                free(buf);
                buf = (char*)malloc((size_t)cap + 1u);
                if (buf && _NSGetExecutablePath(buf, &cap) != 0) {
                    free(buf);
                    buf = NULL;
                }
            }
            if (buf) {
                resolved = realpath(buf, NULL);
                if (!resolved) resolved = buf;
                else free(buf);
            }
        }
    } else {
        resolved = realpath(path, NULL);
    }
#elif !defined(_WIN32)
    char* resolved = realpath(path, NULL);
#else
    char* resolved = NULL;
    if (strcmp(path, "/proc/self/exe") == 0) {
        DWORD cap = 4096u;
        while (cap <= 65536u) {
            char* buf = (char*)malloc((size_t)cap);
            if (!buf) break;
            DWORD got = GetModuleFileNameA(NULL, buf, cap);
            if (got > 0u && got < cap) {
                resolved = buf;
                break;
            }
            free(buf);
            if (got == 0u) break;
            cap *= 2u;
        }
    } else {
        HANDLE fh = CreateFileA(
            path,
            0u,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            NULL
        );
        if (fh != INVALID_HANDLE_VALUE) {
            DWORD cap = 4096u;
            for (int tries = 0; tries < 4; ++tries) {
                char* buf = (char*)malloc((size_t)cap);
                if (!buf) break;
                DWORD got = GetFinalPathNameByHandleA(fh, buf, cap, 0u);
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
                free(buf);
                if (got == 0u) break;
                cap = got + 1u;
            }
            CloseHandle(fh);
        }
        if (!resolved && GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) {
            resolved = _fullpath(NULL, path, 0);
        }
    }
#endif
    free(path);
    if (!resolved) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    n = strlen(resolved);
    if (out_len) memcpy(out_len, &n, sizeof(n));
    if (n > dst_len) {
        free(resolved);
        return 3;
    }
    if (n > 0u && dst_ptr) memcpy(dst_ptr, resolved, n);
    free(resolved);
    return 0;
}

TESS_RT_API int32_t tess_rt_fs_readlink(const uint8_t* path_ptr, size_t path_len, uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t n = 0u;
#if !defined(_WIN32)
    if (path_len == 0u || !path_ptr || !dst_ptr || dst_len == 0u) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    char* path = tess_rt_cstr(path_ptr, path_len);
    if (!path) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    ssize_t lret = readlink(path, (char*)dst_ptr, dst_len);
    free(path);
    if (lret <= 0) {
        if (out_len) memcpy(out_len, &n, sizeof(n));
        return 1;
    }
    n = (size_t)lret;
    if (out_len) memcpy(out_len, &n, sizeof(n));
    return 0;
#else
    (void)path_ptr; (void)path_len; (void)dst_ptr; (void)dst_len;
    if (out_len) memcpy(out_len, &n, sizeof(n));
    return 1;
#endif
}

TESS_RT_API int32_t tess_rt_fs_list_dir(const uint8_t* path_ptr, size_t path_len, uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t total = 0u;
    if (path_len == 0u || !path_ptr) {
        if (out_len) memcpy(out_len, &total, sizeof(total));
        return 1;
    }
    char* path = tess_rt_cstr(path_ptr, path_len);
    if (!path) {
        if (out_len) memcpy(out_len, &total, sizeof(total));
        return 1;
    }
#if !defined(_WIN32)
    DIR* d = opendir(path);
    free(path);
    if (!d) {
        if (out_len) memcpy(out_len, &total, sizeof(total));
        return 1;
    }
    int overflow = 0;
    struct dirent* ent = NULL;
    while ((ent = readdir(d)) != NULL) {
        const char* name = ent->d_name;
        if ((name[0] == '.' && name[1] == '\0') || (name[0] == '.' && name[1] == '.' && name[2] == '\0')) continue;
        size_t nlen = strlen(name);
        if (!overflow && total + nlen + 1u <= dst_len && dst_ptr) {
            memcpy(dst_ptr + total, name, nlen);
            dst_ptr[total + nlen] = 0u;
        } else {
            overflow = 1;
        }
        total += nlen + 1u;
    }
    closedir(d);
    if (out_len) memcpy(out_len, &total, sizeof(total));
    return overflow ? 3 : 0;
#else
    size_t plen = strlen(path);
    char* pattern = (char*)malloc(plen + 3u);
    if (!pattern) {
        free(path);
        if (out_len) memcpy(out_len, &total, sizeof(total));
        return 1;
    }
    memcpy(pattern, path, plen);
    if (plen > 0u && pattern[plen - 1u] != '/' && pattern[plen - 1u] != '\\') {
        pattern[plen++] = '\\';
    }
    pattern[plen++] = '*';
    pattern[plen] = '\0';
    free(path);
    WIN32_FIND_DATAA ffd;
    HANDLE hf = FindFirstFileA(pattern, &ffd);
    free(pattern);
    if (hf == INVALID_HANDLE_VALUE) {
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
#endif
}

TESS_RT_API int32_t tess_rt_fs_chmod(const uint8_t* path_ptr, size_t path_len, uint32_t mode) {
#if !defined(_WIN32)
    char* p = tess_rt_cstr(path_ptr, path_len);
    if (!p) return 1;
    int rc = chmod(p, (mode_t)mode);
    free(p);
    return rc == 0 ? 0 : 1;
#else
    (void)path_ptr;
    (void)path_len;
    (void)mode;
    return 0;
#endif
}

TESS_RT_API int32_t tess_rt_fs_symlink(const uint8_t* target_ptr, size_t target_len, const uint8_t* link_ptr, size_t link_len) {
#if !defined(_WIN32)
    char* t = tess_rt_cstr(target_ptr, target_len);
    char* lp = tess_rt_cstr(link_ptr, link_len);
    if (!t || !lp) {
        free(t);
        free(lp);
        return 1;
    }
    int rc = symlink(t, lp);
    free(t);
    free(lp);
    return rc == 0 ? 0 : 1;
#else
    char* t = tess_rt_cstr(target_ptr, target_len);
    char* lp = tess_rt_cstr(link_ptr, link_len);
    if (!t || !lp) {
        free(t);
        free(lp);
        return 1;
    }
    for (char* p = t; *p; p++) {
        if (*p == '/') *p = '\\';
    }
    for (char* p = lp; *p; p++) {
        if (*p == '/') *p = '\\';
    }
    DWORD attr = GetFileAttributesA(t);
    DWORD flags = (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) ? 0x1u : 0x0u;
    BOOLEAN ok = CreateSymbolicLinkA(lp, t, flags | 0x2u);
    if (!ok) {
        ok = CreateSymbolicLinkA(lp, t, flags);
    }
    free(t);
    free(lp);
    return ok ? 0 : 1;
#endif
}

/* ---- Process ---- */

#if defined(_WIN32)
typedef struct tess_rt_win_child {
    int64_t pid;
    HANDLE handle;
} tess_rt_win_child;

static tess_rt_win_child* tess_rt_win_children = NULL;
static size_t tess_rt_win_children_len = 0u;
static size_t tess_rt_win_children_cap = 0u;
static int64_t tess_rt_win_fallback_pid = 0x40000000LL;

static TESS_UNUSED int tess_rt_win_child_add(int64_t pid, HANDLE handle) {
    if (tess_rt_win_children_len == tess_rt_win_children_cap) {
        size_t new_cap = tess_rt_win_children_cap == 0u ? 16u : tess_rt_win_children_cap * 2u;
        tess_rt_win_child* next = (tess_rt_win_child*)realloc(
            tess_rt_win_children, new_cap * sizeof(tess_rt_win_child));
        if (!next) return 1;
        tess_rt_win_children = next;
        tess_rt_win_children_cap = new_cap;
    }
    tess_rt_win_children[tess_rt_win_children_len].pid = pid;
    tess_rt_win_children[tess_rt_win_children_len].handle = handle;
    tess_rt_win_children_len++;
    return 0;
}

static TESS_UNUSED size_t tess_rt_win_child_find(int64_t pid) {
    for (size_t i = 0u; i < tess_rt_win_children_len; i++) {
        if (tess_rt_win_children[i].pid == pid) return i;
    }
    return (size_t)-1;
}

static TESS_UNUSED void tess_rt_win_child_remove_at(size_t idx) {
    if (idx >= tess_rt_win_children_len) return;
    size_t last = tess_rt_win_children_len - 1u;
    if (idx != last) {
        tess_rt_win_children[idx] = tess_rt_win_children[last];
    }
    tess_rt_win_children_len = last;
}

static TESS_UNUSED void tess_rt_win_emit_ch(char* dst, size_t* pos, char c) {
    if (dst) dst[*pos] = c;
    (*pos)++;
}

static TESS_UNUSED void tess_rt_win_append_arg(char* dst, size_t* pos, const char* arg, int is_prog) {
    int needs_quote = (arg[0] == '\0') ? 1 : 0;
    if (!needs_quote) {
        for (const char* p = arg; *p; p++) {
            char c = *p;
            if (c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '"') {
                needs_quote = 1;
                break;
            }
        }
    }
    if (!needs_quote) {
        for (const char* p = arg; *p; p++) {
            char c = (is_prog && *p == '/') ? '\\' : *p;
            tess_rt_win_emit_ch(dst, pos, c);
        }
        return;
    }
    tess_rt_win_emit_ch(dst, pos, '"');
    const char* p = arg;
    while (*p) {
        size_t bs = 0u;
        while (*p == '\\' || (is_prog && *p == '/')) {
            bs++;
            p++;
        }
        if (*p == '\0') {
            for (size_t k = 0u; k < bs * 2u; k++) tess_rt_win_emit_ch(dst, pos, '\\');
            break;
        } else if (*p == '"') {
            for (size_t k = 0u; k < bs * 2u + 1u; k++) tess_rt_win_emit_ch(dst, pos, '\\');
            tess_rt_win_emit_ch(dst, pos, '"');
            p++;
        } else {
            for (size_t k = 0u; k < bs; k++) tess_rt_win_emit_ch(dst, pos, '\\');
            tess_rt_win_emit_ch(dst, pos, *p);
            p++;
        }
    }
    tess_rt_win_emit_ch(dst, pos, '"');
}

static TESS_UNUSED char* tess_rt_win_build_cmdline(char* const* argv) {
    size_t total = 0u;
    for (size_t i = 0u; argv[i] != NULL; i++) {
        if (i > 0u) tess_rt_win_emit_ch(NULL, &total, ' ');
        tess_rt_win_append_arg(NULL, &total, argv[i], i == 0u ? 1 : 0);
    }
    char* cmd = (char*)malloc(total + 1u);
    if (!cmd) return NULL;
    size_t pos = 0u;
    for (size_t i = 0u; argv[i] != NULL; i++) {
        if (i > 0u) tess_rt_win_emit_ch(cmd, &pos, ' ');
        tess_rt_win_append_arg(cmd, &pos, argv[i], i == 0u ? 1 : 0);
    }
    cmd[pos] = '\0';
    return cmd;
}

static TESS_UNUSED unsigned char tess_rt_win_ascii_upper(unsigned char c) {
    return (c >= (unsigned char)'a' && c <= (unsigned char)'z') ? (unsigned char)(c - 32u) : c;
}

static TESS_UNUSED size_t tess_rt_win_env_name_len(const char* s) {
    if (s[0] == '=') {
        const char* eq = strchr(s + 1, '=');
        return eq ? (size_t)(eq - s) : strlen(s);
    }
    const char* eq = strchr(s, '=');
    return eq ? (size_t)(eq - s) : strlen(s);
}

static TESS_UNUSED int tess_rt_win_env_key_cmp(const char* a, size_t alen, const char* b, size_t blen) {
    size_t n = alen < blen ? alen : blen;
    for (size_t i = 0u; i < n; i++) {
        unsigned char ca = tess_rt_win_ascii_upper((unsigned char)a[i]);
        unsigned char cb = tess_rt_win_ascii_upper((unsigned char)b[i]);
        if (ca != cb) return (int)ca - (int)cb;
    }
    if (alen < blen) return -1;
    if (alen > blen) return 1;
    return 0;
}

static TESS_UNUSED int tess_rt_win_env_qsort_cmp(const void* pa, const void* pb) {
    const char* a = *(const char* const*)pa;
    const char* b = *(const char* const*)pb;
    return tess_rt_win_env_key_cmp(a, tess_rt_win_env_name_len(a), b, tess_rt_win_env_name_len(b));
}

static TESS_UNUSED char* tess_rt_win_build_env(const uint8_t* env_ptr, size_t env_len) {
    if (env_len == 0u || !env_ptr) return NULL;
    char** entries = NULL;
    size_t count = 0u;
    size_t cap = 0u;
    LPCH base = GetEnvironmentStringsA();
    if (base) {
        const char* p = base;
        while (*p != '\0') {
            size_t slen = strlen(p);
            if (count == cap) {
                size_t next_cap = cap == 0u ? 64u : cap * 2u;
                char** next = (char**)realloc(entries, next_cap * sizeof(char*));
                if (!next) {
                    FreeEnvironmentStringsA(base);
                    for (size_t k = 0u; k < count; k++) free(entries[k]);
                    free(entries);
                    return NULL;
                }
                entries = next;
                cap = next_cap;
            }
            entries[count++] = tess_rt_cstr((const uint8_t*)p, slen);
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
            char* entry = tess_rt_cstr(env_ptr + start, elen);
            if (!entry) {
                if (pos < env_len) pos++;
                continue;
            }
            if (entry[0] == '!' && elen > 1u) {
                const char* key = entry + 1;
                size_t klen = elen - 1u;
                size_t w = 0u;
                for (size_t r = 0u; r < count; r++) {
                    if (tess_rt_win_env_key_cmp(entries[r], tess_rt_win_env_name_len(entries[r]), key, klen) == 0) {
                        free(entries[r]);
                    } else {
                        entries[w++] = entries[r];
                    }
                }
                count = w;
                free(entry);
            } else {
                char* eq = strchr(entry, '=');
                if (eq && eq > entry) {
                    size_t klen = (size_t)(eq - entry);
                    int replaced = 0;
                    size_t w = 0u;
                    for (size_t r = 0u; r < count; r++) {
                        if (tess_rt_win_env_key_cmp(entries[r], tess_rt_win_env_name_len(entries[r]), entry, klen) == 0) {
                            free(entries[r]);
                            if (!replaced) {
                                entries[w++] = entry;
                                replaced = 1;
                            }
                        } else {
                            entries[w++] = entries[r];
                        }
                    }
                    count = w;
                    if (!replaced) {
                        if (count == cap) {
                            size_t next_cap = cap == 0u ? 64u : cap * 2u;
                            char** next = (char**)realloc(entries, next_cap * sizeof(char*));
                            if (!next) {
                                free(entry);
                                for (size_t k = 0u; k < count; k++) free(entries[k]);
                                free(entries);
                                return NULL;
                            }
                            entries = next;
                            cap = next_cap;
                        }
                        entries[count++] = entry;
                    }
                } else {
                    free(entry);
                }
            }
        }
        if (pos < env_len) pos++;
    }
    if (count > 1u) {
        qsort(entries, count, sizeof(char*), tess_rt_win_env_qsort_cmp);
    }
    size_t total = 1u;
    for (size_t i = 0u; i < count; i++) {
        total += strlen(entries[i]) + 1u;
    }
    if (total < 2u) total = 2u;
    char* block = (char*)malloc(total);
    if (!block) {
        for (size_t k = 0u; k < count; k++) free(entries[k]);
        free(entries);
        return NULL;
    }
    size_t off = 0u;
    for (size_t i = 0u; i < count; i++) {
        size_t slen = strlen(entries[i]);
        memcpy(block + off, entries[i], slen + 1u);
        off += slen + 1u;
        free(entries[i]);
    }
    free(entries);
    if (off == 0u) {
        block[0] = '\0';
        block[1] = '\0';
    } else {
        block[off] = '\0';
    }
    return block;
}

typedef struct tess_rt_win_pipe_read_ctx {
    HANDLE h;
    uint8_t* dst;
    size_t cap;
    uint64_t written;
} tess_rt_win_pipe_read_ctx;

static TESS_UNUSED DWORD WINAPI tess_rt_win_pipe_reader(LPVOID param) {
    tess_rt_win_pipe_read_ctx* ctx = (tess_rt_win_pipe_read_ctx*)param;
    uint8_t sink[4096];
    DWORD got = 0;
    while (ReadFile(ctx->h, sink, (DWORD)sizeof(sink), &got, NULL) && got > 0u) {
        if (ctx->dst && ctx->written < (uint64_t)ctx->cap) {
            uint64_t avail = (uint64_t)ctx->cap - ctx->written;
            uint64_t take = (uint64_t)got < avail ? (uint64_t)got : avail;
            memcpy(ctx->dst + (size_t)ctx->written, sink, (size_t)take);
            ctx->written += take;
        }
    }
    CloseHandle(ctx->h);
    ctx->h = NULL;
    return 0;
}

typedef struct tess_rt_win_pipe_write_ctx {
    HANDLE h;
    const uint8_t* src;
    size_t len;
} tess_rt_win_pipe_write_ctx;

static TESS_UNUSED DWORD WINAPI tess_rt_win_pipe_writer(LPVOID param) {
    tess_rt_win_pipe_write_ctx* ctx = (tess_rt_win_pipe_write_ctx*)param;
    size_t off = 0u;
    while (off < ctx->len) {
        size_t rem = ctx->len - off;
        DWORD chunk = rem > 65536u ? 65536u : (DWORD)rem;
        DWORD wrote = 0;
        if (!WriteFile(ctx->h, ctx->src + off, chunk, &wrote, NULL) || wrote == 0u) break;
        off += (size_t)wrote;
    }
    CloseHandle(ctx->h);
    ctx->h = NULL;
    return 0;
}

typedef struct tess_rt_win_pmc {
    DWORD cb;
    DWORD PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
} tess_rt_win_pmc;

typedef BOOL (WINAPI *tess_rt_k32_gpmi_fn)(HANDLE, tess_rt_win_pmc*, DWORD);

static TESS_UNUSED uint64_t tess_rt_win_query_rss_kb(HANDLE hproc) {
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!k32) return 0ULL;
    FARPROC fp = GetProcAddress(k32, "K32GetProcessMemoryInfo");
    if (!fp) return 0ULL;
    tess_rt_k32_gpmi_fn fn = NULL;
    memcpy(&fn, &fp, sizeof(fn));
    tess_rt_win_pmc pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = (DWORD)sizeof(pmc);
    if (!fn(hproc, &pmc, pmc.cb)) return 0ULL;
    return (uint64_t)(pmc.PeakWorkingSetSize / 1024u);
}

static TESS_UNUSED int32_t tess_rt_win_run_impl(
    char* const* argv,
    const uint8_t* cwd_ptr, size_t cwd_len,
    const uint8_t* env_ptr, size_t env_len,
    const uint8_t* in_ptr, size_t in_len,
    uint8_t* out_ptr, size_t out_len,
    uint8_t* err_ptr, size_t err_len,
    int do_cap,
    int32_t* out_exit, uint64_t* out_out_n, uint64_t* out_err_n, uint64_t* out_rss_kb) {
    int32_t exit_code = -1;
    uint64_t out_n = 0ULL;
    uint64_t err_n = 0ULL;
    uint64_t rss_kb = 0ULL;

    char* cmdline = tess_rt_win_build_cmdline(argv);
    if (!cmdline) return 1;
    char* cwd_s = (cwd_len > 0u && cwd_ptr) ? tess_rt_cstr(cwd_ptr, cwd_len) : NULL;
    if (cwd_len > 0u && cwd_ptr && !cwd_s) {
        free(cmdline);
        return 1;
    }
    char* env_block = NULL;
    if (env_len > 0u && env_ptr) {
        env_block = tess_rt_win_build_env(env_ptr, env_len);
        if (!env_block) {
            free(cwd_s);
            free(cmdline);
            return 1;
        }
    }

    int has_in = (in_len > 0u && in_ptr) ? 1 : 0;
    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = (DWORD)sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE in_read = NULL, in_write = NULL;
    HANDLE out_read = NULL, out_write = NULL;
    HANDLE err_read = NULL, err_write = NULL;

    if (has_in) {
        if (!CreatePipe(&in_read, &in_write, &sa, 0) ||
            !SetHandleInformation(in_write, HANDLE_FLAG_INHERIT, 0)) {
            if (in_read) CloseHandle(in_read);
            if (in_write) CloseHandle(in_write);
            free(env_block);
            free(cwd_s);
            free(cmdline);
            return 1;
        }
    }
    if (do_cap) {
        if (!CreatePipe(&out_read, &out_write, &sa, 0) ||
            !SetHandleInformation(out_read, HANDLE_FLAG_INHERIT, 0) ||
            !CreatePipe(&err_read, &err_write, &sa, 0) ||
            !SetHandleInformation(err_read, HANDLE_FLAG_INHERIT, 0)) {
            if (in_read) CloseHandle(in_read);
            if (in_write) CloseHandle(in_write);
            if (out_read) CloseHandle(out_read);
            if (out_write) CloseHandle(out_write);
            if (err_read) CloseHandle(err_read);
            if (err_write) CloseHandle(err_write);
            free(env_block);
            free(cwd_s);
            free(cmdline);
            return 1;
        }
    }

    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = (DWORD)sizeof(si);
    if (has_in || do_cap) {
        si.dwFlags |= STARTF_USESTDHANDLES;
        si.hStdInput = has_in ? in_read : GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = do_cap ? out_write : GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = do_cap ? err_write : GetStdHandle(STD_ERROR_HANDLE);
    }

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmdline, NULL, NULL, TRUE, 0, env_block, cwd_s, &si, &pi);

    free(env_block);
    free(cwd_s);
    free(cmdline);

    if (in_read) CloseHandle(in_read);
    if (out_write) CloseHandle(out_write);
    if (err_write) CloseHandle(err_write);

    if (!ok) {
        if (in_write) CloseHandle(in_write);
        if (out_read) CloseHandle(out_read);
        if (err_read) CloseHandle(err_read);
        return 1;
    }
    CloseHandle(pi.hThread);

    tess_rt_win_pipe_write_ctx in_ctx = { in_write, in_ptr, in_len };
    HANDLE in_th = NULL;
    if (has_in) {
        in_th = CreateThread(NULL, 0, tess_rt_win_pipe_writer, &in_ctx, 0, NULL);
        if (!in_th) {
            if (!do_cap) {
                (void)tess_rt_win_pipe_writer(&in_ctx);
            } else {
                CloseHandle(in_write);
                in_ctx.h = NULL;
            }
        }
    }

    tess_rt_win_pipe_read_ctx out_ctx = { out_read, out_ptr, out_len, 0ULL };
    tess_rt_win_pipe_read_ctx err_ctx = { err_read, err_ptr, err_len, 0ULL };
    HANDLE err_th = NULL;
    if (do_cap) {
        err_th = CreateThread(NULL, 0, tess_rt_win_pipe_reader, &err_ctx, 0, NULL);
        (void)tess_rt_win_pipe_reader(&out_ctx);
        if (err_th) {
            WaitForSingleObject(err_th, INFINITE);
            CloseHandle(err_th);
        } else {
            (void)tess_rt_win_pipe_reader(&err_ctx);
        }
        out_n = out_ctx.written;
        err_n = err_ctx.written;
    }

    if (in_th) {
        WaitForSingleObject(in_th, INFINITE);
        CloseHandle(in_th);
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD ec = 0;
    if (GetExitCodeProcess(pi.hProcess, &ec)) exit_code = (int32_t)ec;
    if (out_rss_kb) rss_kb = tess_rt_win_query_rss_kb(pi.hProcess);
    CloseHandle(pi.hProcess);

    if (out_exit) *out_exit = exit_code;
    if (out_out_n) *out_out_n = out_n;
    if (out_err_n) *out_err_n = err_n;
    if (out_rss_kb) *out_rss_kb = rss_kb;
    return 0;
}

static TESS_UNUSED HANDLE tess_rt_win_open_redirect(const char* path) {
    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = (DWORD)sizeof(sa);
    sa.bInheritHandle = TRUE;
    for (int attempt = 0; attempt < 8; ++attempt) {
        HANDLE h = CreateFileA(
            path,
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &sa,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            NULL);
        if (h != INVALID_HANDLE_VALUE) return h;
        DWORD err = GetLastError();
        if (err != ERROR_ACCESS_DENIED && err != ERROR_SHARING_VIOLATION) break;
        Sleep(5u);
    }
    return INVALID_HANDLE_VALUE;
}

static TESS_UNUSED int32_t tess_rt_win_spawn_impl(
    char* const* argv,
    const uint8_t* cwd_ptr, size_t cwd_len,
    const uint8_t* env_ptr, size_t env_len,
    const uint8_t* out_path_ptr, size_t out_path_len,
    const uint8_t* err_path_ptr, size_t err_path_len,
    int64_t* out_pid_val) {
    *out_pid_val = 0;
    char* cmdline = tess_rt_win_build_cmdline(argv);
    if (!cmdline) return 1;
    char* cwd_s = (cwd_len > 0u && cwd_ptr) ? tess_rt_cstr(cwd_ptr, cwd_len) : NULL;
    char* out_s = (out_path_len > 0u && out_path_ptr) ? tess_rt_cstr(out_path_ptr, out_path_len) : NULL;
    char* err_s = (err_path_len > 0u && err_path_ptr) ? tess_rt_cstr(err_path_ptr, err_path_len) : NULL;
    if ((cwd_len > 0u && cwd_ptr && !cwd_s) ||
        (out_path_len > 0u && out_path_ptr && !out_s) ||
        (err_path_len > 0u && err_path_ptr && !err_s)) {
        free(err_s);
        free(out_s);
        free(cwd_s);
        free(cmdline);
        return 1;
    }
    char* env_block = NULL;
    if (env_len > 0u && env_ptr) {
        env_block = tess_rt_win_build_env(env_ptr, env_len);
        if (!env_block) {
            free(err_s);
            free(out_s);
            free(cwd_s);
            free(cmdline);
            return 1;
        }
    }

    HANDLE out_h = INVALID_HANDLE_VALUE;
    HANDLE err_h = INVALID_HANDLE_VALUE;
    int shared_oe = 0;

    if (out_s && err_s && strcmp(out_s, err_s) == 0) {
        out_h = tess_rt_win_open_redirect(out_s);
        if (out_h == INVALID_HANDLE_VALUE) {
            free(env_block);
            free(err_s);
            free(out_s);
            free(cwd_s);
            free(cmdline);
            return 1;
        }
        err_h = out_h;
        shared_oe = 1;
    } else {
        if (out_s) {
            out_h = tess_rt_win_open_redirect(out_s);
            if (out_h == INVALID_HANDLE_VALUE) {
                free(env_block);
                free(err_s);
                free(out_s);
                free(cwd_s);
                free(cmdline);
                return 1;
            }
        }
        if (err_s) {
            err_h = tess_rt_win_open_redirect(err_s);
            if (err_h == INVALID_HANDLE_VALUE) {
                if (out_h != INVALID_HANDLE_VALUE) CloseHandle(out_h);
                free(env_block);
                free(err_s);
                free(out_s);
                free(cwd_s);
                free(cmdline);
                return 1;
            }
        }
    }

    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = (DWORD)sizeof(si);
    if (out_s || err_s) {
        si.dwFlags |= STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = (out_h != INVALID_HANDLE_VALUE) ? out_h : GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = (err_h != INVALID_HANDLE_VALUE) ? err_h : GetStdHandle(STD_ERROR_HANDLE);
    }

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmdline, NULL, NULL, TRUE, 0, env_block, cwd_s, &si, &pi);

    if (out_h != INVALID_HANDLE_VALUE) CloseHandle(out_h);
    if (!shared_oe && err_h != INVALID_HANDLE_VALUE) CloseHandle(err_h);
    free(env_block);
    free(err_s);
    free(out_s);
    free(cwd_s);
    free(cmdline);

    if (!ok) return 1;
    CloseHandle(pi.hThread);

    int64_t pid = (pi.dwProcessId > 0u) ? (int64_t)pi.dwProcessId : (tess_rt_win_fallback_pid++);
    if (tess_rt_win_child_add(pid, pi.hProcess) != 0) {
        TerminateProcess(pi.hProcess, 143u);
        CloseHandle(pi.hProcess);
        return 1;
    }
    *out_pid_val = pid;
    return 0;
}
#endif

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
    if (tess_rt_parse_argv(args_ptr, args_len, &copy, &argv) != 0) return 1;
#if !defined(_WIN32)
    char* cwd_s = (cwd_len > 0u && cwd_ptr) ? tess_rt_cstr(cwd_ptr, cwd_len) : NULL;
    if (cwd_len > 0u && cwd_ptr && !cwd_s) {
        free(argv);
        free(copy);
        return 1;
    }
    int has_in = (in_len > 0u && in_ptr) ? 1 : 0;
    int do_cap = capture ? 1 : 0;
    int in_pipe[2] = { -1, -1 };
    int out_pipe[2] = { -1, -1 };
    int err_pipe[2] = { -1, -1 };
    if (has_in && pipe(in_pipe) != 0) {
        free(cwd_s);
        free(argv);
        free(copy);
        return 1;
    }
    if (do_cap) {
        if (pipe(out_pipe) != 0 || pipe(err_pipe) != 0) {
            if (in_pipe[0] >= 0) { close(in_pipe[0]); close(in_pipe[1]); }
            if (out_pipe[0] >= 0) { close(out_pipe[0]); close(out_pipe[1]); }
            if (err_pipe[0] >= 0) { close(err_pipe[0]); close(err_pipe[1]); }
            free(cwd_s);
            free(argv);
            free(copy);
            return 1;
        }
    }
    pid_t pid = fork();
    if (pid < 0) {
        if (in_pipe[0] >= 0) { close(in_pipe[0]); close(in_pipe[1]); }
        if (out_pipe[0] >= 0) { close(out_pipe[0]); close(out_pipe[1]); }
        if (err_pipe[0] >= 0) { close(err_pipe[0]); close(err_pipe[1]); }
        free(cwd_s);
        free(argv);
        free(copy);
        return 1;
    }
    if (pid == 0) {
        if (has_in) {
            dup2(in_pipe[0], STDIN_FILENO);
            close(in_pipe[0]);
            close(in_pipe[1]);
        }
        if (do_cap) {
            dup2(out_pipe[1], STDOUT_FILENO);
            dup2(err_pipe[1], STDERR_FILENO);
            close(out_pipe[0]);
            close(out_pipe[1]);
            close(err_pipe[0]);
            close(err_pipe[1]);
        }
        if (cwd_s) {
            if (chdir(cwd_s) != 0) _exit(126);
        }
        if (env_len > 0u && env_ptr) tess_rt_apply_env(env_ptr, env_len);
        execvp(argv[0], argv);
        _exit(127);
    }
    if (has_in) {
        close(in_pipe[0]);
        int fl = fcntl(in_pipe[1], F_GETFL, 0);
        if (fl >= 0) (void)fcntl(in_pipe[1], F_SETFL, fl | O_NONBLOCK);
    }
    if (do_cap) {
        close(out_pipe[1]);
        close(err_pipe[1]);
    }
    uint64_t out_n = 0ULL;
    uint64_t err_n = 0ULL;
    size_t in_off = 0u;
    int in_fd = has_in ? in_pipe[1] : -1;
    int out_fd = do_cap ? out_pipe[0] : -1;
    int err_fd = do_cap ? err_pipe[0] : -1;
    uint8_t sink[1024];
    while (in_fd >= 0 || out_fd >= 0 || err_fd >= 0) {
        struct pollfd pfds[3];
        int nfds = 0;
        int in_idx = -1, out_idx = -1, err_idx = -1;
        if (in_fd >= 0) { in_idx = nfds; pfds[nfds].fd = in_fd; pfds[nfds].events = POLLOUT; nfds++; }
        if (out_fd >= 0) { out_idx = nfds; pfds[nfds].fd = out_fd; pfds[nfds].events = POLLIN; nfds++; }
        if (err_fd >= 0) { err_idx = nfds; pfds[nfds].fd = err_fd; pfds[nfds].events = POLLIN; nfds++; }
        int prc = poll(pfds, (nfds_t)nfds, -1);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (in_idx >= 0 && (pfds[in_idx].revents & (POLLOUT | POLLERR | POLLHUP))) {
            size_t rem = in_len - in_off;
            void (*prev_sigpipe)(int) = signal(SIGPIPE, SIG_IGN);
            ssize_t w = (rem > 0u) ? write(in_fd, in_ptr + in_off, rem) : 0;
            int w_err = errno;
            signal(SIGPIPE, prev_sigpipe);
            if (w > 0) {
                in_off += (size_t)w;
                if (in_off >= in_len) { close(in_fd); in_fd = -1; }
            } else if (w < 0 && (w_err == EAGAIN || w_err == EWOULDBLOCK || w_err == EINTR)) {
                /* retry */
            } else {
                close(in_fd);
                in_fd = -1;
            }
        }
        if (out_idx >= 0 && (pfds[out_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(out_fd, sink, sizeof(sink));
            if (r > 0) {
                if (out_ptr && out_n < (uint64_t)out_len) {
                    uint64_t avail = (uint64_t)out_len - out_n;
                    uint64_t take = (uint64_t)r < avail ? (uint64_t)r : avail;
                    memcpy(out_ptr + (size_t)out_n, sink, (size_t)take);
                    out_n += take;
                }
            } else if (r < 0 && errno == EINTR) {
                /* retry */
            } else {
                close(out_fd);
                out_fd = -1;
            }
        }
        if (err_idx >= 0 && (pfds[err_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(err_fd, sink, sizeof(sink));
            if (r > 0) {
                if (err_ptr && err_n < (uint64_t)err_len) {
                    uint64_t avail = (uint64_t)err_len - err_n;
                    uint64_t take = (uint64_t)r < avail ? (uint64_t)r : avail;
                    memcpy(err_ptr + (size_t)err_n, sink, (size_t)take);
                    err_n += take;
                }
            } else if (r < 0 && errno == EINTR) {
                /* retry */
            } else {
                close(err_fd);
                err_fd = -1;
            }
        }
    }
    if (in_fd >= 0) close(in_fd);
    if (out_fd >= 0) close(out_fd);
    if (err_fd >= 0) close(err_fd);
    int wstatus = 0;
    struct rusage ru;
    memset(&ru, 0, sizeof(ru));
    while (wait4(pid, &wstatus, 0, &ru) < 0) {
        if (errno != EINTR) break;
    }
    free(cwd_s);
    free(argv);
    free(copy);
    int32_t exit_code = -1;
    if (WIFEXITED(wstatus)) exit_code = (int32_t)WEXITSTATUS(wstatus);
    else if (WIFSIGNALED(wstatus)) exit_code = (int32_t)(128 + WTERMSIG(wstatus));
#if defined(__APPLE__)
    uint64_t rss_kb = (ru.ru_maxrss > 0) ? ((uint64_t)ru.ru_maxrss / 1024ULL) : 0ULL;
#else
    uint64_t rss_kb = (ru.ru_maxrss > 0) ? (uint64_t)ru.ru_maxrss : 0ULL;
#endif
    int32_t pad = 0;
    uint8_t* meta = (uint8_t*)out_meta;
    memcpy(meta + 0u, &exit_code, 4u);
    memcpy(meta + 4u, &pad, 4u);
    memcpy(meta + 8u, &out_n, 8u);
    memcpy(meta + 16u, &err_n, 8u);
    memcpy(meta + 24u, &rss_kb, 8u);
    return 0;
#else
    int32_t exit_code = -1;
    uint64_t out_n = 0ULL;
    uint64_t err_n = 0ULL;
    uint64_t rss_kb = 0ULL;
    int32_t rc = tess_rt_win_run_impl(
        argv, cwd_ptr, cwd_len, env_ptr, env_len, in_ptr, in_len,
        out_ptr, out_len, err_ptr, err_len, capture ? 1 : 0,
        &exit_code, &out_n, &err_n, &rss_kb);
    free(argv);
    free(copy);
    if (rc != 0) return rc;
    int32_t pad = 0;
    uint8_t* meta = (uint8_t*)out_meta;
    memcpy(meta + 0u, &exit_code, 4u);
    memcpy(meta + 4u, &pad, 4u);
    memcpy(meta + 8u, &out_n, 8u);
    memcpy(meta + 16u, &err_n, 8u);
    memcpy(meta + 24u, &rss_kb, 8u);
    return 0;
#endif
}

TESS_RT_API int32_t tess_rt_proc_spawn(
    const uint8_t* args_ptr, size_t args_len,
    const uint8_t* cwd_ptr, size_t cwd_len,
    const uint8_t* env_ptr, size_t env_len,
    const uint8_t* log_ptr, size_t log_len,
    void* out_pid) {
    int64_t pid_out = 0;
    char* copy = NULL;
    char** argv = NULL;
    if (tess_rt_parse_argv(args_ptr, args_len, &copy, &argv) != 0) {
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
#if !defined(_WIN32)
    char* cwd_s = (cwd_len > 0u && cwd_ptr) ? tess_rt_cstr(cwd_ptr, cwd_len) : NULL;
    char* log_s = (log_len > 0u && log_ptr) ? tess_rt_cstr(log_ptr, log_len) : NULL;
    if ((cwd_len > 0u && cwd_ptr && !cwd_s) || (log_len > 0u && log_ptr && !log_s)) {
        free(log_s);
        free(cwd_s);
        free(argv);
        free(copy);
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        free(log_s);
        free(cwd_s);
        free(argv);
        free(copy);
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
    if (pid == 0) {
        if (log_s) {
            int fd = open(log_s, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) {
                dup2(fd, STDOUT_FILENO);
                dup2(fd, STDERR_FILENO);
                close(fd);
            }
        }
        if (cwd_s) {
            if (chdir(cwd_s) != 0) _exit(126);
        }
        if (env_len > 0u && env_ptr) tess_rt_apply_env(env_ptr, env_len);
        execvp(argv[0], argv);
        _exit(127);
    }
    free(log_s);
    free(cwd_s);
    free(argv);
    free(copy);
    pid_out = (int64_t)pid;
    if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
    return 0;
#else
    int32_t rc = tess_rt_win_spawn_impl(
        argv, cwd_ptr, cwd_len, env_ptr, env_len,
        log_ptr, log_len, log_ptr, log_len, &pid_out);
    free(argv);
    free(copy);
    if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
    return rc;
#endif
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
    if (tess_rt_parse_argv(args_ptr, args_len, &copy, &argv) != 0) {
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
#if !defined(_WIN32)
    char* cwd_s = (cwd_len > 0u && cwd_ptr) ? tess_rt_cstr(cwd_ptr, cwd_len) : NULL;
    char* out_s = (out_path_len > 0u && out_path_ptr) ? tess_rt_cstr(out_path_ptr, out_path_len) : NULL;
    char* err_s = (err_path_len > 0u && err_path_ptr) ? tess_rt_cstr(err_path_ptr, err_path_len) : NULL;
    if ((cwd_len > 0u && cwd_ptr && !cwd_s) ||
        (out_path_len > 0u && out_path_ptr && !out_s) ||
        (err_path_len > 0u && err_path_ptr && !err_s)) {
        free(err_s);
        free(out_s);
        free(cwd_s);
        free(argv);
        free(copy);
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        free(err_s);
        free(out_s);
        free(cwd_s);
        free(argv);
        free(copy);
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        return 1;
    }
    if (pid == 0) {
        if (out_s && err_s && strcmp(out_s, err_s) == 0) {
            int fd = open(out_s, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) {
                dup2(fd, STDOUT_FILENO);
                dup2(fd, STDERR_FILENO);
                close(fd);
            }
        } else {
            if (out_s) {
                int fd = open(out_s, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) {
                    dup2(fd, STDOUT_FILENO);
                    close(fd);
                }
            }
            if (err_s) {
                int fd = open(err_s, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) {
                    dup2(fd, STDERR_FILENO);
                    close(fd);
                }
            }
        }
        if (cwd_s) {
            if (chdir(cwd_s) != 0) _exit(126);
        }
        if (env_len > 0u && env_ptr) tess_rt_apply_env(env_ptr, env_len);
        execvp(argv[0], argv);
        _exit(127);
    }
    free(err_s);
    free(out_s);
    free(cwd_s);
    free(argv);
    free(copy);
    pid_out = (int64_t)pid;
    if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
    return 0;
#else
    int32_t rc = tess_rt_win_spawn_impl(
        argv, cwd_ptr, cwd_len, env_ptr, env_len,
        out_path_ptr, out_path_len, err_path_ptr, err_path_len, &pid_out);
    free(argv);
    free(copy);
    if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
    return rc;
#endif
}

TESS_RT_API int32_t tess_rt_proc_kill(int64_t pid) {
#if !defined(_WIN32)
    if (pid <= 0) return 1;
    return kill((pid_t)pid, SIGTERM) == 0 ? 0 : 1;
#else
    if (pid <= 0) return 1;
    size_t idx = tess_rt_win_child_find(pid);
    if (idx != (size_t)-1) {
        return TerminateProcess(tess_rt_win_children[idx].handle, 143u) ? 0 : 1;
    }
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)pid);
    if (!h) return 1;
    BOOL ok = TerminateProcess(h, 143u);
    CloseHandle(h);
    return ok ? 0 : 1;
#endif
}

TESS_RT_API int32_t tess_rt_proc_wait(int64_t pid, void* out_exit) {
    int32_t exit_code = -1;
#if !defined(_WIN32)
    if (pid <= 0) {
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 1;
    }
    int wstatus = 0;
    while (waitpid((pid_t)pid, &wstatus, 0) < 0) {
        if (errno != EINTR) {
            if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
            return 1;
        }
    }
    if (WIFEXITED(wstatus)) exit_code = (int32_t)WEXITSTATUS(wstatus);
    else if (WIFSIGNALED(wstatus)) exit_code = (int32_t)(128 + WTERMSIG(wstatus));
    if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
    return 0;
#else
    if (pid <= 0) {
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 1;
    }
    size_t idx = tess_rt_win_child_find(pid);
    if (idx == (size_t)-1) {
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 1;
    }
    HANDLE h = tess_rt_win_children[idx].handle;
    if (WaitForSingleObject(h, INFINITE) != WAIT_OBJECT_0) {
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 1;
    }
    DWORD ec = 0;
    if (GetExitCodeProcess(h, &ec)) exit_code = (int32_t)ec;
    CloseHandle(h);
    tess_rt_win_child_remove_at(idx);
    if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
    return 0;
#endif
}

TESS_RT_API int32_t tess_rt_proc_wait_any(void* out_pid, void* out_exit) {
    int64_t pid_out = 0;
    int32_t exit_code = -1;
#if !defined(_WIN32)
    int wstatus = 0;
    pid_t pid = -1;
    while ((pid = waitpid(-1, &wstatus, 0)) < 0) {
        if (errno != EINTR) {
            if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
            if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
            return 1;
        }
    }
    pid_out = (int64_t)pid;
    if (WIFEXITED(wstatus)) exit_code = (int32_t)WEXITSTATUS(wstatus);
    else if (WIFSIGNALED(wstatus)) exit_code = (int32_t)(128 + WTERMSIG(wstatus));
    if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
    if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
    return 0;
#else
    if (tess_rt_win_children_len == 0u) {
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 1;
    }
    size_t found = (size_t)-1;
    if (tess_rt_win_children_len <= (size_t)MAXIMUM_WAIT_OBJECTS) {
        HANDLE hs[MAXIMUM_WAIT_OBJECTS];
        for (size_t i = 0u; i < tess_rt_win_children_len; i++) {
            hs[i] = tess_rt_win_children[i].handle;
        }
        DWORD w = WaitForMultipleObjects((DWORD)tess_rt_win_children_len, hs, FALSE, INFINITE);
        if (w >= WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + (DWORD)tess_rt_win_children_len) {
            found = (size_t)(w - WAIT_OBJECT_0);
        }
    } else {
        HANDLE hs[MAXIMUM_WAIT_OBJECTS];
        size_t round = 0u;
        while (found == (size_t)-1) {
            for (size_t base = 0u; base < tess_rt_win_children_len; base += (size_t)MAXIMUM_WAIT_OBJECTS) {
                size_t cnt = tess_rt_win_children_len - base;
                if (cnt > (size_t)MAXIMUM_WAIT_OBJECTS) cnt = (size_t)MAXIMUM_WAIT_OBJECTS;
                for (size_t k = 0u; k < cnt; k++) hs[k] = tess_rt_win_children[base + k].handle;
                DWORD w = WaitForMultipleObjects((DWORD)cnt, hs, FALSE, 0u);
                if (w >= WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + (DWORD)cnt) {
                    found = base + (size_t)(w - WAIT_OBJECT_0);
                    break;
                }
                if (w == WAIT_FAILED) break;
            }
            if (found != (size_t)-1) break;
            size_t num_chunks = (tess_rt_win_children_len + (size_t)MAXIMUM_WAIT_OBJECTS - 1u) / (size_t)MAXIMUM_WAIT_OBJECTS;
            size_t base = (round % num_chunks) * (size_t)MAXIMUM_WAIT_OBJECTS;
            round++;
            size_t cnt = tess_rt_win_children_len - base;
            if (cnt > (size_t)MAXIMUM_WAIT_OBJECTS) cnt = (size_t)MAXIMUM_WAIT_OBJECTS;
            for (size_t k = 0u; k < cnt; k++) hs[k] = tess_rt_win_children[base + k].handle;
            DWORD w = WaitForMultipleObjects((DWORD)cnt, hs, FALSE, 10u);
            if (w >= WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + (DWORD)cnt) {
                found = base + (size_t)(w - WAIT_OBJECT_0);
            } else if (w == WAIT_FAILED) {
                break;
            }
        }
    }
    if (found == (size_t)-1) {
        if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
        if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
        return 1;
    }
    pid_out = tess_rt_win_children[found].pid;
    HANDLE h = tess_rt_win_children[found].handle;
    DWORD ec = 0;
    if (GetExitCodeProcess(h, &ec)) exit_code = (int32_t)ec;
    CloseHandle(h);
    tess_rt_win_child_remove_at(found);
    if (out_pid) memcpy(out_pid, &pid_out, sizeof(pid_out));
    if (out_exit) memcpy(out_exit, &exit_code, sizeof(exit_code));
    return 0;
#endif
}

/* ---- Virtual Memory ---- */

TESS_RT_API uint8_t* tess_rt_vmem_map(size_t size) {
    size_t sz = size == 0u ? 4096u : size;
#if !defined(_WIN32)
    void* p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    return (uint8_t*)p;
#else
    return (uint8_t*)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#endif
}

TESS_RT_API void tess_rt_vmem_unmap(void* ptr, size_t size) {
    if (!ptr || size == 0u) return;
#if !defined(_WIN32)
    munmap(ptr, size);
#else
    (void)size;
    VirtualFree(ptr, 0, MEM_RELEASE);
#endif
}

TESS_RT_API int32_t tess_rt_vmem_protect(void* ptr, size_t size, uint32_t flags) {
    if (!ptr || size == 0u) return 0;
#if !defined(_WIN32)
    long pg_l = sysconf(_SC_PAGESIZE);
    size_t pg = (pg_l > 0) ? (size_t)pg_l : 4096u;
    uintptr_t start = (uintptr_t)ptr & ~(uintptr_t)(pg - 1u);
    uintptr_t end = ((uintptr_t)ptr + size + pg - 1u) & ~(uintptr_t)(pg - 1u);
    int prot = PROT_NONE;
    if (flags & 1u) prot |= PROT_READ;
    if (flags & 2u) prot |= PROT_WRITE;
    if (flags & 4u) prot |= PROT_EXEC;
    return mprotect((void*)start, (size_t)(end - start), prot) == 0 ? 0 : 1;
#else
    DWORD prot = PAGE_NOACCESS;
    if ((flags & 7u) == 7u) prot = PAGE_EXECUTE_READWRITE;
    else if ((flags & 5u) == 5u) prot = PAGE_EXECUTE_READ;
    else if ((flags & 3u) == 3u) prot = PAGE_READWRITE;
    else if ((flags & 1u) == 1u) prot = PAGE_READONLY;
    else if ((flags & 4u) == 4u) prot = PAGE_EXECUTE;
    DWORD old_prot = 0;
    return VirtualProtect(ptr, size, prot, &old_prot) ? 0 : 1;
#endif
}

TESS_RT_API size_t tess_rt_page_size(void) {
#if !defined(_WIN32)
    long pg = sysconf(_SC_PAGESIZE);
    return (pg > 0) ? (size_t)pg : 4096u;
#else
    return 4096u;
#endif
}

TESS_RT_API void* tess_rt_alloc(size_t size) {
    return malloc(size == 0u ? 1u : size);
}

TESS_RT_API void* tess_rt_calloc(size_t nmemb, size_t size) {
    return calloc(nmemb == 0u ? 1u : nmemb, size == 0u ? 1u : size);
}

TESS_RT_API void* tess_rt_realloc(void* ptr, size_t size) {
    return realloc(ptr, size == 0u ? 1u : size);
}

TESS_RT_API void tess_rt_free(void* ptr) {
    free(ptr);
}

#endif /* !TESS_RT_NO_LIBC */

/* =========================================================================
 * Atomics, OS Threads, Futex Wait/Wake & Readiness Polling
 * ========================================================================= */

#if defined(__GNUC__) || defined(__clang__)
static TESS_UNUSED int tess_rt_mo_any(uint32_t order) {
    switch (order) {
        case 0u: return __ATOMIC_RELAXED;
        case 1u: return __ATOMIC_ACQUIRE;
        case 2u: return __ATOMIC_RELEASE;
        case 3u: return __ATOMIC_ACQ_REL;
        default: return __ATOMIC_SEQ_CST;
    }
}
static TESS_UNUSED int tess_rt_mo_load(uint32_t order) {
    switch (order) {
        case 0u: return __ATOMIC_RELAXED;
        case 1u:
        case 2u:
        case 3u: return __ATOMIC_ACQUIRE;
        default: return __ATOMIC_SEQ_CST;
    }
}
static TESS_UNUSED int tess_rt_mo_store(uint32_t order) {
    switch (order) {
        case 0u: return __ATOMIC_RELAXED;
        case 1u:
        case 2u:
        case 3u: return __ATOMIC_RELEASE;
        default: return __ATOMIC_SEQ_CST;
    }
}

#define TESS_DEFINE_ATOMIC_OPS(SUFFIX, TYPE) \
    TESS_RT_API TYPE tess_rt_atomic_load_##SUFFIX(const void* ptr, uint32_t order) { \
        return __atomic_load_n((const TYPE*)ptr, tess_rt_mo_load(order)); \
    } \
    TESS_RT_API void tess_rt_atomic_store_##SUFFIX(void* ptr, TYPE val, uint32_t order) { \
        __atomic_store_n((TYPE*)ptr, val, tess_rt_mo_store(order)); \
    } \
    TESS_RT_API TYPE tess_rt_atomic_xchg_##SUFFIX(void* ptr, TYPE val, uint32_t order) { \
        return __atomic_exchange_n((TYPE*)ptr, val, tess_rt_mo_any(order)); \
    } \
    TESS_RT_API uint8_t tess_rt_atomic_cas_##SUFFIX(void* ptr, void* expected_ptr, TYPE desired, uint32_t succ_order, uint32_t fail_order) { \
        TYPE exp_val = 0; \
        memcpy(&exp_val, expected_ptr, sizeof(TYPE)); \
        int s = tess_rt_mo_any(succ_order); \
        int f = tess_rt_mo_load(fail_order); \
        if (f > s) f = (s == __ATOMIC_RELEASE) ? __ATOMIC_RELAXED : ((s == __ATOMIC_ACQ_REL) ? __ATOMIC_ACQUIRE : s); \
        bool ok = __atomic_compare_exchange_n((TYPE*)ptr, &exp_val, desired, false, s, f); \
        memcpy(expected_ptr, &exp_val, sizeof(TYPE)); \
        return ok ? 1u : 0u; \
    } \
    TESS_RT_API TYPE tess_rt_atomic_rmw_##SUFFIX(void* ptr, uint32_t op, TYPE val, uint32_t order) { \
        int mo = tess_rt_mo_any(order); \
        switch (op) { \
            case 0u: return __atomic_fetch_add((TYPE*)ptr, val, mo); \
            case 1u: return __atomic_fetch_sub((TYPE*)ptr, val, mo); \
            case 2u: return __atomic_fetch_and((TYPE*)ptr, val, mo); \
            case 3u: return __atomic_fetch_or((TYPE*)ptr, val, mo); \
            default: return __atomic_fetch_xor((TYPE*)ptr, val, mo); \
        } \
    }

TESS_DEFINE_ATOMIC_OPS(u8, uint8_t)
TESS_DEFINE_ATOMIC_OPS(u16, uint16_t)
TESS_DEFINE_ATOMIC_OPS(u32, uint32_t)
TESS_DEFINE_ATOMIC_OPS(u64, uint64_t)
#undef TESS_DEFINE_ATOMIC_OPS

TESS_RT_API void tess_rt_atomic_fence(uint32_t order) {
    __atomic_thread_fence(tess_rt_mo_any(order));
}
#else
static TESS_UNUSED memory_order tess_rt_mo_any(uint32_t order) {
    switch (order) {
        case 0u: return memory_order_relaxed;
        case 1u: return memory_order_acquire;
        case 2u: return memory_order_release;
        case 3u: return memory_order_acq_rel;
        default: return memory_order_seq_cst;
    }
}
static TESS_UNUSED memory_order tess_rt_mo_load(uint32_t order) {
    switch (order) {
        case 0u: return memory_order_relaxed;
        case 1u:
        case 2u:
        case 3u: return memory_order_acquire;
        default: return memory_order_seq_cst;
    }
}
static TESS_UNUSED memory_order tess_rt_mo_store(uint32_t order) {
    switch (order) {
        case 0u: return memory_order_relaxed;
        case 1u:
        case 2u:
        case 3u: return memory_order_release;
        default: return memory_order_seq_cst;
    }
}

#define TESS_DEFINE_ATOMIC_OPS(SUFFIX, TYPE) \
    TESS_RT_API TYPE tess_rt_atomic_load_##SUFFIX(const void* ptr, uint32_t order) { \
        return atomic_load_explicit((_Atomic TYPE*)ptr, tess_rt_mo_load(order)); \
    } \
    TESS_RT_API void tess_rt_atomic_store_##SUFFIX(void* ptr, TYPE val, uint32_t order) { \
        atomic_store_explicit((_Atomic TYPE*)ptr, val, tess_rt_mo_store(order)); \
    } \
    TESS_RT_API TYPE tess_rt_atomic_xchg_##SUFFIX(void* ptr, TYPE val, uint32_t order) { \
        return atomic_exchange_explicit((_Atomic TYPE*)ptr, val, tess_rt_mo_any(order)); \
    } \
    TESS_RT_API uint8_t tess_rt_atomic_cas_##SUFFIX(void* ptr, void* expected_ptr, TYPE desired, uint32_t succ_order, uint32_t fail_order) { \
        TYPE exp_val = 0; \
        memcpy(&exp_val, expected_ptr, sizeof(TYPE)); \
        bool ok = atomic_compare_exchange_strong_explicit((_Atomic TYPE*)ptr, &exp_val, desired, tess_rt_mo_any(succ_order), tess_rt_mo_load(fail_order)); \
        memcpy(expected_ptr, &exp_val, sizeof(TYPE)); \
        return ok ? 1u : 0u; \
    } \
    TESS_RT_API TYPE tess_rt_atomic_rmw_##SUFFIX(void* ptr, uint32_t op, TYPE val, uint32_t order) { \
        memory_order mo = tess_rt_mo_any(order); \
        switch (op) { \
            case 0u: return atomic_fetch_add_explicit((_Atomic TYPE*)ptr, val, mo); \
            case 1u: return atomic_fetch_sub_explicit((_Atomic TYPE*)ptr, val, mo); \
            case 2u: return atomic_fetch_and_explicit((_Atomic TYPE*)ptr, val, mo); \
            case 3u: return atomic_fetch_or_explicit((_Atomic TYPE*)ptr, val, mo); \
            default: return atomic_fetch_xor_explicit((_Atomic TYPE*)ptr, val, mo); \
        } \
    }

TESS_DEFINE_ATOMIC_OPS(u8, uint8_t)
TESS_DEFINE_ATOMIC_OPS(u16, uint16_t)
TESS_DEFINE_ATOMIC_OPS(u32, uint32_t)
TESS_DEFINE_ATOMIC_OPS(u64, uint64_t)
#undef TESS_DEFINE_ATOMIC_OPS

TESS_RT_API void tess_rt_atomic_fence(uint32_t order) {
    atomic_thread_fence(tess_rt_mo_any(order));
}
#endif

#ifndef TESS_RT_NO_LIBC

/* ---- OS Threads ---- */

typedef struct tess_rt_thread_start {
    void (*entry)(uint8_t*);
    void* arg;
    uint64_t tid;
} tess_rt_thread_start_t;

#if !defined(_WIN32)
typedef struct tess_rt_thread_handle {
    pthread_t thr;
} tess_rt_thread_handle_t;

static void* tess_rt_thread_trampoline(void* raw) {
    tess_rt_thread_start_t* st = (tess_rt_thread_start_t*)raw;
    void (*entry)(uint8_t*) = st->entry;
    void* arg = st->arg;
    tess_rt_tls_tid = st->tid;
    free(st);
    entry((uint8_t*)arg);
    return NULL;
}
#else
static unsigned __stdcall tess_rt_thread_trampoline(void* raw) {
    tess_rt_thread_start_t* st = (tess_rt_thread_start_t*)raw;
    void (*entry)(uint8_t*) = st->entry;
    void* arg = st->arg;
    tess_rt_tls_tid = st->tid;
    free(st);
    entry((uint8_t*)arg);
    return 0u;
}
#endif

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

TESS_RT_API int32_t tess_rt_thread_spawn(void (*entry)(uint8_t*), void* arg, void* out_handle) {
    uint64_t zero = 0u;
    if (!entry) {
        if (out_handle) memcpy(out_handle, &zero, sizeof(zero));
        return 1;
    }
    /* Ensure caller claims main tid before spawning any child thread. */
    (void)tess_rt_thread_current_id();
    tess_rt_thread_start_t* st = (tess_rt_thread_start_t*)malloc(sizeof(tess_rt_thread_start_t));
    if (!st) {
        if (out_handle) memcpy(out_handle, &zero, sizeof(zero));
        return 1;
    }
    st->entry = entry;
    st->arg = arg;
    st->tid = tess_rt_atomic_rmw_u64(&tess_rt_next_tid, 0u, 1u, 0u);
#if !defined(_WIN32)
    tess_rt_thread_handle_t* h = (tess_rt_thread_handle_t*)malloc(sizeof(tess_rt_thread_handle_t));
    if (!h) {
        free(st);
        if (out_handle) memcpy(out_handle, &zero, sizeof(zero));
        return 1;
    }
    pthread_attr_t attr;
    int has_attr = (pthread_attr_init(&attr) == 0);
    if (has_attr) {
        size_t cur_sz = 0u;
        const size_t min_stack = 8u * 1024u * 1024u;
        if (pthread_attr_getstacksize(&attr, &cur_sz) != 0 || cur_sz < min_stack) {
            (void)pthread_attr_setstacksize(&attr, min_stack);
        }
    }
    int create_rc = pthread_create(&h->thr, has_attr ? &attr : NULL, tess_rt_thread_trampoline, st);
    if (has_attr) pthread_attr_destroy(&attr);
    if (create_rc != 0) {
        free(h);
        free(st);
        if (out_handle) memcpy(out_handle, &zero, sizeof(zero));
        return 1;
    }
    uint64_t handle = (uint64_t)(uintptr_t)h;
    if (out_handle) memcpy(out_handle, &handle, sizeof(handle));
    return 0;
#else
    /* Reserve at least 8 MiB stack for worker threads without eagerly committing physical pages. */
    uintptr_t h = _beginthreadex(NULL, 8u * 1024u * 1024u, tess_rt_thread_trampoline, st, 0x00010000u, NULL);
    if (h == 0u) {
        free(st);
        if (out_handle) memcpy(out_handle, &zero, sizeof(zero));
        return 1;
    }
    uint64_t handle = (uint64_t)h;
    if (out_handle) memcpy(out_handle, &handle, sizeof(handle));
    return 0;
#endif
}

TESS_RT_API int32_t tess_rt_thread_join(uint64_t handle) {
    if (handle == 0u) return 1;
#if !defined(_WIN32)
    tess_rt_thread_handle_t* h = (tess_rt_thread_handle_t*)(uintptr_t)handle;
    int rc = pthread_join(h->thr, NULL);
    free(h);
    return rc == 0 ? 0 : 1;
#else
    HANDLE h = (HANDLE)(uintptr_t)handle;
    DWORD w = WaitForSingleObject(h, INFINITE);
    CloseHandle(h);
    return w == WAIT_OBJECT_0 ? 0 : 1;
#endif
}

TESS_RT_API int32_t tess_rt_thread_detach(uint64_t handle) {
    if (handle == 0u) return 1;
#if !defined(_WIN32)
    tess_rt_thread_handle_t* h = (tess_rt_thread_handle_t*)(uintptr_t)handle;
    int rc = pthread_detach(h->thr);
    free(h);
    return rc == 0 ? 0 : 1;
#else
    HANDLE h = (HANDLE)(uintptr_t)handle;
    return CloseHandle(h) ? 0 : 1;
#endif
}

TESS_RT_API void tess_rt_thread_yield(void) {
#if !defined(_WIN32)
    sched_yield();
#else
    SwitchToThread();
#endif
}

/* ---- Futex Wait / Wake ---- */

#if !defined(__linux__) && !defined(_WIN32)
typedef struct tess_futex_bucket {
    pthread_mutex_t mu;
    pthread_cond_t cv;
} tess_futex_bucket_t;

#define TESS_FUTEX_BUCKET_INIT { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER }
#define TESS_FUTEX_BUCKET_INIT4 TESS_FUTEX_BUCKET_INIT, TESS_FUTEX_BUCKET_INIT, TESS_FUTEX_BUCKET_INIT, TESS_FUTEX_BUCKET_INIT
#define TESS_FUTEX_BUCKET_INIT16 TESS_FUTEX_BUCKET_INIT4, TESS_FUTEX_BUCKET_INIT4, TESS_FUTEX_BUCKET_INIT4, TESS_FUTEX_BUCKET_INIT4
static tess_futex_bucket_t tess_futex_buckets[64] = {
    TESS_FUTEX_BUCKET_INIT16, TESS_FUTEX_BUCKET_INIT16,
    TESS_FUTEX_BUCKET_INIT16, TESS_FUTEX_BUCKET_INIT16
};
#undef TESS_FUTEX_BUCKET_INIT16
#undef TESS_FUTEX_BUCKET_INIT4
#undef TESS_FUTEX_BUCKET_INIT
#elif defined(_WIN32)
typedef struct tess_futex_bucket {
    SRWLOCK mu;
    CONDITION_VARIABLE cv;
} tess_futex_bucket_t;
static tess_futex_bucket_t tess_futex_buckets[64];
#endif

TESS_RT_API int32_t tess_rt_futex_wait(void* addr, uint32_t expected, int64_t timeout_ns) {
    if (!addr) return 0;
#if defined(__linux__)
    struct timespec ts;
    const struct timespec* ts_ptr = NULL;
    if (timeout_ns >= 0) {
        ts.tv_sec = (time_t)(timeout_ns / 1000000000LL);
        ts.tv_nsec = (long)(timeout_ns % 1000000000LL);
        ts_ptr = &ts;
    }
    long rc = syscall(SYS_futex, (uint32_t*)addr, FUTEX_WAIT_PRIVATE, expected, ts_ptr, NULL, 0);
    if (rc == -1 && errno == ETIMEDOUT) return 1;
    return 0;
#elif !defined(_WIN32)
    size_t idx = (((uintptr_t)addr >> 2) ^ ((uintptr_t)addr >> 10)) & 63u;
    tess_futex_bucket_t* b = &tess_futex_buckets[idx];
    pthread_mutex_lock(&b->mu);
    int rc = 0;
    if (tess_rt_atomic_load_u32(addr, 0u) == expected) {
        if (timeout_ns < 0) {
            rc = pthread_cond_wait(&b->cv, &b->mu);
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            int64_t ns = (int64_t)ts.tv_nsec + (timeout_ns % 1000000000LL);
            ts.tv_sec += (time_t)(timeout_ns / 1000000000LL) + (time_t)(ns / 1000000000LL);
            ts.tv_nsec = (long)(ns % 1000000000LL);
            rc = pthread_cond_timedwait(&b->cv, &b->mu, &ts);
        }
    }
    pthread_mutex_unlock(&b->mu);
    return rc == ETIMEDOUT ? 1 : 0;
#else
    size_t idx = (((uintptr_t)addr >> 2) ^ ((uintptr_t)addr >> 10)) & 63u;
    tess_futex_bucket_t* b = &tess_futex_buckets[idx];
    AcquireSRWLockExclusive(&b->mu);
    int timed_out = 0;
    if (tess_rt_atomic_load_u32(addr, 0u) == expected) {
        DWORD ms = INFINITE;
        if (timeout_ns >= 0) {
            int64_t m = (timeout_ns + 999999LL) / 1000000LL;
            ms = (m > (int64_t)0xFFFFFFFEu) ? 0xFFFFFFFEu : (DWORD)m;
        }
        if (!SleepConditionVariableSRW(&b->cv, &b->mu, ms, 0u)) {
            if (GetLastError() == ERROR_TIMEOUT) timed_out = 1;
        }
    }
    ReleaseSRWLockExclusive(&b->mu);
    return timed_out;
#endif
}

TESS_RT_API void tess_rt_futex_wake(void* addr, uint32_t count) {
    if (!addr || count == 0u) return;
#if defined(__linux__)
    int n = (count > (uint32_t)INT_MAX) ? INT_MAX : (int)count;
    (void)syscall(SYS_futex, (uint32_t*)addr, FUTEX_WAKE_PRIVATE, n, NULL, NULL, 0);
#elif !defined(_WIN32)
    size_t idx = (((uintptr_t)addr >> 2) ^ ((uintptr_t)addr >> 10)) & 63u;
    tess_futex_bucket_t* b = &tess_futex_buckets[idx];
    pthread_mutex_lock(&b->mu);
    if (count == 1u) pthread_cond_signal(&b->cv);
    else pthread_cond_broadcast(&b->cv);
    pthread_mutex_unlock(&b->mu);
#else
    size_t idx = (((uintptr_t)addr >> 2) ^ ((uintptr_t)addr >> 10)) & 63u;
    tess_futex_bucket_t* b = &tess_futex_buckets[idx];
    AcquireSRWLockExclusive(&b->mu);
    if (count == 1u) WakeConditionVariable(&b->cv);
    else WakeAllConditionVariable(&b->cv);
    ReleaseSRWLockExclusive(&b->mu);
#endif
}

/* ---- Readiness Polling & Non-blocking Pipes ---- */

typedef struct tess_rt_poll_event {
    uint64_t token;
    uint32_t events;
    uint32_t pad;
} tess_rt_poll_event_t;

#if defined(_WIN32)
#define TESS_WIN_FD_BASE 10000
#define TESS_WIN_MAX_PIPES 256
#define TESS_WIN_PIPE_CAP 65536u
#define TESS_WIN_MAX_POLLERS 64
#define TESS_WIN_MAX_POLL_ENTRIES 63

typedef struct tess_win_pipe {
    CRITICAL_SECTION cs;
    HANDLE read_ev;
    HANDLE write_ev;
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

static SRWLOCK tess_win_io_lock = SRWLOCK_INIT;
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

static HANDLE tess_win_fd_event(int32_t fd, uint32_t events) {
    int is_write = 0;
    tess_win_pipe_t* p = tess_win_pipe_lookup(fd, &is_write);
    if (!p) return NULL;
    if ((events & 1u) && !is_write) return p->read_ev;
    if ((events & 2u) && is_write) return p->write_ev;
    return is_write ? p->write_ev : p->read_ev;
}
#endif

TESS_RT_API int32_t tess_rt_poll_fd2(int32_t fd, uint32_t events, int32_t wake_fd, int64_t timeout_ms) {
#if !defined(_WIN32)
    struct pollfd pfds[2];
    nfds_t nfds = 0;
    int fd_idx = -1;
    int wake_idx = -1;
    if (fd >= 0) {
        fd_idx = (int)nfds;
        pfds[nfds].fd = fd;
        short ev = 0;
        if (events & 1u) ev |= POLLIN;
        if (events & 2u) ev |= POLLOUT;
        pfds[nfds].events = ev;
        pfds[nfds].revents = 0;
        nfds++;
    }
    if (wake_fd >= 0) {
        wake_idx = (int)nfds;
        pfds[nfds].fd = wake_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
    }
    int tms = -1;
    if (timeout_ms >= 0) {
        tms = (timeout_ms > (int64_t)INT_MAX) ? INT_MAX : (int)timeout_ms;
    }
    int rc = poll(pfds, nfds, tms);
    if (rc < 0) {
        if (errno == EINTR) return 0;
        return -1;
    }
    if (rc == 0) return 0;
    int32_t out = 0;
    if (fd_idx >= 0 && pfds[fd_idx].revents != 0) out |= 1;
    if (wake_idx >= 0 && pfds[wake_idx].revents != 0) out |= 2;
    return out;
#else
    HANDLE hs[2];
    int kinds[2];
    DWORD nh = 0;
    AcquireSRWLockShared(&tess_win_io_lock);
    if (fd >= 0) {
        HANDLE h = tess_win_fd_event(fd, events);
        if (h) { hs[nh] = h; kinds[nh] = 1; nh++; }
    }
    if (wake_fd >= 0) {
        HANDLE h = tess_win_fd_event(wake_fd, 1u);
        if (h) { hs[nh] = h; kinds[nh] = 2; nh++; }
    }
    ReleaseSRWLockShared(&tess_win_io_lock);
    DWORD ms = (timeout_ms < 0) ? INFINITE : ((timeout_ms > (int64_t)0xFFFFFFFEu) ? 0xFFFFFFFEu : (DWORD)timeout_ms);
    if (nh == 0) {
        if (timeout_ms > 0) Sleep(ms);
        return 0;
    }
    DWORD w = WaitForMultipleObjects(nh, hs, FALSE, ms);
    if (w == WAIT_TIMEOUT) return 0;
    if (w == WAIT_FAILED) return -1;
    int32_t out = 0;
    for (DWORD i = 0; i < nh; i++) {
        if (WaitForSingleObject(hs[i], 0) == WAIT_OBJECT_0) {
            out |= kinds[i];
        }
    }
    return out;
#endif
}

TESS_RT_API int32_t tess_rt_poll_create(void) {
#if defined(__linux__)
    return (int32_t)epoll_create1(EPOLL_CLOEXEC);
#elif defined(__APPLE__)
    return (int32_t)kqueue();
#else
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
#endif
}

TESS_RT_API void tess_rt_poll_destroy(int32_t pfd) {
#if !defined(_WIN32)
    if (pfd >= 0) close(pfd);
#else
    if (pfd < 0 || pfd >= TESS_WIN_MAX_POLLERS) return;
    AcquireSRWLockExclusive(&tess_win_io_lock);
    tess_win_pollers[pfd].in_use = 0;
    ReleaseSRWLockExclusive(&tess_win_io_lock);
#endif
}

TESS_RT_API int32_t tess_rt_poll_add(int32_t pfd, int32_t fd, uint32_t events, uint64_t token) {
#if defined(__linux__)
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.data.u64 = token;
    if (events & 1u) ev.events |= EPOLLIN;
    if (events & 2u) ev.events |= EPOLLOUT;
    if (epoll_ctl(pfd, EPOLL_CTL_ADD, fd, &ev) == 0) return 0;
    if (errno == EEXIST && epoll_ctl(pfd, EPOLL_CTL_MOD, fd, &ev) == 0) return 0;
    return 1;
#elif defined(__APPLE__)
    struct kevent kev[2];
    int n = 0;
    if (events & 1u) EV_SET(&kev[n++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, (void*)(uintptr_t)token);
    if (events & 2u) EV_SET(&kev[n++], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, (void*)(uintptr_t)token);
    return kevent(pfd, kev, n, NULL, 0, NULL) == 0 ? 0 : 1;
#else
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
#endif
}

TESS_RT_API int32_t tess_rt_poll_del(int32_t pfd, int32_t fd) {
#if defined(__linux__)
    return epoll_ctl(pfd, EPOLL_CTL_DEL, fd, NULL) == 0 ? 0 : 1;
#elif defined(__APPLE__)
    struct kevent kev[2];
    EV_SET(&kev[0], (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    EV_SET(&kev[1], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    (void)kevent(pfd, &kev[0], 1, NULL, 0, NULL);
    (void)kevent(pfd, &kev[1], 1, NULL, 0, NULL);
    return 0;
#else
    if (pfd < 0 || pfd >= TESS_WIN_MAX_POLLERS) return 1;
    AcquireSRWLockExclusive(&tess_win_io_lock);
    tess_win_poller_t* pol = &tess_win_pollers[pfd];
    if (!pol->in_use) { ReleaseSRWLockExclusive(&tess_win_io_lock); return 1; }
    for (int i = 0; i < TESS_WIN_MAX_POLL_ENTRIES; i++) {
        if (pol->entries[i].active && pol->entries[i].fd == fd) {
            pol->entries[i].active = 0;
        }
    }
    ReleaseSRWLockExclusive(&tess_win_io_lock);
    return 0;
#endif
}

TESS_RT_API int32_t tess_rt_poll_wait(int32_t pfd, void* out_events, uint32_t max_events, int64_t timeout_ms) {
#if defined(__linux__)
    if (!out_events || max_events == 0u) return 0;
    uint32_t cap = max_events > 64u ? 64u : max_events;
    struct epoll_event evs[64];
    int tms = -1;
    if (timeout_ms >= 0) tms = (timeout_ms > (int64_t)INT_MAX) ? INT_MAX : (int)timeout_ms;
    int n = epoll_wait(pfd, evs, (int)cap, tms);
    if (n < 0) return (errno == EINTR) ? 0 : -1;
    tess_rt_poll_event_t* out = (tess_rt_poll_event_t*)out_events;
    for (int i = 0; i < n; i++) {
        uint32_t mask = 0u;
        if (evs[i].events & EPOLLIN) mask |= 1u;
        if (evs[i].events & EPOLLOUT) mask |= 2u;
        if (evs[i].events & (EPOLLERR | EPOLLHUP)) mask |= 4u;
        out[i].token = evs[i].data.u64;
        out[i].events = mask;
        out[i].pad = 0u;
    }
    return n;
#elif defined(__APPLE__)
    if (!out_events || max_events == 0u) return 0;
    uint32_t cap = max_events > 64u ? 64u : max_events;
    struct kevent evs[64];
    struct timespec ts;
    const struct timespec* ts_ptr = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = (time_t)(timeout_ms / 1000LL);
        ts.tv_nsec = (long)((timeout_ms % 1000LL) * 1000000LL);
        ts_ptr = &ts;
    }
    int n = kevent(pfd, NULL, 0, evs, (int)cap, ts_ptr);
    if (n < 0) return (errno == EINTR) ? 0 : -1;
    tess_rt_poll_event_t* out = (tess_rt_poll_event_t*)out_events;
    for (int i = 0; i < n; i++) {
        uint32_t mask = 0u;
        if (evs[i].filter == EVFILT_READ) mask |= 1u;
        if (evs[i].filter == EVFILT_WRITE) mask |= 2u;
        if (evs[i].flags & (EV_EOF | EV_ERROR)) mask |= 4u;
        out[i].token = (uint64_t)(uintptr_t)evs[i].udata;
        out[i].events = mask;
        out[i].pad = 0u;
    }
    return n;
#else
    if (!out_events || max_events == 0u) return 0;
    if (pfd < 0 || pfd >= TESS_WIN_MAX_POLLERS) return -1;
    HANDLE hs[TESS_WIN_MAX_POLL_ENTRIES];
    tess_win_poll_entry_t snap[TESS_WIN_MAX_POLL_ENTRIES];
    DWORD nh = 0;
    AcquireSRWLockShared(&tess_win_io_lock);
    tess_win_poller_t* pol = &tess_win_pollers[pfd];
    if (!pol->in_use) { ReleaseSRWLockShared(&tess_win_io_lock); return -1; }
    for (int i = 0; i < TESS_WIN_MAX_POLL_ENTRIES; i++) {
        if (!pol->entries[i].active) continue;
        HANDLE h = tess_win_fd_event(pol->entries[i].fd, pol->entries[i].events);
        if (h) {
            hs[nh] = h;
            snap[nh] = pol->entries[i];
            nh++;
        }
    }
    ReleaseSRWLockShared(&tess_win_io_lock);
    DWORD ms = (timeout_ms < 0) ? INFINITE : ((timeout_ms > (int64_t)0xFFFFFFFEu) ? 0xFFFFFFFEu : (DWORD)timeout_ms);
    if (nh == 0) {
        if (timeout_ms > 0) Sleep(ms);
        return 0;
    }
    DWORD w = WaitForMultipleObjects(nh, hs, FALSE, ms);
    if (w == WAIT_TIMEOUT) return 0;
    if (w == WAIT_FAILED) return -1;
    tess_rt_poll_event_t* out = (tess_rt_poll_event_t*)out_events;
    int32_t count = 0;
    for (DWORD i = 0; i < nh && (uint32_t)count < max_events; i++) {
        if (WaitForSingleObject(hs[i], 0) == WAIT_OBJECT_0) {
            out[count].token = snap[i].token;
            out[count].events = snap[i].events;
            out[count].pad = 0u;
            count++;
        }
    }
    return count;
#endif
}

TESS_RT_API int32_t tess_rt_pipe_create(void* out_fds) {
#if !defined(_WIN32)
    int fds[2] = { -1, -1 };
    if (pipe(fds) != 0) return 1;
    for (int i = 0; i < 2; i++) {
        int fl = fcntl(fds[i], F_GETFL, 0);
        if (fl >= 0) (void)fcntl(fds[i], F_SETFL, fl | O_NONBLOCK);
        int fdfl = fcntl(fds[i], F_GETFD, 0);
        if (fdfl >= 0) (void)fcntl(fds[i], F_SETFD, fdfl | FD_CLOEXEC);
    }
    int32_t res[2] = { (int32_t)fds[0], (int32_t)fds[1] };
    if (out_fds) memcpy(out_fds, res, sizeof(res));
    return 0;
#else
    AcquireSRWLockExclusive(&tess_win_io_lock);
    int32_t slot = -1;
    for (int32_t i = 0; i < TESS_WIN_MAX_PIPES; i++) {
        if (!tess_win_pipes[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        ReleaseSRWLockExclusive(&tess_win_io_lock);
        return 1;
    }
    uint8_t* buf = (uint8_t*)malloc(TESS_WIN_PIPE_CAP);
    HANDLE rev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wev = CreateEventA(NULL, TRUE, TRUE, NULL);
    if (!buf || !rev || !wev) {
        free(buf);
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
#endif
}

TESS_RT_API int32_t tess_rt_fd_read(int32_t fd, uint8_t* dst, size_t len, void* out_count) {
    size_t zero = 0u;
#if !defined(_WIN32)
    if (fd < 0) {
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        return 1;
    }
    ssize_t n;
    do {
        n = read(fd, dst, len);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 2;
        return 1;
    }
    size_t cnt = (size_t)n;
    if (out_count) memcpy(out_count, &cnt, sizeof(cnt));
    return 0;
#else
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
#endif
}

TESS_RT_API int32_t tess_rt_fd_write(int32_t fd, const uint8_t* src, size_t len, void* out_count) {
    size_t zero = 0u;
#if !defined(_WIN32)
    if (fd < 0) {
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        return 1;
    }
    ssize_t n;
    do {
        n = write(fd, src, len);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        if (out_count) memcpy(out_count, &zero, sizeof(zero));
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 2;
        return 1;
    }
    size_t cnt = (size_t)n;
    if (out_count) memcpy(out_count, &cnt, sizeof(cnt));
    return 0;
#else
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
#endif
}

TESS_RT_API void tess_rt_fd_close(int32_t fd) {
#if !defined(_WIN32)
    if (fd >= 0) close(fd);
#else
    int is_write = 0;
    AcquireSRWLockExclusive(&tess_win_io_lock);
    tess_win_pipe_t* p = tess_win_pipe_lookup(fd, &is_write);
    if (!p) {
        ReleaseSRWLockExclusive(&tess_win_io_lock);
        return;
    }
    EnterCriticalSection(&p->cs);
    if (is_write) {
        p->writer_open = 0;
        SetEvent(p->read_ev);
    } else {
        p->reader_open = 0;
        SetEvent(p->write_ev);
    }
    int destroy = (!p->reader_open && !p->writer_open);
    LeaveCriticalSection(&p->cs);
    if (destroy) {
        DeleteCriticalSection(&p->cs);
        CloseHandle(p->read_ev);
        CloseHandle(p->write_ev);
        free(p->buf);
        p->buf = NULL;
        p->in_use = 0;
    }
    ReleaseSRWLockExclusive(&tess_win_io_lock);
#endif
}

/* =========================================================================
 * OS CSPRNG, Non-blocking Sockets, DNS & System Root Certificates
 * ========================================================================= */

#if !defined(_WIN32)
static int32_t tess_rt_net_map_errno(int err) {
    switch (err) {
        case 0: return 0;
        case EAGAIN:
#if defined(EWOULDBLOCK) && (EWOULDBLOCK != EAGAIN)
        case EWOULDBLOCK:
#endif
        case EINPROGRESS: return 1;
        case ECONNREFUSED: return 2;
        case ECONNRESET:
        case EPIPE:
        case ECONNABORTED: return 3;
        case ETIMEDOUT: return 4;
        case EADDRINUSE: return 5;
        case EADDRNOTAVAIL: return 6;
        case ENETUNREACH:
        case EHOSTUNREACH: return 7;
        case EINVAL:
        case EAFNOSUPPORT: return 8;
        default: return -1;
    }
}

static socklen_t tess_rt_net_encode_sa(const void* raw_p, struct sockaddr_storage* ss) {
    if (!raw_p) return 0;
    const uint8_t* raw = (const uint8_t*)raw_p;
    uint8_t fam = raw[0];
    uint16_t port = (uint16_t)raw[2] | ((uint16_t)raw[3] << 8);
    memset(ss, 0, sizeof(*ss));
    if (fam == 4) {
        struct sockaddr_in* s4 = (struct sockaddr_in*)ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        memcpy(&s4->sin_addr, raw + 4, 4);
        return (socklen_t)sizeof(struct sockaddr_in);
    } else if (fam == 6) {
        struct sockaddr_in6* s6 = (struct sockaddr_in6*)ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        uint32_t scope_id = 0, flow = 0;
        memcpy(&scope_id, raw + 20, 4);
        memcpy(&flow, raw + 24, 4);
        s6->sin6_flowinfo = htonl(flow);
        memcpy(&s6->sin6_addr, raw + 4, 16);
        s6->sin6_scope_id = scope_id;
        return (socklen_t)sizeof(struct sockaddr_in6);
    }
    return 0;
}

static int32_t tess_rt_net_decode_sa(const struct sockaddr_storage* ss, socklen_t slen, void* raw_p) {
    if (!raw_p) return 0;
    uint8_t* raw = (uint8_t*)raw_p;
    memset(raw, 0, 28);
    if (slen < (socklen_t)sizeof(struct sockaddr_in)) return -1;
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in* s4 = (const struct sockaddr_in*)ss;
        uint16_t port = ntohs(s4->sin_port);
        raw[0] = 4;
        raw[2] = (uint8_t)(port & 0xFF);
        raw[3] = (uint8_t)(port >> 8);
        memcpy(raw + 4, &s4->sin_addr, 4);
        return 0;
    } else if (ss->ss_family == AF_INET6 && slen >= (socklen_t)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6* s6 = (const struct sockaddr_in6*)ss;
        uint16_t port = ntohs(s6->sin6_port);
        uint32_t scope_id = s6->sin6_scope_id;
        uint32_t flow = ntohl(s6->sin6_flowinfo);
        raw[0] = 6;
        raw[2] = (uint8_t)(port & 0xFF);
        raw[3] = (uint8_t)(port >> 8);
        memcpy(raw + 4, &s6->sin6_addr, 16);
        memcpy(raw + 20, &scope_id, 4);
        memcpy(raw + 24, &flow, 4);
        return 0;
    }
    return -1;
}

static void tess_rt_net_setup_fd(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int fdfl = fcntl(fd, F_GETFD, 0);
    if (fdfl >= 0) (void)fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
#if defined(__APPLE__) && defined(SO_NOSIGPIPE)
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

TESS_RT_API int32_t tess_rt_random_bytes(uint8_t* dst, size_t len) {
    if (len == 0) return 0;
    if (!dst) return -1;
#if defined(__APPLE__)
    arc4random_buf(dst, len);
    return 0;
#elif defined(__linux__) && defined(SYS_getrandom)
    size_t done = 0;
    while (done < len) {
        long r = syscall(SYS_getrandom, dst + done, len - done, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && errno == ENOSYS) break;
        if (r <= 0) return -1;
        done += (size_t)r;
    }
    if (done == len) return 0;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    while (done < len) {
        ssize_t r = read(fd, dst + done, len - done);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { close(fd); return -1; }
        done += (size_t)r;
    }
    close(fd);
    return 0;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t done = 0;
    while (done < len) {
        ssize_t r = read(fd, dst + done, len - done);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { close(fd); return -1; }
        done += (size_t)r;
    }
    close(fd);
    return 0;
#endif
}

TESS_RT_API int32_t tess_rt_net_socket(uint8_t family, uint8_t kind) {
    int dom = (family == 4) ? AF_INET : (family == 6 ? AF_INET6 : -1);
    int ty = (kind == 1) ? SOCK_STREAM : (kind == 2 ? SOCK_DGRAM : -1);
    if (dom < 0 || ty < 0) return -1;
    int fd = socket(dom, ty, 0);
    if (fd < 0) return -1;
    tess_rt_net_setup_fd(fd);
    return (int32_t)fd;
}

TESS_RT_API void tess_rt_net_close(int32_t fd) {
    if (fd >= 0) close(fd);
}

TESS_RT_API int32_t tess_rt_net_bind(int32_t fd, const void* addr) {
    if (fd < 0) return 8;
    struct sockaddr_storage ss;
    socklen_t slen = tess_rt_net_encode_sa(addr, &ss);
    if (slen == 0) return 8;
    return bind(fd, (const struct sockaddr*)&ss, slen) < 0 ? tess_rt_net_map_errno(errno) : 0;
}

TESS_RT_API int32_t tess_rt_net_listen(int32_t fd, int32_t backlog) {
    if (fd < 0) return 8;
    return listen(fd, backlog <= 0 ? 128 : backlog) < 0 ? tess_rt_net_map_errno(errno) : 0;
}

TESS_RT_API int32_t tess_rt_net_accept(int32_t fd, void* out_peer, void* out_fd) {
    if (out_fd) { int32_t neg = -1; memcpy(out_fd, &neg, 4); }
    if (fd < 0) return 8;
    struct sockaddr_storage ss;
    socklen_t slen;
    int cfd;
    do {
        slen = sizeof(ss);
        cfd = accept(fd, (struct sockaddr*)&ss, &slen);
    } while (cfd < 0 && errno == EINTR);
    if (cfd < 0) return tess_rt_net_map_errno(errno);
    tess_rt_net_setup_fd(cfd);
    if (out_peer) (void)tess_rt_net_decode_sa(&ss, slen, out_peer);
    if (out_fd) { int32_t v = (int32_t)cfd; memcpy(out_fd, &v, 4); }
    return 0;
}

TESS_RT_API int32_t tess_rt_net_connect(int32_t fd, const void* addr) {
    if (fd < 0) return 8;
    struct sockaddr_storage ss;
    socklen_t slen = tess_rt_net_encode_sa(addr, &ss);
    if (slen == 0) return 8;
    int r;
    do {
        r = connect(fd, (const struct sockaddr*)&ss, slen);
    } while (r < 0 && errno == EINTR);
    return r < 0 ? tess_rt_net_map_errno(errno) : 0;
}

TESS_RT_API int32_t tess_rt_net_connect_status(int32_t fd) {
    if (fd < 0) return 8;
    int err = 0;
    socklen_t elen = sizeof(err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0) return tess_rt_net_map_errno(errno);
    return tess_rt_net_map_errno(err);
}

TESS_RT_API int32_t tess_rt_net_send(int32_t fd, const uint8_t* src, size_t len, void* out_n) {
    if (out_n) { size_t z = 0; memcpy(out_n, &z, sizeof(z)); }
    if (fd < 0) return 8;
    if (len == 0) return 0;
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    ssize_t n;
    do {
        n = sendto(fd, src, len, flags, NULL, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return tess_rt_net_map_errno(errno);
    if (out_n) { size_t u = (size_t)n; memcpy(out_n, &u, sizeof(u)); }
    return 0;
}

TESS_RT_API int32_t tess_rt_net_recv(int32_t fd, uint8_t* dst, size_t len, void* out_n) {
    if (out_n) { size_t z = 0; memcpy(out_n, &z, sizeof(z)); }
    if (fd < 0) return 8;
    if (len == 0) return 0;
    ssize_t n;
    do {
        n = recvfrom(fd, dst, len, 0, NULL, NULL);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return tess_rt_net_map_errno(errno);
    if (out_n) { size_t u = (size_t)n; memcpy(out_n, &u, sizeof(u)); }
    return 0;
}

TESS_RT_API int32_t tess_rt_net_sendto(int32_t fd, const uint8_t* src, size_t len, const void* addr, void* out_n) {
    if (out_n) { size_t z = 0; memcpy(out_n, &z, sizeof(z)); }
    if (fd < 0) return 8;
    struct sockaddr_storage ss;
    socklen_t slen = tess_rt_net_encode_sa(addr, &ss);
    if (slen == 0) return 8;
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    ssize_t n;
    do {
        n = sendto(fd, src, len, flags, (const struct sockaddr*)&ss, slen);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return tess_rt_net_map_errno(errno);
    if (out_n) { size_t u = (size_t)n; memcpy(out_n, &u, sizeof(u)); }
    return 0;
}

TESS_RT_API int32_t tess_rt_net_recvfrom(int32_t fd, uint8_t* dst, size_t len, void* out_peer, void* out_n) {
    if (out_n) { size_t z = 0; memcpy(out_n, &z, sizeof(z)); }
    if (fd < 0) return 8;
    struct sockaddr_storage ss;
    socklen_t slen;
    ssize_t n;
    do {
        slen = sizeof(ss);
        n = recvfrom(fd, dst, len, 0, (struct sockaddr*)&ss, &slen);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return tess_rt_net_map_errno(errno);
    if (out_peer) (void)tess_rt_net_decode_sa(&ss, slen, out_peer);
    if (out_n) { size_t u = (size_t)n; memcpy(out_n, &u, sizeof(u)); }
    return 0;
}

TESS_RT_API int32_t tess_rt_net_shutdown(int32_t fd, uint8_t how) {
    if (fd < 0 || how > 2) return 8;
    return shutdown(fd, (int)how) < 0 ? tess_rt_net_map_errno(errno) : 0;
}

TESS_RT_API int32_t tess_rt_net_local_addr(int32_t fd, void* out_addr) {
    if (fd < 0 || !out_addr) return 8;
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    if (getsockname(fd, (struct sockaddr*)&ss, &slen) < 0) return tess_rt_net_map_errno(errno);
    return tess_rt_net_decode_sa(&ss, slen, out_addr);
}

TESS_RT_API int32_t tess_rt_net_peer_addr(int32_t fd, void* out_addr) {
    if (fd < 0 || !out_addr) return 8;
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    if (getpeername(fd, (struct sockaddr*)&ss, &slen) < 0) return tess_rt_net_map_errno(errno);
    return tess_rt_net_decode_sa(&ss, slen, out_addr);
}

TESS_RT_API int32_t tess_rt_net_set_opt(int32_t fd, uint32_t opt, int32_t val) {
    if (fd < 0) return 8;
    int lvl = 0, name = 0;
    switch (opt) {
        case 1: lvl = SOL_SOCKET; name = SO_REUSEADDR; break;
        case 2: lvl = IPPROTO_TCP; name = TCP_NODELAY; break;
        case 3: lvl = SOL_SOCKET; name = SO_KEEPALIVE; break;
        case 4: lvl = SOL_SOCKET; name = SO_BROADCAST; break;
        case 5: lvl = IPPROTO_IPV6; name = IPV6_V6ONLY; break;
        case 6: lvl = SOL_SOCKET; name = SO_RCVBUF; break;
        case 7: lvl = SOL_SOCKET; name = SO_SNDBUF; break;
        case 8: lvl = IPPROTO_IP; name = IP_TTL; break;
        default: return 8;
    }
    int v = (int)val;
    return setsockopt(fd, lvl, name, &v, sizeof(v)) < 0 ? tess_rt_net_map_errno(errno) : 0;
}

TESS_RT_API int32_t tess_rt_net_dns_resolve(const uint8_t* host_ptr, size_t host_len, void* out_addrs, uint32_t max_addrs, void* out_count) {
    if (out_count) { uint32_t z = 0; memcpy(out_count, &z, 4); }
    if (!host_ptr || host_len == 0 || host_len >= 512 || !out_addrs || max_addrs == 0) return 8;
    if (memchr(host_ptr, 0, host_len) != NULL) return 8;
    char chost[512];
    memcpy(chost, host_ptr, host_len);
    chost[host_len] = '\0';
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = NULL;
    if (getaddrinfo(chost, NULL, &hints, &res) != 0 || !res) return -1;
    uint32_t count = 0;
    for (struct addrinfo* cur = res; cur && count < max_addrs; cur = cur->ai_next) {
        if (!cur->ai_addr) continue;
        if (cur->ai_family == AF_INET || cur->ai_family == AF_INET6) {
            struct sockaddr_storage ss;
            memset(&ss, 0, sizeof(ss));
            if ((size_t)cur->ai_addrlen <= sizeof(ss)) {
                memcpy(&ss, cur->ai_addr, (size_t)cur->ai_addrlen);
                if (tess_rt_net_decode_sa(&ss, cur->ai_addrlen, ((uint8_t*)out_addrs) + (size_t)count * 28u) == 0) {
                    count++;
                }
            }
        }
    }
    freeaddrinfo(res);
    if (out_count) memcpy(out_count, &count, 4);
    return count > 0 ? 0 : -1;
}

TESS_RT_API int32_t tess_rt_tls_system_roots(uint8_t* dst, size_t dst_cap, void* out_len) {
    (void)dst; (void)dst_cap;
    if (out_len) { size_t z = 0; memcpy(out_len, &z, sizeof(z)); }
    return -2;
}
#else
/* Windows C11 fallback stubs (native backend uses pure-Tess `os_windows.tess` dynamic Winsock/BCrypt/Crypt32). */
TESS_RT_API int32_t tess_rt_random_bytes(uint8_t* dst, size_t len) {
    if (len == 0) return 0;
    if (!dst) return -1;
    HMODULE h = LoadLibraryA("bcrypt.dll");
    if (!h) return -1;
    typedef LONG (WINAPI *fn_t)(void*, uint8_t*, ULONG, ULONG);
    fn_t f = (fn_t)(void*)GetProcAddress(h, "BCryptGenRandom");
    int32_t rc = (f && f(NULL, dst, (ULONG)len, 2u) == 0) ? 0 : -1;
    FreeLibrary(h);
    return rc;
}
TESS_RT_API int32_t tess_rt_net_socket(uint8_t family, uint8_t kind) { (void)family; (void)kind; return -1; }
TESS_RT_API void tess_rt_net_close(int32_t fd) { (void)fd; }
TESS_RT_API int32_t tess_rt_net_bind(int32_t fd, const void* addr) { (void)fd; (void)addr; return -2; }
TESS_RT_API int32_t tess_rt_net_listen(int32_t fd, int32_t backlog) { (void)fd; (void)backlog; return -2; }
TESS_RT_API int32_t tess_rt_net_accept(int32_t fd, void* out_peer, void* out_fd) { (void)fd; (void)out_peer; (void)out_fd; return -2; }
TESS_RT_API int32_t tess_rt_net_connect(int32_t fd, const void* addr) { (void)fd; (void)addr; return -2; }
TESS_RT_API int32_t tess_rt_net_connect_status(int32_t fd) { (void)fd; return -2; }
TESS_RT_API int32_t tess_rt_net_send(int32_t fd, const uint8_t* src, size_t len, void* out_n) { (void)fd; (void)src; (void)len; (void)out_n; return -2; }
TESS_RT_API int32_t tess_rt_net_recv(int32_t fd, uint8_t* dst, size_t len, void* out_n) { (void)fd; (void)dst; (void)len; (void)out_n; return -2; }
TESS_RT_API int32_t tess_rt_net_sendto(int32_t fd, const uint8_t* src, size_t len, const void* addr, void* out_n) { (void)fd; (void)src; (void)len; (void)addr; (void)out_n; return -2; }
TESS_RT_API int32_t tess_rt_net_recvfrom(int32_t fd, uint8_t* dst, size_t len, void* out_peer, void* out_n) { (void)fd; (void)dst; (void)len; (void)out_peer; (void)out_n; return -2; }
TESS_RT_API int32_t tess_rt_net_shutdown(int32_t fd, uint8_t how) { (void)fd; (void)how; return -2; }
TESS_RT_API int32_t tess_rt_net_local_addr(int32_t fd, void* out_addr) { (void)fd; (void)out_addr; return -2; }
TESS_RT_API int32_t tess_rt_net_peer_addr(int32_t fd, void* out_addr) { (void)fd; (void)out_addr; return -2; }
TESS_RT_API int32_t tess_rt_net_set_opt(int32_t fd, uint32_t opt, int32_t val) { (void)fd; (void)opt; (void)val; return -2; }
TESS_RT_API int32_t tess_rt_net_dns_resolve(const uint8_t* host_ptr, size_t host_len, void* out_addrs, uint32_t max_addrs, void* out_count) { (void)host_ptr; (void)host_len; (void)out_addrs; (void)max_addrs; (void)out_count; return -2; }
TESS_RT_API int32_t tess_rt_tls_system_roots(uint8_t* dst, size_t dst_cap, void* out_len) { (void)dst; (void)dst_cap; (void)out_len; return -2; }
#endif

#ifdef TESS_RT_ENABLE_DL
TESS_RT_TLS char tess_rt_dl_last_err[512];
TESS_RT_TLS size_t tess_rt_dl_last_err_len = 0;

static void tess_rt_dl_set_err(const char* msg) {
    if (!msg) {
        tess_rt_dl_last_err[0] = '\0';
        tess_rt_dl_last_err_len = 0;
        return;
    }
    size_t n = strlen(msg);
    if (n >= sizeof(tess_rt_dl_last_err)) n = sizeof(tess_rt_dl_last_err) - 1u;
    memcpy(tess_rt_dl_last_err, msg, n);
    tess_rt_dl_last_err[n] = '\0';
    tess_rt_dl_last_err_len = n;
}

#if defined(_WIN32)
static void tess_rt_dl_set_win_err(void) {
    DWORD err = GetLastError();
    if (err == 0) {
        tess_rt_dl_set_err("unknown dynamic library error");
        return;
    }
    DWORD n = FormatMessageA(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL,
        err,
        0,
        tess_rt_dl_last_err,
        (DWORD)(sizeof(tess_rt_dl_last_err) - 1u),
        NULL);
    while (n > 0 && (tess_rt_dl_last_err[n - 1] == '\r' || tess_rt_dl_last_err[n - 1] == '\n')) {
        n--;
    }
    tess_rt_dl_last_err[n] = '\0';
    tess_rt_dl_last_err_len = (size_t)n;
}
#endif

static int tess_rt_dl_copy_cstr(const uint8_t* ptr, size_t len, char* dst, size_t cap) {
    if (!ptr || len == 0u || len >= cap) return 0;
    for (size_t i = 0; i < len; i++) {
        if (ptr[i] == 0u) return 0;
    }
    memcpy(dst, ptr, len);
    dst[len] = '\0';
    return 1;
}

TESS_RT_API void* tess_rt_dl_open(const uint8_t* path_ptr, size_t path_len) {
    char cpath[4096];
    if (!tess_rt_dl_copy_cstr(path_ptr, path_len, cpath, sizeof(cpath))) {
        tess_rt_dl_set_err("invalid dynamic library path");
        return NULL;
    }
    tess_rt_dl_set_err(NULL);
#if !defined(_WIN32)
    (void)dlerror();
    void* h = dlopen(cpath, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        const char* e = dlerror();
        tess_rt_dl_set_err(e ? e : "dlopen failed");
    }
    return h;
#else
    HMODULE h = LoadLibraryA(cpath);
    if (!h) {
        tess_rt_dl_set_win_err();
    }
    return (void*)h;
#endif
}

TESS_RT_API void* tess_rt_dl_sym(void* handle, const uint8_t* sym_ptr, size_t sym_len) {
    if (!handle) {
        tess_rt_dl_set_err("null dynamic library handle");
        return NULL;
    }
    char csym[1024];
    if (!tess_rt_dl_copy_cstr(sym_ptr, sym_len, csym, sizeof(csym))) {
        tess_rt_dl_set_err("invalid dynamic symbol name");
        return NULL;
    }
    tess_rt_dl_set_err(NULL);
#if !defined(_WIN32)
    (void)dlerror();
    void* p = dlsym(handle, csym);
    const char* e = dlerror();
    if (e) {
        tess_rt_dl_set_err(e);
        return NULL;
    }
    return p;
#else
    FARPROC p = GetProcAddress((HMODULE)handle, csym);
    if (!p) {
        tess_rt_dl_set_win_err();
    }
    return (void*)(uintptr_t)p;
#endif
}

TESS_RT_API int32_t tess_rt_dl_close(void* handle) {
    if (!handle) return 0;
    tess_rt_dl_set_err(NULL);
#if !defined(_WIN32)
    (void)dlerror();
    int rc = dlclose(handle);
    if (rc != 0) {
        const char* e = dlerror();
        tess_rt_dl_set_err(e ? e : "dlclose failed");
        return -1;
    }
    return 0;
#else
    if (!FreeLibrary((HMODULE)handle)) {
        tess_rt_dl_set_win_err();
        return -1;
    }
    return 0;
#endif
}

TESS_RT_API int32_t tess_rt_dl_error(uint8_t* dst_ptr, size_t dst_len, void* out_len) {
    size_t n = tess_rt_dl_last_err_len;
    size_t copy_n = n < dst_len ? n : dst_len;
    if (dst_ptr && copy_n > 0u) {
        memcpy(dst_ptr, tess_rt_dl_last_err, copy_n);
    }
    if (out_len) memcpy(out_len, &copy_n, sizeof(copy_n));
    return 0;
}
#endif /* TESS_RT_ENABLE_DL */
#endif /* !TESS_RT_NO_LIBC */

/* Compile-time ABI checks for out-of-process debugger (`tess debug`) struct layouts. */
_Static_assert(offsetof(tess_dbg_runtime_t, magic) == 0u, "tess_dbg_runtime_t.magic");
_Static_assert(offsetof(tess_dbg_runtime_t, abi_version) == 4u, "tess_dbg_runtime_t.abi_version");
_Static_assert(offsetof(tess_dbg_runtime_t, cont_list_head) == 8u, "tess_dbg_runtime_t.cont_list_head");
_Static_assert(offsetof(tess_dbg_runtime_t, trace_header) == 16u, "tess_dbg_runtime_t.trace_header");
_Static_assert(offsetof(tess_dbg_runtime_t, dbg_meta) == 24u, "tess_dbg_runtime_t.dbg_meta");
_Static_assert(offsetof(tess_dbg_runtime_t, ev_provider_fn) == 32u, "tess_dbg_runtime_t.ev_provider_fn");
_Static_assert(offsetof(tess_dbg_runtime_t, ev_count) == 40u, "tess_dbg_runtime_t.ev_count");
_Static_assert(offsetof(tess_dbg_runtime_t, next_cont_id) == 48u, "tess_dbg_runtime_t.next_cont_id");

#if defined(TESS_RT_ENABLE_FIBERS) && !defined(_WIN32)
#if defined(__x86_64__)
_Static_assert(sizeof(tess_ctx_t) == 64u, "x86_64 tess_ctx_t size");
_Static_assert(offsetof(tess_cont_t, caller_ctx) == 64u, "x86_64 tess_cont_t.caller_ctx");
_Static_assert(offsetof(tess_cont_t, stack_base) == 72u, "x86_64 tess_cont_t.stack_base");
_Static_assert(offsetof(tess_cont_t, ev_heads) == 80u, "x86_64 tess_cont_t.ev_heads");
_Static_assert(offsetof(tess_cont_t, ev_count) == 88u, "x86_64 tess_cont_t.ev_count");
_Static_assert(offsetof(tess_cont_t, entry_fn) == 96u, "x86_64 tess_cont_t.entry_fn");
_Static_assert(offsetof(tess_cont_t, state) == 104u, "x86_64 tess_cont_t.state");
_Static_assert(offsetof(tess_cont_t, outcome) == 108u, "x86_64 tess_cont_t.outcome");
_Static_assert(offsetof(tess_cont_t, suspend_tag) == 112u, "x86_64 tess_cont_t.suspend_tag");
_Static_assert(offsetof(tess_cont_t, parent_cont) == 928u, "x86_64 tess_cont_t.parent_cont");
_Static_assert(offsetof(tess_cont_t, dbg_prev) == 936u, "x86_64 tess_cont_t.dbg_prev");
_Static_assert(offsetof(tess_cont_t, dbg_next) == 944u, "x86_64 tess_cont_t.dbg_next");
_Static_assert(offsetof(tess_cont_t, dbg_id) == 952u, "x86_64 tess_cont_t.dbg_id");
#elif defined(__aarch64__)
_Static_assert(sizeof(tess_ctx_t) == 168u, "aarch64 tess_ctx_t size");
_Static_assert(offsetof(tess_cont_t, caller_ctx) == 168u, "aarch64 tess_cont_t.caller_ctx");
_Static_assert(offsetof(tess_cont_t, stack_base) == 176u, "aarch64 tess_cont_t.stack_base");
_Static_assert(offsetof(tess_cont_t, ev_heads) == 184u, "aarch64 tess_cont_t.ev_heads");
_Static_assert(offsetof(tess_cont_t, ev_count) == 192u, "aarch64 tess_cont_t.ev_count");
_Static_assert(offsetof(tess_cont_t, entry_fn) == 200u, "aarch64 tess_cont_t.entry_fn");
_Static_assert(offsetof(tess_cont_t, state) == 208u, "aarch64 tess_cont_t.state");
_Static_assert(offsetof(tess_cont_t, outcome) == 212u, "aarch64 tess_cont_t.outcome");
_Static_assert(offsetof(tess_cont_t, suspend_tag) == 216u, "aarch64 tess_cont_t.suspend_tag");
_Static_assert(offsetof(tess_cont_t, parent_cont) == 1040u, "aarch64 tess_cont_t.parent_cont");
_Static_assert(offsetof(tess_cont_t, dbg_prev) == 1048u, "aarch64 tess_cont_t.dbg_prev");
_Static_assert(offsetof(tess_cont_t, dbg_next) == 1056u, "aarch64 tess_cont_t.dbg_next");
_Static_assert(offsetof(tess_cont_t, dbg_id) == 1064u, "aarch64 tess_cont_t.dbg_id");
#endif
#endif

/* =========================================================================
 * Native Debugger Process-Control Primitives (`tess debug`)
 * Unified direct-syscall Linux ptrace backend (works in both libc & --libc=none)
 * ========================================================================= */

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))

#if defined(__x86_64__)
#define TESS_DBG_SYS_read       0
#define TESS_DBG_SYS_close      3
#define TESS_DBG_SYS_pread64    17
#define TESS_DBG_SYS_fork       57
#define TESS_DBG_SYS_execve     59
#define TESS_DBG_SYS_exit       60
#define TESS_DBG_SYS_wait4      61
#define TESS_DBG_SYS_kill       62
#define TESS_DBG_SYS_ptrace     101
#define TESS_DBG_SYS_openat     257
static inline int64_t tess_dbg_sys4(int64_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4) {
    int64_t r;
    register int64_t r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
#elif defined(__aarch64__)
#define TESS_DBG_SYS_openat     56
#define TESS_DBG_SYS_close      57
#define TESS_DBG_SYS_read       63
#define TESS_DBG_SYS_pread64    67
#define TESS_DBG_SYS_exit       93
#define TESS_DBG_SYS_ptrace     117
#define TESS_DBG_SYS_kill       129
#define TESS_DBG_SYS_clone      220
#define TESS_DBG_SYS_execve     221
#define TESS_DBG_SYS_wait4      260
static inline int64_t tess_dbg_sys4(int64_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4) {
    register int64_t x8 __asm__("x8") = n;
    register int64_t x0 __asm__("x0") = a1;
    register int64_t x1 __asm__("x1") = a2;
    register int64_t x2 __asm__("x2") = a3;
    register int64_t x3 __asm__("x3") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
#endif

#define TESS_PTRACE_TRACEME    0
#define TESS_PTRACE_PEEKDATA   2
#define TESS_PTRACE_POKEDATA   5
#define TESS_PTRACE_CONT       7
#define TESS_PTRACE_KILL       8
#define TESS_PTRACE_SINGLESTEP 9
#define TESS_PTRACE_GETREGSET  0x4204
#define TESS_PTRACE_SETREGSET  0x4205
#define TESS_NT_PRSTATUS       1
#define TESS_AT_FDCWD          (-100)

typedef struct tess_dbg_iovec {
    void* iov_base;
    size_t iov_len;
} tess_dbg_iovec_t;

static void tess_dbg_fmt_proc_path(char* out, size_t cap, int64_t pid, const char* suffix) {
    size_t p = 0u;
    const char* pfx = "/proc/";
    while (*pfx && p + 1u < cap) out[p++] = *pfx++;
    char digs[24];
    size_t dn = 0u;
    uint64_t v = (pid < 0) ? 0u : (uint64_t)pid;
    if (v == 0u) digs[dn++] = '0';
    else while (v > 0u && dn < sizeof(digs)) { digs[dn++] = (char)('0' + (v % 10u)); v /= 10u; }
    while (dn > 0u && p + 1u < cap) out[p++] = digs[--dn];
    while (*suffix && p + 1u < cap) out[p++] = *suffix++;
    out[p] = '\0';
}

TESS_RT_API int64_t tess_rt_dbg_spawn(const uint8_t* exe_ptr, size_t exe_len, const uint8_t* packed_args, size_t packed_len) {
    if (!exe_ptr || exe_len == 0u || exe_len >= 4096u) return -1;
    char exe_c[4096];
    memcpy(exe_c, exe_ptr, exe_len);
    exe_c[exe_len] = '\0';

    char* argv_buf[128];
    char arg_storage[16384];
    size_t argc = 0u;
    argv_buf[argc++] = exe_c;
    if (packed_args && packed_len > 0u && packed_len < sizeof(arg_storage)) {
        memcpy(arg_storage, packed_args, packed_len);
        arg_storage[packed_len] = '\0';
        size_t pos = 0u;
        while (pos < packed_len && argc + 1u < 128u) {
            argv_buf[argc++] = arg_storage + pos;
            while (pos < packed_len && arg_storage[pos] != '\0') ++pos;
            ++pos;
        }
    }
    argv_buf[argc] = NULL;

    char* empty_env[1] = { NULL };
    char** envp = empty_env;
#if !defined(TESS_RT_NO_LIBC)
    extern char** environ;
    if (environ) envp = environ;
#endif

#if defined(__x86_64__)
    int64_t pid = tess_dbg_sys4(TESS_DBG_SYS_fork, 0, 0, 0, 0);
#else
    int64_t pid = tess_dbg_sys4(TESS_DBG_SYS_clone, 17 /* SIGCHLD */, 0, 0, 0);
#endif
    if (pid < 0) return -1;
    if (pid == 0) {
        (void)tess_dbg_sys4(TESS_DBG_SYS_ptrace, TESS_PTRACE_TRACEME, 0, 0, 0);
        (void)tess_dbg_sys4(TESS_DBG_SYS_execve, (int64_t)(uintptr_t)exe_c, (int64_t)(uintptr_t)argv_buf, (int64_t)(uintptr_t)envp, 0);
        (void)tess_dbg_sys4(TESS_DBG_SYS_exit, 127, 0, 0, 0);
        for (;;) {}
    }

    int32_t wstatus = 0;
    int64_t wr = 0;
    do {
        wr = tess_dbg_sys4(TESS_DBG_SYS_wait4, pid, (int64_t)(uintptr_t)&wstatus, 0, 0);
    } while (wr == -4 /* EINTR */);
    if (wr < 0) return -1;
    if ((wstatus & 0x7F) != 0x7F) return -1; /* child failed before execve stop */
    return pid;
}

TESS_RT_API int32_t tess_rt_dbg_wait(int64_t pid, uint32_t* out_kind, uint32_t* out_code) {
    int32_t wstatus = 0;
    int64_t wr = 0;
    do {
        wr = tess_dbg_sys4(TESS_DBG_SYS_wait4, pid, (int64_t)(uintptr_t)&wstatus, 0, 0);
    } while (wr == -4 /* EINTR */);
    if (wr < 0) return -1;
    uint32_t kind = 0u;
    uint32_t code = 0u;
    int low7 = wstatus & 0x7F;
    if (low7 == 0) {
        kind = 1u; /* exited */
        code = (uint32_t)((wstatus >> 8) & 0xFF);
    } else if (low7 == 0x7F) {
        kind = 2u; /* stopped by signal */
        code = (uint32_t)((wstatus >> 8) & 0xFF);
    } else {
        kind = 3u; /* killed by signal */
        code = (uint32_t)low7;
    }
    if (out_kind) *out_kind = kind;
    if (out_code) *out_code = code;
    return 0;
}

TESS_RT_API int32_t tess_rt_dbg_cont(int64_t pid, int32_t sig) {
    int64_t r = tess_dbg_sys4(TESS_DBG_SYS_ptrace, TESS_PTRACE_CONT, pid, 0, (int64_t)sig);
    return (r < 0) ? -1 : 0;
}

TESS_RT_API int32_t tess_rt_dbg_step(int64_t pid) {
    int64_t r = tess_dbg_sys4(TESS_DBG_SYS_ptrace, TESS_PTRACE_SINGLESTEP, pid, 0, 0);
    return (r < 0) ? -1 : 0;
}

TESS_RT_API int32_t tess_rt_dbg_kill(int64_t pid) {
    (void)tess_dbg_sys4(TESS_DBG_SYS_ptrace, TESS_PTRACE_KILL, pid, 0, 0);
    (void)tess_dbg_sys4(TESS_DBG_SYS_kill, pid, 9, 0, 0);
    int32_t ws = 0;
    (void)tess_dbg_sys4(TESS_DBG_SYS_wait4, pid, (int64_t)(uintptr_t)&ws, 0, 0);
    return 0;
}

TESS_RT_API int32_t tess_rt_dbg_get_regs(int64_t pid, uint64_t* out_regs, uint32_t max_regs) {
    if (!out_regs) return -1;
#if defined(__x86_64__)
    if (max_regs < 18u) return -1;
    uint64_t raw[27];
    memset(raw, 0, sizeof(raw));
    tess_dbg_iovec_t iov = { raw, sizeof(raw) };
    int64_t r = tess_dbg_sys4(TESS_DBG_SYS_ptrace, TESS_PTRACE_GETREGSET, pid, TESS_NT_PRSTATUS, (int64_t)(uintptr_t)&iov);
    if (r < 0) return -1;
    /* Linux x86_64 user_regs_struct layout: r15(0), r14(1), r13(2), r12(3), rbp(4), rbx(5), r11(6),
     * r10(7), r9(8), r8(9), rax(10), rcx(11), rdx(12), rsi(13), rdi(14), orig_rax(15), rip(16), cs(17),
     * eflags(18), rsp(19). Normalize to [rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8..r15, rip, rflags]. */
    out_regs[0] = raw[10];  /* rax */
    out_regs[1] = raw[5];   /* rbx */
    out_regs[2] = raw[11];  /* rcx */
    out_regs[3] = raw[12];  /* rdx */
    out_regs[4] = raw[13];  /* rsi */
    out_regs[5] = raw[14];  /* rdi */
    out_regs[6] = raw[4];   /* rbp */
    out_regs[7] = raw[19];  /* rsp */
    out_regs[8] = raw[9];   /* r8 */
    out_regs[9] = raw[8];   /* r9 */
    out_regs[10] = raw[7];  /* r10 */
    out_regs[11] = raw[6];  /* r11 */
    out_regs[12] = raw[3];  /* r12 */
    out_regs[13] = raw[2];  /* r13 */
    out_regs[14] = raw[1];  /* r14 */
    out_regs[15] = raw[0];  /* r15 */
    out_regs[16] = raw[16]; /* rip */
    out_regs[17] = raw[18]; /* rflags */
    return 18;
#elif defined(__aarch64__)
    if (max_regs < 34u) return -1;
    uint64_t raw[34];
    memset(raw, 0, sizeof(raw));
    tess_dbg_iovec_t iov = { raw, sizeof(raw) };
    int64_t r = tess_dbg_sys4(TESS_DBG_SYS_ptrace, TESS_PTRACE_GETREGSET, pid, TESS_NT_PRSTATUS, (int64_t)(uintptr_t)&iov);
    if (r < 0) return -1;
    memcpy(out_regs, raw, 34u * sizeof(uint64_t));
    return 34;
#endif
}

TESS_RT_API int32_t tess_rt_dbg_set_regs(int64_t pid, const uint64_t* regs, uint32_t count) {
    if (!regs) return -1;
#if defined(__x86_64__)
    if (count < 18u) return -1;
    uint64_t raw[27];
    memset(raw, 0, sizeof(raw));
    tess_dbg_iovec_t iov = { raw, sizeof(raw) };
    if (tess_dbg_sys4(TESS_DBG_SYS_ptrace, TESS_PTRACE_GETREGSET, pid, TESS_NT_PRSTATUS, (int64_t)(uintptr_t)&iov) < 0) return -1;
    raw[10] = regs[0];  /* rax */
    raw[5]  = regs[1];  /* rbx */
    raw[11] = regs[2];  /* rcx */
    raw[12] = regs[3];  /* rdx */
    raw[13] = regs[4];  /* rsi */
    raw[14] = regs[5];  /* rdi */
    raw[4]  = regs[6];  /* rbp */
    raw[19] = regs[7];  /* rsp */
    raw[9]  = regs[8];  /* r8 */
    raw[8]  = regs[9];  /* r9 */
    raw[7]  = regs[10]; /* r10 */
    raw[6]  = regs[11]; /* r11 */
    raw[3]  = regs[12]; /* r12 */
    raw[2]  = regs[13]; /* r13 */
    raw[1]  = regs[14]; /* r14 */
    raw[0]  = regs[15]; /* r15 */
    raw[16] = regs[16]; /* rip */
    raw[18] = regs[17]; /* rflags */
    return (tess_dbg_sys4(TESS_DBG_SYS_ptrace, TESS_PTRACE_SETREGSET, pid, TESS_NT_PRSTATUS, (int64_t)(uintptr_t)&iov) < 0) ? -1 : 0;
#elif defined(__aarch64__)
    if (count < 34u) return -1;
    uint64_t raw[34];
    memcpy(raw, regs, 34u * sizeof(uint64_t));
    tess_dbg_iovec_t iov = { raw, sizeof(raw) };
    return (tess_dbg_sys4(TESS_DBG_SYS_ptrace, TESS_PTRACE_SETREGSET, pid, TESS_NT_PRSTATUS, (int64_t)(uintptr_t)&iov) < 0) ? -1 : 0;
#endif
}

TESS_RT_API int64_t tess_rt_dbg_read_mem(int64_t pid, uint64_t addr, uint8_t* dst, size_t len) {
    if (!dst || len == 0u) return 0;
    char pbuf[64];
    tess_dbg_fmt_proc_path(pbuf, sizeof(pbuf), pid, "/mem");
    int64_t fd = tess_dbg_sys4(TESS_DBG_SYS_openat, TESS_AT_FDCWD, (int64_t)(uintptr_t)pbuf, 0 /* O_RDONLY */, 0);
    if (fd >= 0) {
        int64_t got = tess_dbg_sys4(TESS_DBG_SYS_pread64, fd, (int64_t)(uintptr_t)dst, (int64_t)len, (int64_t)addr);
        (void)tess_dbg_sys4(TESS_DBG_SYS_close, fd, 0, 0, 0);
        if (got >= 0) return got;
    }
    /* Fallback to word-by-word PTRACE_PEEKDATA. */
    size_t done = 0u;
    while (done < len) {
        uint64_t aligned = (addr + done) & ~(uint64_t)7u;
        size_t boff = (size_t)((addr + done) - aligned);
        uint64_t word = 0u;
        int64_t r = tess_dbg_sys4(TESS_DBG_SYS_ptrace, TESS_PTRACE_PEEKDATA, pid, (int64_t)aligned, (int64_t)(uintptr_t)&word);
        if (r < 0) return (done > 0u) ? (int64_t)done : -1;
        size_t avail = 8u - boff;
        size_t take = (len - done < avail) ? (len - done) : avail;
        memcpy(dst + done, ((const uint8_t*)&word) + boff, take);
        done += take;
    }
    return (int64_t)done;
}

TESS_RT_API int64_t tess_rt_dbg_write_mem(int64_t pid, uint64_t addr, const uint8_t* src, size_t len) {
    if (!src || len == 0u) return 0;
    size_t done = 0u;
    while (done < len) {
        uint64_t aligned = (addr + done) & ~(uint64_t)7u;
        size_t boff = (size_t)((addr + done) - aligned);
        size_t avail = 8u - boff;
        size_t take = (len - done < avail) ? (len - done) : avail;
        uint64_t word = 0u;
        if (boff != 0u || take != 8u) {
            if (tess_dbg_sys4(TESS_DBG_SYS_ptrace, TESS_PTRACE_PEEKDATA, pid, (int64_t)aligned, (int64_t)(uintptr_t)&word) < 0) {
                return (done > 0u) ? (int64_t)done : -1;
            }
        }
        memcpy(((uint8_t*)&word) + boff, src + done, take);
        if (tess_dbg_sys4(TESS_DBG_SYS_ptrace, TESS_PTRACE_POKEDATA, pid, (int64_t)aligned, (int64_t)word) < 0) {
            return (done > 0u) ? (int64_t)done : -1;
        }
        done += take;
    }
    return (int64_t)done;
}

TESS_RT_API int32_t tess_rt_dbg_proc_base(int64_t pid, uint64_t* out_base) {
    if (!out_base) return -1;
    char pbuf[64];
    tess_dbg_fmt_proc_path(pbuf, sizeof(pbuf), pid, "/maps");
    int64_t fd = tess_dbg_sys4(TESS_DBG_SYS_openat, TESS_AT_FDCWD, (int64_t)(uintptr_t)pbuf, 0, 0);
    if (fd < 0) return -1;
    char buf[256];
    int64_t n = tess_dbg_sys4(TESS_DBG_SYS_read, fd, (int64_t)(uintptr_t)buf, (int64_t)(sizeof(buf) - 1u), 0);
    (void)tess_dbg_sys4(TESS_DBG_SYS_close, fd, 0, 0, 0);
    if (n <= 0) return -1;
    uint64_t v = 0u;
    for (int64_t i = 0; i < n; ++i) {
        char c = buf[i];
        if (c == '-') { *out_base = v; return 0; }
        if (c >= '0' && c <= '9') v = (v << 4) | (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (v << 4) | (uint64_t)(10 + c - 'a');
        else if (c >= 'A' && c <= 'F') v = (v << 4) | (uint64_t)(10 + c - 'A');
        else break;
    }
    return -1;
}

#else

TESS_RT_API int64_t tess_rt_dbg_spawn(const uint8_t* exe_ptr, size_t exe_len, const uint8_t* packed_args, size_t packed_len) {
    (void)exe_ptr; (void)exe_len; (void)packed_args; (void)packed_len; return -1;
}
TESS_RT_API int32_t tess_rt_dbg_wait(int64_t pid, uint32_t* out_kind, uint32_t* out_code) {
    (void)pid; (void)out_kind; (void)out_code; return -1;
}
TESS_RT_API int32_t tess_rt_dbg_cont(int64_t pid, int32_t sig) { (void)pid; (void)sig; return -1; }
TESS_RT_API int32_t tess_rt_dbg_step(int64_t pid) { (void)pid; return -1; }
TESS_RT_API int32_t tess_rt_dbg_kill(int64_t pid) { (void)pid; return -1; }
TESS_RT_API int32_t tess_rt_dbg_get_regs(int64_t pid, uint64_t* out_regs, uint32_t max_regs) {
    (void)pid; (void)out_regs; (void)max_regs; return -1;
}
TESS_RT_API int32_t tess_rt_dbg_set_regs(int64_t pid, const uint64_t* regs, uint32_t count) {
    (void)pid; (void)regs; (void)count; return -1;
}
TESS_RT_API int64_t tess_rt_dbg_read_mem(int64_t pid, uint64_t addr, uint8_t* dst, size_t len) {
    (void)pid; (void)addr; (void)dst; (void)len; return -1;
}
TESS_RT_API int64_t tess_rt_dbg_write_mem(int64_t pid, uint64_t addr, const uint8_t* src, size_t len) {
    (void)pid; (void)addr; (void)src; (void)len; return -1;
}
TESS_RT_API int32_t tess_rt_dbg_proc_base(int64_t pid, uint64_t* out_base) {
    (void)pid; (void)out_base; return -1;
}

#endif
