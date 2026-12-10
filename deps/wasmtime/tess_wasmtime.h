#ifndef TESS_WASMTIME_H
#define TESS_WASMTIME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct TessRuntime TessRuntime;

typedef enum TessValKind {
    TESS_VAL_I32 = 0,
    TESS_VAL_I64 = 1,
    TESS_VAL_F32 = 2,
    TESS_VAL_F64 = 3,
} TessValKind;

typedef union TessValPayload {
    int32_t i32;
    int64_t i64;
    float f32;
    double f64;
} TessValPayload;

typedef struct TessVal {
    uint8_t kind;
    TessValPayload of;
} TessVal;

typedef struct TessBytes {
    uint8_t *ptr;
    size_t len;
} TessBytes;

typedef enum TessExportStatus {
    TESS_EXPORT_OK = 0,
    TESS_EXPORT_MISSING = 1,
    TESS_EXPORT_WRONG_KIND = 2,
    TESS_EXPORT_RUNTIME_ERROR = 3,
    TESS_EXPORT_UNSUPPORTED_VAL_KIND = 4,
} TessExportStatus;

typedef enum TessCallStatus {
    TESS_CALL_OK = 0,
    TESS_CALL_TRAP = 1,
    TESS_CALL_EXCEPTION = 2,
    TESS_CALL_RUNTIME_ERROR = 3,
    TESS_CALL_MISSING_EXPORT = 4,
    TESS_CALL_EXPORT_NOT_FUNC = 5,
    TESS_CALL_UNSUPPORTED_VAL_KIND = 6,
} TessCallStatus;

typedef bool (*TessHostCallback)(
    void *env,
    void *caller,
    const TessVal *args,
    size_t nargs,
    TessVal *results,
    size_t nresults,
    uint8_t *err_buf,
    size_t err_cap,
    size_t *err_len
);

void tess_wt_bytes_free(TessBytes bytes);
void tess_wt_vals_free(TessVal *ptr, size_t len);

TessRuntime *tess_wt_runtime_new(TessBytes *err_out);
void tess_wt_runtime_free(TessRuntime *rt);

bool tess_wt_memory_new(
    TessRuntime *rt,
    uint32_t min_pages,
    bool has_max,
    uint32_t max_pages,
    uint32_t *out_mem_id,
    TessBytes *err_out
);

bool tess_wt_register_memory(
    TessRuntime *rt,
    const uint8_t *mod_ptr,
    size_t mod_len,
    const uint8_t *sym_ptr,
    size_t sym_len,
    uint32_t mem_id,
    TessBytes *err_out
);

uint8_t tess_wt_memory_data(
    TessRuntime *rt,
    uint32_t mem_id,
    uint8_t **out_ptr,
    size_t *out_len
);

bool tess_wt_memory_grow(
    TessRuntime *rt,
    uint32_t mem_id,
    uint64_t delta_pages,
    uint64_t *out_prev_pages,
    TessBytes *err_out
);

bool tess_wt_register_func(
    TessRuntime *rt,
    const uint8_t *mod_ptr,
    size_t mod_len,
    const uint8_t *sym_ptr,
    size_t sym_len,
    const uint8_t *param_kinds_ptr,
    size_t nparams,
    const uint8_t *result_kinds_ptr,
    size_t nresults,
    TessHostCallback callback,
    void *env,
    TessBytes *err_out
);

bool tess_wt_linker_new(
    TessRuntime *rt,
    uint32_t *out_linker_id,
    TessBytes *err_out
);

void tess_wt_linker_free(TessRuntime *rt, uint32_t linker_id);

bool tess_wt_linker_register_memory(
    TessRuntime *rt,
    uint32_t linker_id,
    const uint8_t *mod_ptr,
    size_t mod_len,
    const uint8_t *sym_ptr,
    size_t sym_len,
    uint32_t mem_id,
    TessBytes *err_out
);

bool tess_wt_linker_register_func(
    TessRuntime *rt,
    uint32_t linker_id,
    const uint8_t *mod_ptr,
    size_t mod_len,
    const uint8_t *sym_ptr,
    size_t sym_len,
    const uint8_t *param_kinds_ptr,
    size_t nparams,
    const uint8_t *result_kinds_ptr,
    size_t nresults,
    TessHostCallback callback,
    void *env,
    TessBytes *err_out
);

bool tess_wt_linker_instantiate(
    TessRuntime *rt,
    uint32_t linker_id,
    uint32_t mod_id,
    uint32_t *out_inst_id,
    bool *out_is_trap,
    TessBytes *err_out
);

bool tess_wt_compile(
    TessRuntime *rt,
    const uint8_t *wasm_ptr,
    size_t wasm_len,
    uint32_t *out_mod_id,
    TessBytes *err_out
);

bool tess_wt_instantiate(
    TessRuntime *rt,
    uint32_t mod_id,
    uint32_t *out_inst_id,
    bool *out_is_trap,
    TessBytes *err_out
);

void tess_wt_instance_drop(TessRuntime *rt, uint32_t inst_id);

uint8_t tess_wt_instance_memory(
    TessRuntime *rt,
    uint32_t inst_id,
    const uint8_t *name_ptr,
    size_t name_len,
    uint8_t **out_ptr,
    size_t *out_len
);

uint8_t tess_wt_instance_global_get(
    TessRuntime *rt,
    uint32_t inst_id,
    const uint8_t *name_ptr,
    size_t name_len,
    TessVal *out_val
);

uint8_t tess_wt_instance_global_set(
    TessRuntime *rt,
    uint32_t inst_id,
    const uint8_t *name_ptr,
    size_t name_len,
    TessVal val,
    TessBytes *err_out
);

uint8_t tess_wt_instance_tag(
    TessRuntime *rt,
    uint32_t inst_id,
    const uint8_t *name_ptr,
    size_t name_len,
    uint32_t *out_tag_id
);

bool tess_wt_tag_eq(const TessRuntime *rt, uint32_t a, uint32_t b);

uint8_t tess_wt_instance_call(
    TessRuntime *rt,
    uint32_t inst_id,
    const uint8_t *name_ptr,
    size_t name_len,
    const TessVal *args_ptr,
    size_t nargs,
    TessVal *results_ptr,
    size_t nresults,
    TessBytes *out_msg,
    uint32_t *out_exn_tag,
    TessVal **out_exn_fields,
    size_t *out_exn_nfields
);

uint8_t tess_wt_caller_memory(
    void *caller_ptr,
    const uint8_t *name_ptr,
    size_t name_len,
    uint8_t **out_ptr,
    size_t *out_len
);

uint8_t tess_wt_caller_ensure_memory(
    void *caller_ptr,
    const uint8_t *name_ptr,
    size_t name_len,
    size_t min_bytes,
    uint8_t **out_ptr,
    size_t *out_len,
    TessBytes *err_out
);

uint8_t tess_wt_caller_global_get(
    void *caller_ptr,
    const uint8_t *name_ptr,
    size_t name_len,
    TessVal *out_val
);

uint8_t tess_wt_caller_memory_data(
    void *caller_ptr,
    uint32_t mem_id,
    uint8_t **out_ptr,
    size_t *out_len
);

bool tess_wt_caller_memory_grow(
    void *caller_ptr,
    uint32_t mem_id,
    uint64_t delta_pages,
    uint64_t *out_prev_pages,
    TessBytes *err_out
);

uint8_t tess_wt_caller_instance_memory(
    void *caller_ptr,
    uint32_t inst_id,
    const uint8_t *name_ptr,
    size_t name_len,
    uint8_t **out_ptr,
    size_t *out_len
);

uint8_t tess_wt_caller_instance_tag(
    void *caller_ptr,
    uint32_t inst_id,
    const uint8_t *name_ptr,
    size_t name_len,
    uint32_t *out_tag_id
);

bool tess_wt_caller_tag_eq(void *caller_ptr, uint32_t a, uint32_t b);

uint8_t tess_wt_caller_instance_call(
    void *caller_ptr,
    uint32_t inst_id,
    const uint8_t *name_ptr,
    size_t name_len,
    const TessVal *args_ptr,
    size_t nargs,
    TessVal *results_ptr,
    size_t nresults,
    TessBytes *out_msg,
    uint32_t *out_exn_tag,
    TessVal **out_exn_fields,
    size_t *out_exn_nfields
);

bool tess_wt_validate(
    const uint8_t *wasm_ptr,
    size_t wasm_len,
    TessBytes *err_out
);

bool tess_wt_print_wat(
    const uint8_t *wasm_ptr,
    size_t wasm_len,
    TessBytes *out_wat,
    TessBytes *err_out
);

bool tess_wt_parse_wat(
    const uint8_t *wat_ptr,
    size_t wat_len,
    TessBytes *out_wasm,
    TessBytes *err_out
);

bool tess_wt_module_inspect(
    TessRuntime *rt,
    uint32_t mod_id,
    TessBytes *out_info
);

#ifdef __cplusplus
}
#endif

#endif /* TESS_WASMTIME_H */
