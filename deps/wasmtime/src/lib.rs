//! Minimal C-ABI static library wrapping Wasmtime v51 with `stack-switching`
//! (WasmFX), multi-memory, standardized Wasm EH (`exnref`), GC/function-references,
//! and SIMD128 enabled for the Tess driver and end-to-end test suite

use std::ffi::c_void;
use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::slice;

use wasmtime::{
    AsContextMut, Caller, Config, Engine, Error, Extern, FuncType, Instance, Linker, Memory,
    MemoryType, Module, RootScope, Store, Tag, Trap, Val, ValType,
};

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TessValKind {
    I32 = 0,
    I64 = 1,
    F32 = 2,
    F64 = 3,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union TessValPayload {
    pub i32: i32,
    pub i64: i64,
    pub f32: f32,
    pub f64: f64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct TessVal {
    pub kind: TessValKind,
    pub of: TessValPayload,
}

impl TessVal {
    fn to_wasmtime(self) -> Val {
        unsafe {
            match self.kind {
                TessValKind::I32 => Val::I32(self.of.i32),
                TessValKind::I64 => Val::I64(self.of.i64),
                TessValKind::F32 => Val::F32(self.of.f32.to_bits()),
                TessValKind::F64 => Val::F64(self.of.f64.to_bits()),
            }
        }
    }

    fn from_wasmtime(v: &Val) -> Option<Self> {
        match *v {
            Val::I32(x) => Some(Self {
                kind: TessValKind::I32,
                of: TessValPayload { i32: x },
            }),
            Val::I64(x) => Some(Self {
                kind: TessValKind::I64,
                of: TessValPayload { i64: x },
            }),
            Val::F32(bits) => Some(Self {
                kind: TessValKind::F32,
                of: TessValPayload {
                    f32: f32::from_bits(bits),
                },
            }),
            Val::F64(bits) => Some(Self {
                kind: TessValKind::F64,
                of: TessValPayload {
                    f64: f64::from_bits(bits),
                },
            }),
            _ => None,
        }
    }
}

impl TessValKind {
    fn to_val_type(self) -> ValType {
        match self {
            TessValKind::I32 => ValType::I32,
            TessValKind::I64 => ValType::I64,
            TessValKind::F32 => ValType::F32,
            TessValKind::F64 => ValType::F64,
        }
    }
}

#[repr(C)]
pub struct TessBytes {
    pub ptr: *mut u8,
    pub len: usize,
}

impl TessBytes {
    fn empty() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
        }
    }

    fn from_string(s: String) -> Self {
        Self::from_vec(s.into_bytes())
    }

    fn from_vec(v: Vec<u8>) -> Self {
        let boxed: Box<[u8]> = v.into_boxed_slice();
        let len = boxed.len();
        if len == 0 {
            return Self::empty();
        }
        let ptr = Box::into_raw(boxed) as *mut u8;
        Self { ptr, len }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TessExportStatus {
    Ok = 0,
    MissingExport = 1,
    WrongKind = 2,
    RuntimeError = 3,
    UnsupportedValKind = 4,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TessCallStatus {
    Ok = 0,
    Trap = 1,
    Exception = 2,
    RuntimeError = 3,
    MissingExport = 4,
    ExportNotFunc = 5,
    UnsupportedValKind = 6,
}

#[derive(Debug)]
struct HostTrap(String);

impl fmt::Display for HostTrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostTrap {}

struct SendPtr(*mut c_void);
unsafe impl Send for SendPtr {}
unsafe impl Sync for SendPtr {}

impl SendPtr {
    fn get(&self) -> *mut c_void {
        self.0
    }
}

pub type TessHostCallback = unsafe extern "C" fn(
    env: *mut c_void,
    caller: *mut c_void,
    args: *const TessVal,
    nargs: usize,
    results: *mut TessVal,
    nresults: usize,
    err_buf: *mut u8,
    err_cap: usize,
    err_len: *mut usize,
) -> bool;

struct StoreData {
    instances: Vec<Option<Instance>>,
    tags: Vec<Tag>,
    memories: Vec<Memory>,
}

pub struct TessRuntime {
    engine: Engine,
    store: Store<StoreData>,
    linker: Linker<StoreData>,
    linkers: Vec<Option<Linker<StoreData>>>,
    modules: Vec<Module>,
}

unsafe fn slice_from_raw<'a, T>(ptr: *const T, len: usize) -> &'a [T] {
    if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(ptr, len) }
    }
}

unsafe fn slice_from_raw_mut<'a, T>(ptr: *mut T, len: usize) -> &'a mut [T] {
    if len == 0 {
        &mut []
    } else {
        unsafe { slice::from_raw_parts_mut(ptr, len) }
    }
}

unsafe fn str_from_raw<'a>(ptr: *const u8, len: usize) -> &'a str {
    let bytes = unsafe { slice_from_raw(ptr, len) };
    std::str::from_utf8(bytes).unwrap_or("")
}

unsafe fn write_err(err_out: *mut TessBytes, msg: String) {
    if !err_out.is_null() {
        unsafe {
            *err_out = TessBytes::from_string(msg);
        }
    }
}

fn vals_into_raw(vals: Vec<TessVal>) -> (*mut TessVal, usize) {
    let boxed: Box<[TessVal]> = vals.into_boxed_slice();
    let len = boxed.len();
    if len == 0 {
        return (ptr::null_mut(), 0);
    }
    let ptr = Box::into_raw(boxed) as *mut TessVal;
    (ptr, len)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_bytes_free(bytes: TessBytes) {
    if !bytes.ptr.is_null() && bytes.len > 0 {
        unsafe {
            let _ = Box::from_raw(ptr::slice_from_raw_parts_mut(bytes.ptr, bytes.len));
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_vals_free(ptr: *mut TessVal, len: usize) {
    if !ptr.is_null() && len > 0 {
        unsafe {
            let _ = Box::from_raw(ptr::slice_from_raw_parts_mut(ptr, len));
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_runtime_new(err_out: *mut TessBytes) -> *mut TessRuntime {
    let mut config = Config::new();
    config.wasm_multi_memory(true);
    config.wasm_exceptions(true);
    config.wasm_function_references(true);
    config.wasm_gc(true);
    config.wasm_stack_switching(true);
    config.wasm_simd(true);

    let engine = match Engine::new(&config) {
        Ok(e) => e,
        Err(_) => {
            // Wasmtime currently restricts WasmFX stack switching to x86_64 Linux/macOS;
            // fall back cleanly on aarch64 and Windows so non-WasmFX Wasm32 runs work.
            config.wasm_stack_switching(false);
            match Engine::new(&config) {
                Ok(e) => e,
                Err(err) => {
                    unsafe { write_err(err_out, format!("{err:#}")) };
                    return ptr::null_mut();
                }
            }
        }
    };
    let store = Store::new(
        &engine,
        StoreData {
            instances: Vec::new(),
            tags: Vec::new(),
            memories: Vec::new(),
        },
    );
    let mut linker = Linker::new(&engine);
    linker.allow_shadowing(true);

    Box::into_raw(Box::new(TessRuntime {
        engine,
        store,
        linker,
        linkers: Vec::new(),
        modules: Vec::new(),
    }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_memory_new(
    rt: *mut TessRuntime,
    min_pages: u32,
    has_max: bool,
    max_pages: u32,
    out_mem_id: *mut u32,
    err_out: *mut TessBytes,
) -> bool {
    let rt = unsafe { &mut *rt };
    let mem_ty = match MemoryType::new(min_pages, if has_max { Some(max_pages) } else { None }) {
        Ok(ty) => ty,
        Err(err) => {
            unsafe { write_err(err_out, format!("{err:#}")) };
            return false;
        }
    };
    match Memory::new(&mut rt.store, mem_ty) {
        Ok(mem) => {
            let mems = &mut rt.store.data_mut().memories;
            let id = mems.len() as u32;
            mems.push(mem);
            if !out_mem_id.is_null() {
                unsafe { *out_mem_id = id };
            }
            true
        }
        Err(err) => {
            unsafe { write_err(err_out, format!("{err:#}")) };
            false
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_register_memory(
    rt: *mut TessRuntime,
    mod_ptr: *const u8,
    mod_len: usize,
    sym_ptr: *const u8,
    sym_len: usize,
    mem_id: u32,
    err_out: *mut TessBytes,
) -> bool {
    let rt = unsafe { &mut *rt };
    let mod_name = unsafe { str_from_raw(mod_ptr, mod_len) };
    let sym_name = unsafe { str_from_raw(sym_ptr, sym_len) };
    let Some(mem) = rt.store.data().memories.get(mem_id as usize).copied() else {
        unsafe { write_err(err_out, format!("invalid host memory handle {mem_id}")) };
        return false;
    };
    if let Err(err) = rt.linker.define(&rt.store, mod_name, sym_name, mem) {
        unsafe { write_err(err_out, format!("{err:#}")) };
        return false;
    }
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_memory_data(
    rt: *mut TessRuntime,
    mem_id: u32,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> TessExportStatus {
    let rt = unsafe { &mut *rt };
    let Some(mem) = rt.store.data().memories.get(mem_id as usize).copied() else {
        return TessExportStatus::MissingExport;
    };
    let data = mem.data_mut(&mut rt.store);
    unsafe {
        if !out_ptr.is_null() {
            *out_ptr = data.as_mut_ptr();
        }
        if !out_len.is_null() {
            *out_len = data.len();
        }
    }
    TessExportStatus::Ok
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_memory_grow(
    rt: *mut TessRuntime,
    mem_id: u32,
    delta_pages: u64,
    out_prev_pages: *mut u64,
    err_out: *mut TessBytes,
) -> bool {
    let rt = unsafe { &mut *rt };
    let Some(mem) = rt.store.data().memories.get(mem_id as usize).copied() else {
        unsafe { write_err(err_out, format!("invalid host memory handle {mem_id}")) };
        return false;
    };
    match mem.grow(&mut rt.store, delta_pages) {
        Ok(prev) => {
            if !out_prev_pages.is_null() {
                unsafe { *out_prev_pages = prev };
            }
            true
        }
        Err(err) => {
            unsafe { write_err(err_out, format!("{err:#}")) };
            false
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_runtime_free(rt: *mut TessRuntime) {
    if !rt.is_null() {
        unsafe {
            let _ = Box::from_raw(rt);
        }
    }
}

unsafe fn register_func_on_linker(
    engine: &Engine,
    linker: &mut Linker<StoreData>,
    mod_ptr: *const u8,
    mod_len: usize,
    sym_ptr: *const u8,
    sym_len: usize,
    param_kinds_ptr: *const TessValKind,
    nparams: usize,
    result_kinds_ptr: *const TessValKind,
    nresults: usize,
    callback: TessHostCallback,
    env: *mut c_void,
    err_out: *mut TessBytes,
) -> bool {
    let mod_name = unsafe { str_from_raw(mod_ptr, mod_len) };
    let sym_name = unsafe { str_from_raw(sym_ptr, sym_len) };
    let param_kinds = unsafe { slice_from_raw(param_kinds_ptr, nparams) };
    let result_kinds = unsafe { slice_from_raw(result_kinds_ptr, nresults) };

    let ty = FuncType::new(
        engine,
        param_kinds.iter().map(|k| k.to_val_type()),
        result_kinds.iter().map(|k| k.to_val_type()),
    );
    let env_send = SendPtr(env);

    let res = linker.func_new(
        mod_name,
        sym_name,
        ty,
        move |mut caller: Caller<'_, StoreData>, params: &[Val], results: &mut [Val]| {
            let mut arg_buf = Vec::with_capacity(params.len());
            for p in params {
                match TessVal::from_wasmtime(p) {
                    Some(tv) => arg_buf.push(tv),
                    None => {
                        return Err(Error::new(HostTrap(
                            "unsupported host callback arg type".to_string(),
                        )));
                    }
                }
            }
            let mut res_buf = vec![
                TessVal {
                    kind: TessValKind::I32,
                    of: TessValPayload { i32: 0 },
                };
                results.len()
            ];
            let mut err_buf = [0u8; 512];
            let mut err_len: usize = 0;

            let caller_ptr: *mut c_void = (&mut caller as *mut Caller<'_, StoreData>).cast();
            let ok = unsafe {
                callback(
                    env_send.get(),
                    caller_ptr,
                    arg_buf.as_ptr(),
                    arg_buf.len(),
                    res_buf.as_mut_ptr(),
                    res_buf.len(),
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                    &mut err_len,
                )
            };
            if !ok {
                let n = err_len.min(err_buf.len());
                let msg = String::from_utf8_lossy(&err_buf[..n]).into_owned();
                return Err(Error::new(HostTrap(msg)));
            }
            for (dst, src) in results.iter_mut().zip(res_buf.iter()) {
                *dst = src.to_wasmtime();
            }
            Ok(())
        },
    );

    match res {
        Ok(_) => true,
        Err(err) => {
            unsafe { write_err(err_out, format!("{err:#}")) };
            false
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_register_func(
    rt: *mut TessRuntime,
    mod_ptr: *const u8,
    mod_len: usize,
    sym_ptr: *const u8,
    sym_len: usize,
    param_kinds_ptr: *const TessValKind,
    nparams: usize,
    result_kinds_ptr: *const TessValKind,
    nresults: usize,
    callback: TessHostCallback,
    env: *mut c_void,
    err_out: *mut TessBytes,
) -> bool {
    let rt = unsafe { &mut *rt };
    unsafe {
        register_func_on_linker(
            &rt.engine,
            &mut rt.linker,
            mod_ptr,
            mod_len,
            sym_ptr,
            sym_len,
            param_kinds_ptr,
            nparams,
            result_kinds_ptr,
            nresults,
            callback,
            env,
            err_out,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_linker_new(
    rt: *mut TessRuntime,
    out_linker_id: *mut u32,
    _err_out: *mut TessBytes,
) -> bool {
    let rt = unsafe { &mut *rt };
    let mut linker = Linker::new(&rt.engine);
    linker.allow_shadowing(true);
    let id = rt.linkers.len() as u32;
    rt.linkers.push(Some(linker));
    if !out_linker_id.is_null() {
        unsafe { *out_linker_id = id };
    }
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_linker_free(rt: *mut TessRuntime, linker_id: u32) {
    let rt = unsafe { &mut *rt };
    if let Some(slot) = rt.linkers.get_mut(linker_id as usize) {
        *slot = None;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_linker_register_memory(
    rt: *mut TessRuntime,
    linker_id: u32,
    mod_ptr: *const u8,
    mod_len: usize,
    sym_ptr: *const u8,
    sym_len: usize,
    mem_id: u32,
    err_out: *mut TessBytes,
) -> bool {
    let rt = unsafe { &mut *rt };
    let mod_name = unsafe { str_from_raw(mod_ptr, mod_len) };
    let sym_name = unsafe { str_from_raw(sym_ptr, sym_len) };
    let Some(mem) = rt.store.data().memories.get(mem_id as usize).copied() else {
        unsafe { write_err(err_out, format!("invalid host memory handle {mem_id}")) };
        return false;
    };
    let Some(Some(linker)) = rt.linkers.get_mut(linker_id as usize) else {
        unsafe { write_err(err_out, format!("invalid linker handle {linker_id}")) };
        return false;
    };
    if let Err(err) = linker.define(&rt.store, mod_name, sym_name, mem) {
        unsafe { write_err(err_out, format!("{err:#}")) };
        return false;
    }
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_linker_register_func(
    rt: *mut TessRuntime,
    linker_id: u32,
    mod_ptr: *const u8,
    mod_len: usize,
    sym_ptr: *const u8,
    sym_len: usize,
    param_kinds_ptr: *const TessValKind,
    nparams: usize,
    result_kinds_ptr: *const TessValKind,
    nresults: usize,
    callback: TessHostCallback,
    env: *mut c_void,
    err_out: *mut TessBytes,
) -> bool {
    let rt = unsafe { &mut *rt };
    let Some(Some(linker)) = rt.linkers.get_mut(linker_id as usize) else {
        unsafe { write_err(err_out, format!("invalid linker handle {linker_id}")) };
        return false;
    };
    unsafe {
        register_func_on_linker(
            &rt.engine,
            linker,
            mod_ptr,
            mod_len,
            sym_ptr,
            sym_len,
            param_kinds_ptr,
            nparams,
            result_kinds_ptr,
            nresults,
            callback,
            env,
            err_out,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_linker_instantiate(
    rt: *mut TessRuntime,
    linker_id: u32,
    mod_id: u32,
    out_inst_id: *mut u32,
    out_is_trap: *mut bool,
    err_out: *mut TessBytes,
) -> bool {
    let rt = unsafe { &mut *rt };
    let Some(module) = rt.modules.get(mod_id as usize) else {
        unsafe {
            if !out_is_trap.is_null() {
                *out_is_trap = false;
            }
            write_err(err_out, "invalid module handle".to_string());
        }
        return false;
    };
    let Some(Some(linker)) = rt.linkers.get(linker_id as usize) else {
        unsafe {
            if !out_is_trap.is_null() {
                *out_is_trap = false;
            }
            write_err(err_out, format!("invalid linker handle {linker_id}"));
        }
        return false;
    };
    match linker.instantiate(&mut rt.store, module) {
        Ok(inst) => {
            let insts = &mut rt.store.data_mut().instances;
            let id = insts.len() as u32;
            insts.push(Some(inst));
            unsafe { *out_inst_id = id };
            true
        }
        Err(err) => {
            let is_trap = err.is::<Trap>() || err.is::<HostTrap>();
            unsafe {
                if !out_is_trap.is_null() {
                    *out_is_trap = is_trap;
                }
                write_err(err_out, format!("{err:#}"));
            }
            false
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_compile(
    rt: *mut TessRuntime,
    wasm_ptr: *const u8,
    wasm_len: usize,
    out_mod_id: *mut u32,
    err_out: *mut TessBytes,
) -> bool {
    let rt = unsafe { &mut *rt };
    let wasm = unsafe { slice_from_raw(wasm_ptr, wasm_len) };
    match Module::new(&rt.engine, wasm) {
        Ok(m) => {
            let id = rt.modules.len() as u32;
            rt.modules.push(m);
            unsafe { *out_mod_id = id };
            true
        }
        Err(err) => {
            unsafe { write_err(err_out, format!("{err:#}")) };
            false
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_instantiate(
    rt: *mut TessRuntime,
    mod_id: u32,
    out_inst_id: *mut u32,
    out_is_trap: *mut bool,
    err_out: *mut TessBytes,
) -> bool {
    let rt = unsafe { &mut *rt };
    let module = match rt.modules.get(mod_id as usize) {
        Some(m) => m,
        None => {
            unsafe {
                if !out_is_trap.is_null() {
                    *out_is_trap = false;
                }
                write_err(err_out, "invalid module handle".to_string());
            }
            return false;
        }
    };
    match rt.linker.instantiate(&mut rt.store, module) {
        Ok(inst) => {
            let insts = &mut rt.store.data_mut().instances;
            let id = insts.len() as u32;
            insts.push(Some(inst));
            unsafe { *out_inst_id = id };
            true
        }
        Err(err) => {
            let is_trap = err.is::<Trap>() || err.is::<HostTrap>();
            unsafe {
                if !out_is_trap.is_null() {
                    *out_is_trap = is_trap;
                }
                write_err(err_out, format!("{err:#}"));
            }
            false
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_instance_drop(rt: *mut TessRuntime, inst_id: u32) {
    let rt = unsafe { &mut *rt };
    if let Some(slot) = rt.store.data_mut().instances.get_mut(inst_id as usize) {
        *slot = None;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_instance_memory(
    rt: *mut TessRuntime,
    inst_id: u32,
    name_ptr: *const u8,
    name_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> u8 {
    let rt = unsafe { &mut *rt };
    let name = unsafe { str_from_raw(name_ptr, name_len) };
    let Some(inst) = rt.store.data().instances.get(inst_id as usize).copied().flatten() else {
        return TessExportStatus::MissingExport as u8;
    };
    let Some(ext) = inst.get_export(&mut rt.store, name) else {
        return TessExportStatus::MissingExport as u8;
    };
    let Extern::Memory(mem) = ext else {
        return TessExportStatus::WrongKind as u8;
    };
    let data = mem.data_mut(&mut rt.store);
    unsafe {
        *out_ptr = data.as_mut_ptr();
        *out_len = data.len();
    }
    TessExportStatus::Ok as u8
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_instance_global_get(
    rt: *mut TessRuntime,
    inst_id: u32,
    name_ptr: *const u8,
    name_len: usize,
    out_val: *mut TessVal,
) -> u8 {
    let rt = unsafe { &mut *rt };
    let name = unsafe { str_from_raw(name_ptr, name_len) };
    let Some(inst) = rt.store.data().instances.get(inst_id as usize).copied().flatten() else {
        return TessExportStatus::MissingExport as u8;
    };
    let Some(ext) = inst.get_export(&mut rt.store, name) else {
        return TessExportStatus::MissingExport as u8;
    };
    let Extern::Global(glob) = ext else {
        return TessExportStatus::WrongKind as u8;
    };
    let raw = glob.get(&mut rt.store);
    match TessVal::from_wasmtime(&raw) {
        Some(tv) => {
            unsafe { *out_val = tv };
            TessExportStatus::Ok as u8
        }
        None => TessExportStatus::UnsupportedValKind as u8,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_instance_global_set(
    rt: *mut TessRuntime,
    inst_id: u32,
    name_ptr: *const u8,
    name_len: usize,
    val: TessVal,
    err_out: *mut TessBytes,
) -> u8 {
    let rt = unsafe { &mut *rt };
    let name = unsafe { str_from_raw(name_ptr, name_len) };
    let Some(inst) = rt.store.data().instances.get(inst_id as usize).copied().flatten() else {
        return TessExportStatus::MissingExport as u8;
    };
    let Some(ext) = inst.get_export(&mut rt.store, name) else {
        return TessExportStatus::MissingExport as u8;
    };
    let Extern::Global(glob) = ext else {
        return TessExportStatus::WrongKind as u8;
    };
    match glob.set(&mut rt.store, val.to_wasmtime()) {
        Ok(()) => TessExportStatus::Ok as u8,
        Err(err) => {
            unsafe { write_err(err_out, format!("{err:#}")) };
            TessExportStatus::RuntimeError as u8
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_instance_tag(
    rt: *mut TessRuntime,
    inst_id: u32,
    name_ptr: *const u8,
    name_len: usize,
    out_tag_id: *mut u32,
) -> u8 {
    let rt = unsafe { &mut *rt };
    let name = unsafe { str_from_raw(name_ptr, name_len) };
    let Some(inst) = rt.store.data().instances.get(inst_id as usize).copied().flatten() else {
        return TessExportStatus::MissingExport as u8;
    };
    let Some(ext) = inst.get_export(&mut rt.store, name) else {
        return TessExportStatus::MissingExport as u8;
    };
    let Extern::Tag(tag) = ext else {
        return TessExportStatus::WrongKind as u8;
    };
    let tags = &mut rt.store.data_mut().tags;
    let id = tags.len() as u32;
    tags.push(tag);
    unsafe { *out_tag_id = id };
    TessExportStatus::Ok as u8
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_tag_eq(rt: *const TessRuntime, a: u32, b: u32) -> bool {
    let rt = unsafe { &*rt };
    let tags = &rt.store.data().tags;
    let (Some(ta), Some(tb)) = (tags.get(a as usize), tags.get(b as usize)) else {
        return false;
    };
    Tag::eq(ta, tb, &rt.store)
}

unsafe fn call_instance_in_ctx<C: AsContextMut<Data = StoreData>>(
    mut ctx: C,
    inst_id: u32,
    name_ptr: *const u8,
    name_len: usize,
    args_ptr: *const TessVal,
    nargs: usize,
    results_ptr: *mut TessVal,
    nresults: usize,
    out_msg: *mut TessBytes,
    out_exn_tag: *mut u32,
    out_exn_fields: *mut *mut TessVal,
    out_exn_nfields: *mut usize,
) -> u8 {
    let name = unsafe { str_from_raw(name_ptr, name_len) };
    let Some(inst) = ctx.as_context().data().instances.get(inst_id as usize).copied().flatten() else {
        return TessCallStatus::MissingExport as u8;
    };
    let Some(ext) = inst.get_export(ctx.as_context_mut(), name) else {
        return TessCallStatus::MissingExport as u8;
    };
    let Extern::Func(func) = ext else {
        return TessCallStatus::ExportNotFunc as u8;
    };

    let raw_args = unsafe { slice_from_raw(args_ptr, nargs) };
    let wt_args: Vec<Val> = raw_args.iter().map(|v| v.to_wasmtime()).collect();
    let mut wt_results = vec![Val::I32(0); nresults];

    let mut scope = RootScope::new(ctx.as_context_mut());
    let call_res = panic::catch_unwind(AssertUnwindSafe(|| {
        func.call(&mut scope, &wt_args, &mut wt_results)
    }));

    match call_res {
        Ok(Ok(())) => {
            let out_slice = unsafe { slice_from_raw_mut(results_ptr, nresults) };
            for (dst, src) in out_slice.iter_mut().zip(wt_results.iter()) {
                match TessVal::from_wasmtime(src) {
                    Some(tv) => *dst = tv,
                    None => return TessCallStatus::UnsupportedValKind as u8,
                }
            }
            TessCallStatus::Ok as u8
        }
        Ok(Err(err)) => {
            if let Some(exn) = scope.as_context_mut().take_pending_exception() {
                let tag = match exn.tag(&mut scope) {
                    Ok(t) => t,
                    Err(e) => {
                        unsafe { write_err(out_msg, format!("{e:#}")) };
                        return TessCallStatus::RuntimeError as u8;
                    }
                };
                let nfields = match exn.ty(&scope) {
                    Ok(ty) => ty.fields().len(),
                    Err(e) => {
                        unsafe { write_err(out_msg, format!("{e:#}")) };
                        return TessCallStatus::RuntimeError as u8;
                    }
                };
                let mut fields = Vec::with_capacity(nfields);
                for i in 0..nfields {
                    let fval = match exn.field(&mut scope, i) {
                        Ok(v) => v,
                        Err(e) => {
                            unsafe { write_err(out_msg, format!("{e:#}")) };
                            return TessCallStatus::RuntimeError as u8;
                        }
                    };
                    match TessVal::from_wasmtime(&fval) {
                        Some(tv) => fields.push(tv),
                        None => return TessCallStatus::UnsupportedValKind as u8,
                    }
                }
                let tag_id = {
                    let mut sctx = scope.as_context_mut();
                    let tags = &mut sctx.data_mut().tags;
                    let id = tags.len() as u32;
                    tags.push(tag);
                    id
                };
                let (fptr, flen) = vals_into_raw(fields);
                unsafe {
                    *out_exn_tag = tag_id;
                    *out_exn_fields = fptr;
                    *out_exn_nfields = flen;
                }
                return TessCallStatus::Exception as u8;
            }

            if err.is::<Trap>() || err.is::<HostTrap>() {
                unsafe { write_err(out_msg, format!("{err:#}")) };
                TessCallStatus::Trap as u8
            } else {
                unsafe { write_err(out_msg, format!("{err:#}")) };
                TessCallStatus::RuntimeError as u8
            }
        }
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                format!("wasmtime panic: {s}")
            } else if let Some(s) = payload.downcast_ref::<String>() {
                format!("wasmtime panic: {s}")
            } else {
                "wasmtime panic".to_string()
            };
            unsafe { write_err(out_msg, msg) };
            TessCallStatus::Trap as u8
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_instance_call(
    rt: *mut TessRuntime,
    inst_id: u32,
    name_ptr: *const u8,
    name_len: usize,
    args_ptr: *const TessVal,
    nargs: usize,
    results_ptr: *mut TessVal,
    nresults: usize,
    out_msg: *mut TessBytes,
    out_exn_tag: *mut u32,
    out_exn_fields: *mut *mut TessVal,
    out_exn_nfields: *mut usize,
) -> u8 {
    let rt = unsafe { &mut *rt };
    unsafe {
        call_instance_in_ctx(
            &mut rt.store,
            inst_id,
            name_ptr,
            name_len,
            args_ptr,
            nargs,
            results_ptr,
            nresults,
            out_msg,
            out_exn_tag,
            out_exn_fields,
            out_exn_nfields,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_caller_memory(
    caller_ptr: *mut c_void,
    name_ptr: *const u8,
    name_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> u8 {
    let caller = unsafe { &mut *(caller_ptr as *mut Caller<'_, StoreData>) };
    let name = unsafe { str_from_raw(name_ptr, name_len) };
    let Some(ext) = caller.get_export(name) else {
        return TessExportStatus::MissingExport as u8;
    };
    let Extern::Memory(mem) = ext else {
        return TessExportStatus::WrongKind as u8;
    };
    let data = mem.data_mut(caller);
    unsafe {
        *out_ptr = data.as_mut_ptr();
        *out_len = data.len();
    }
    TessExportStatus::Ok as u8
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_caller_ensure_memory(
    caller_ptr: *mut c_void,
    name_ptr: *const u8,
    name_len: usize,
    min_bytes: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
    err_out: *mut TessBytes,
) -> u8 {
    let caller = unsafe { &mut *(caller_ptr as *mut Caller<'_, StoreData>) };
    let name = unsafe { str_from_raw(name_ptr, name_len) };
    let Some(ext) = caller.get_export(name) else {
        return TessExportStatus::MissingExport as u8;
    };
    let Extern::Memory(mem) = ext else {
        return TessExportStatus::WrongKind as u8;
    };
    let cur_len = mem.data_size(&*caller);
    if min_bytes > cur_len {
        let page_size: usize = 65536;
        let delta_bytes = min_bytes - cur_len;
        let delta_pages = ((delta_bytes + page_size - 1) / page_size) as u64;
        if let Err(err) = mem.grow(&mut *caller, delta_pages) {
            unsafe { write_err(err_out, format!("{err:#}")) };
            return TessExportStatus::RuntimeError as u8;
        }
    }
    let data = mem.data_mut(caller);
    unsafe {
        *out_ptr = data.as_mut_ptr();
        *out_len = data.len();
    }
    TessExportStatus::Ok as u8
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_caller_global_get(
    caller_ptr: *mut c_void,
    name_ptr: *const u8,
    name_len: usize,
    out_val: *mut TessVal,
) -> u8 {
    let caller = unsafe { &mut *(caller_ptr as *mut Caller<'_, StoreData>) };
    let name = unsafe { str_from_raw(name_ptr, name_len) };
    let Some(ext) = caller.get_export(name) else {
        return TessExportStatus::MissingExport as u8;
    };
    let Extern::Global(glob) = ext else {
        return TessExportStatus::WrongKind as u8;
    };
    let raw = glob.get(caller);
    match TessVal::from_wasmtime(&raw) {
        Some(tv) => {
            unsafe { *out_val = tv };
            TessExportStatus::Ok as u8
        }
        None => TessExportStatus::UnsupportedValKind as u8,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_caller_memory_data(
    caller_ptr: *mut c_void,
    mem_id: u32,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> u8 {
    let caller = unsafe { &mut *(caller_ptr as *mut Caller<'_, StoreData>) };
    let Some(mem) = caller.data().memories.get(mem_id as usize).copied() else {
        return TessExportStatus::MissingExport as u8;
    };
    let data = mem.data_mut(caller);
    unsafe {
        if !out_ptr.is_null() {
            *out_ptr = data.as_mut_ptr();
        }
        if !out_len.is_null() {
            *out_len = data.len();
        }
    }
    TessExportStatus::Ok as u8
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_caller_memory_grow(
    caller_ptr: *mut c_void,
    mem_id: u32,
    delta_pages: u64,
    out_prev_pages: *mut u64,
    err_out: *mut TessBytes,
) -> bool {
    let caller = unsafe { &mut *(caller_ptr as *mut Caller<'_, StoreData>) };
    let Some(mem) = caller.data().memories.get(mem_id as usize).copied() else {
        unsafe { write_err(err_out, format!("invalid host memory handle {mem_id}")) };
        return false;
    };
    match mem.grow(&mut *caller, delta_pages) {
        Ok(prev) => {
            if !out_prev_pages.is_null() {
                unsafe { *out_prev_pages = prev };
            }
            true
        }
        Err(err) => {
            unsafe { write_err(err_out, format!("{err:#}")) };
            false
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_caller_instance_memory(
    caller_ptr: *mut c_void,
    inst_id: u32,
    name_ptr: *const u8,
    name_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> u8 {
    let caller = unsafe { &mut *(caller_ptr as *mut Caller<'_, StoreData>) };
    let name = unsafe { str_from_raw(name_ptr, name_len) };
    let Some(inst) = caller.data().instances.get(inst_id as usize).copied().flatten() else {
        return TessExportStatus::MissingExport as u8;
    };
    let Some(ext) = inst.get_export(&mut *caller, name) else {
        return TessExportStatus::MissingExport as u8;
    };
    let Extern::Memory(mem) = ext else {
        return TessExportStatus::WrongKind as u8;
    };
    let data = mem.data_mut(caller);
    unsafe {
        *out_ptr = data.as_mut_ptr();
        *out_len = data.len();
    }
    TessExportStatus::Ok as u8
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_caller_instance_tag(
    caller_ptr: *mut c_void,
    inst_id: u32,
    name_ptr: *const u8,
    name_len: usize,
    out_tag_id: *mut u32,
) -> u8 {
    let caller = unsafe { &mut *(caller_ptr as *mut Caller<'_, StoreData>) };
    let name = unsafe { str_from_raw(name_ptr, name_len) };
    let Some(inst) = caller.data().instances.get(inst_id as usize).copied().flatten() else {
        return TessExportStatus::MissingExport as u8;
    };
    let Some(ext) = inst.get_export(&mut *caller, name) else {
        return TessExportStatus::MissingExport as u8;
    };
    let Extern::Tag(tag) = ext else {
        return TessExportStatus::WrongKind as u8;
    };
    let tags = &mut caller.data_mut().tags;
    let id = tags.len() as u32;
    tags.push(tag);
    unsafe { *out_tag_id = id };
    TessExportStatus::Ok as u8
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_caller_tag_eq(caller_ptr: *mut c_void, a: u32, b: u32) -> bool {
    let caller = unsafe { &*(caller_ptr as *const Caller<'_, StoreData>) };
    let tags = &caller.data().tags;
    let (Some(ta), Some(tb)) = (tags.get(a as usize), tags.get(b as usize)) else {
        return false;
    };
    Tag::eq(ta, tb, caller)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_caller_instance_call(
    caller_ptr: *mut c_void,
    inst_id: u32,
    name_ptr: *const u8,
    name_len: usize,
    args_ptr: *const TessVal,
    nargs: usize,
    results_ptr: *mut TessVal,
    nresults: usize,
    out_msg: *mut TessBytes,
    out_exn_tag: *mut u32,
    out_exn_fields: *mut *mut TessVal,
    out_exn_nfields: *mut usize,
) -> u8 {
    let caller = unsafe { &mut *(caller_ptr as *mut Caller<'_, StoreData>) };
    unsafe {
        call_instance_in_ctx(
            caller,
            inst_id,
            name_ptr,
            name_len,
            args_ptr,
            nargs,
            results_ptr,
            nresults,
            out_msg,
            out_exn_tag,
            out_exn_fields,
            out_exn_nfields,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_validate(
    wasm_ptr: *const u8,
    wasm_len: usize,
    err_out: *mut TessBytes,
) -> bool {
    let bytes = unsafe { slice_from_raw(wasm_ptr, wasm_len) };
    let mut validator =
        wasmparser::Validator::new_with_features(wasmparser::WasmFeatures::all());
    match validator.validate_all(bytes) {
        Ok(_) => true,
        Err(err) => {
            unsafe { write_err(err_out, format!("{err:#}")) };
            false
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_print_wat(
    wasm_ptr: *const u8,
    wasm_len: usize,
    out_wat: *mut TessBytes,
    err_out: *mut TessBytes,
) -> bool {
    let bytes = unsafe { slice_from_raw(wasm_ptr, wasm_len) };
    match wasmprinter::print_bytes(bytes) {
        Ok(wat) => {
            if !out_wat.is_null() {
                unsafe { *out_wat = TessBytes::from_string(wat) };
            }
            true
        }
        Err(err) => {
            unsafe { write_err(err_out, format!("{err:#}")) };
            false
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_parse_wat(
    wat_ptr: *const u8,
    wat_len: usize,
    out_wasm: *mut TessBytes,
    err_out: *mut TessBytes,
) -> bool {
    let bytes = unsafe { slice_from_raw(wat_ptr, wat_len) };
    match wat::parse_bytes(bytes) {
        Ok(wasm) => {
            if !out_wasm.is_null() {
                unsafe { *out_wasm = TessBytes::from_vec(wasm.into_owned()) };
            }
            true
        }
        Err(err) => {
            unsafe { write_err(err_out, format!("{err:#}")) };
            false
        }
    }
}

fn fmt_val_types<'a>(iter: impl Iterator<Item = ValType>) -> String {
    let mut out = String::new();
    for (idx, vt) in iter.enumerate() {
        if idx > 0 {
            out.push(',');
        }
        match vt {
            ValType::I32 => out.push_str("i32"),
            ValType::I64 => out.push_str("i64"),
            ValType::F32 => out.push_str("f32"),
            ValType::F64 => out.push_str("f64"),
            _ => out.push_str("other"),
        }
    }
    out
}

/// Inspects a compiled Wasmtime module's function imports and exports as tab-separated lines:
///   `I\t<module>\t<name>\t<params>\t<results>\n`
///   `E\t<name>\t<params>\t<results>\n`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_wt_module_inspect(
    rt: *mut TessRuntime,
    mod_id: u32,
    out_info: *mut TessBytes,
) -> bool {
    let rt = unsafe { &*rt };
    let Some(module) = rt.modules.get(mod_id as usize) else {
        return false;
    };
    let mut buf = String::new();
    for imp in module.imports() {
        if let wasmtime::ExternType::Func(fty) = imp.ty() {
            let params = fmt_val_types(fty.params());
            let results = fmt_val_types(fty.results());
            buf.push_str(&format!(
                "I\t{}\t{}\t{}\t{}\n",
                imp.module(),
                imp.name(),
                params,
                results
            ));
        }
    }
    for exp in module.exports() {
        if let wasmtime::ExternType::Func(fty) = exp.ty() {
            let params = fmt_val_types(fty.params());
            let results = fmt_val_types(fty.results());
            buf.push_str(&format!("E\t{}\t{}\t{}\n", exp.name(), params, results));
        }
    }
    if !out_info.is_null() {
        unsafe { *out_info = TessBytes::from_string(buf) };
    }
    true
}
