//! Standalone ES module runtime SDK (`@tess/runtime`) for hosting multi-memory
//! Tess WebAssembly guests with zero-copy imported region memories and hot-reload.

export class TessHostInstance {
  constructor(instance, abi, importedMemories, extraImports = {}) {
    this.instance = instance;
    this.exports = instance.exports;
    this.abi = abi;
    this.importedMemories = importedMemories;
    this.extraImports = extraImports;
    this.generation = 1;
  }

  /**
   * Instantiates a Tess Wasm guest bound to persistent host-owned `WebAssembly.Memory` objects.
   *
   * @param {Uint8Array|ArrayBuffer} wasmBytes
   * @param {object|string|null} abiJson - Parsed `.tess-abi.json` object or JSON string
   * @param {Record<string, Record<string, WebAssembly.Memory>>} importedMemories
   * @param {Record<string, Record<string, any>>} [extraImports]
   */
  static async create(wasmBytes, abiJson, importedMemories = {}, extraImports = {}) {
    const abi = typeof abiJson === "string" ? JSON.parse(abiJson) : abiJson;
    const importObj = TessHostInstance._buildImportObject(importedMemories, extraImports);
    const { instance } = await WebAssembly.instantiate(wasmBytes, importObj);
    const host = new TessHostInstance(instance, abi, importedMemories, extraImports);
    if (typeof instance.exports.on_init === "function") {
      instance.exports.on_init();
    }
    return host;
  }

  static _buildImportObject(importedMemories, extraImports) {
    const imports = {};
    for (const [mod, syms] of Object.entries(extraImports)) {
      imports[mod] = { ...(imports[mod] ?? {}), ...syms };
    }
    for (const [mod, syms] of Object.entries(importedMemories)) {
      imports[mod] = { ...(imports[mod] ?? {}), ...syms };
    }
    return imports;
  }

  /**
   * Verifies that `newAbi` can safely hot-reload over `oldAbi` without invalidating
   * persistent imported region memories or shared composite struct layouts.
   */
  static verifyReloadCompatible(oldAbi, newAbi) {
    if (!oldAbi || !newAbi) return;
    if (oldAbi.schema_version !== newAbi.schema_version) {
      throw new Error(`ABI schema_version mismatch: ${oldAbi.schema_version} vs ${newAbi.schema_version}`);
    }
    const oldMems = new Map(
      (oldAbi.memories?.imported ?? []).map((m) => [`${m.module}/${m.symbol}`, m]),
    );
    for (const nm of newAbi.memories?.imported ?? []) {
      const om = oldMems.get(`${nm.module}/${nm.symbol}`);
      if (!om) {
        throw new Error(`Hot-reload added or renamed imported memory ${nm.module}/${nm.symbol}`);
      }
      if (nm.max_pages != null && (om.max_pages == null || nm.max_pages < om.max_pages)) {
        throw new Error(`Hot-reload reduced max_pages for ${nm.module}/${nm.symbol}`);
      }
    }
    const oldTypes = new Map((oldAbi.types ?? []).map((t) => [t.name, t]));
    for (const nt of newAbi.types ?? []) {
      const ot = oldTypes.get(nt.name);
      if (ot && ot.layout_hash !== nt.layout_hash) {
        throw new Error(`Hot-reload changed layout_hash for type '${nt.name}' (${ot.layout_hash} -> ${nt.layout_hash})`);
      }
    }
  }

  /**
   * Zero-copy TypedArray view into a host-owned imported memory.
   * Defaults to `baseOffset = 16` to preserve Tess's `[0..16)` null-pointer niche guard in safe mode.
   */
  memoryView(moduleName, symbolName, TypedArrayCtor, elementCount, baseOffset = 16) {
    const mem = this.importedMemories?.[moduleName]?.[symbolName];
    if (!mem) {
      throw new Error(`Unknown imported memory ${moduleName}/${symbolName}`);
    }
    return new TypedArrayCtor(mem.buffer, baseOffset, elementCount);
  }

  /**
   * Atomically hot-reloads the guest module while preserving all host-owned imported memories.
   * Guest-local Memory 0 resets cleanly; `on_unload` and `on_reload` lifecycle hooks run if exported.
   */
  async reload(newWasmBytes, newAbiJson = null) {
    const newAbi = typeof newAbiJson === "string" ? JSON.parse(newAbiJson) : newAbiJson;
    if (this.abi && newAbi) {
      TessHostInstance.verifyReloadCompatible(this.abi, newAbi);
    }
    // Compile & validate BEFORE calling `on_unload()` and instantiating (prevents active data
    // segments / `start` of the new module from mutating shared memories before old unload runs).
    const newModule = await WebAssembly.compile(newWasmBytes);
    const importObj = TessHostInstance._buildImportObject(this.importedMemories, this.extraImports);

    if (typeof this.exports.on_unload === "function") {
      try {
        this.exports.on_unload();
      } catch {
        // Ignore unload errors so reload proceeds cleanly
      }
    }

    const newInstance = await WebAssembly.instantiate(newModule, importObj);
    this.instance = newInstance;
    this.exports = newInstance.exports;
    if (newAbi) this.abi = newAbi;
    this.generation += 1;

    if (typeof this.exports.on_reload === "function") {
      this.exports.on_reload();
    }
  }
}
