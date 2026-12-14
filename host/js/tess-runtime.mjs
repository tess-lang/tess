//! Standalone ES module runtime SDK (`@tess/runtime`) for hosting multi-memory
//! Tess WebAssembly guests with Schema v2 `tess.abi` validation, declarative
//! `EnvBuilder` capability policies, re-entrant `HookRegistry` chains, and atomic hot-reload.

const WASM_MAGIC = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
const TEXT_DECODER = new TextDecoder("utf-8");
const TEXT_ENCODER = new TextEncoder();
const MAX_HOOK_NESTING_DEPTH = 64;

function toUint8Array(bytes) {
  if (bytes instanceof Uint8Array) return bytes;
  if (bytes instanceof ArrayBuffer) return new Uint8Array(bytes);
  if (ArrayBuffer.isView(bytes)) return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  throw new TypeError("Expected Uint8Array, ArrayBuffer, or ArrayBufferView");
}

function readUleb32(bytes, state, limit) {
  let value = 0;
  let shift = 0;
  for (let count = 0; count < 5; count += 1) {
    if (state.pos >= limit) return null;
    const b = bytes[state.pos];
    state.pos += 1;
    if (count === 4 && (b & 0xf0) !== 0) return null;
    value = (value | ((b & 0x7f) << shift)) >>> 0;
    if ((b & 0x80) === 0) return value;
    shift += 7;
  }
  return null;
}

/**
 * Locate a named WebAssembly custom section (section ID 0) inside a `.wasm` binary buffer,
 * returning a zero-copy `Uint8Array` view of its payload bytes (excluding the section name), or `null`.
 *
 * @param {Uint8Array|ArrayBuffer} wasmBytes
 * @param {string} sectionName
 * @returns {Uint8Array|null}
 */
export function readCustomSection(wasmBytes, sectionName) {
  const bytes = toUint8Array(wasmBytes);
  if (bytes.length < 8) return null;
  for (let i = 0; i < 8; i += 1) {
    if (bytes[i] !== WASM_MAGIC[i]) return null;
  }
  const targetName = TEXT_ENCODER.encode(sectionName);
  const state = { pos: 8 };
  while (state.pos < bytes.length) {
    const secId = bytes[state.pos];
    state.pos += 1;
    const secLen = readUleb32(bytes, state, bytes.length);
    if (secLen === null || secLen > bytes.length - state.pos) return null;
    const secEnd = state.pos + secLen;
    if (secId === 0) {
      const nameState = { pos: state.pos };
      const nameLen = readUleb32(bytes, nameState, secEnd);
      if (nameLen !== null && nameLen <= secEnd - nameState.pos && nameLen === targetName.length) {
        let match = true;
        for (let i = 0; i < nameLen; i += 1) {
          if (bytes[nameState.pos + i] !== targetName[i]) {
            match = false;
            break;
          }
        }
        if (match) {
          return bytes.subarray(nameState.pos + nameLen, secEnd);
        }
      }
    }
    state.pos = secEnd;
  }
  return null;
}

/**
 * Extract and JSON-parse the embedded `tess.abi` custom section from a `.wasm` binary, or return `null`.
 *
 * @param {Uint8Array|ArrayBuffer} wasmBytes
 * @returns {object|null}
 */
export function readAbiManifest(wasmBytes) {
  const sec = readCustomSection(wasmBytes, "tess.abi");
  if (!sec) return null;
  return JSON.parse(TEXT_DECODER.decode(sec));
}

/**
 * Extract and JSON-parse the embedded `tess.mod` custom section from a `.wasm` binary, or return `null`.
 *
 * @param {Uint8Array|ArrayBuffer} wasmBytes
 * @returns {object|null}
 */
export function readModSection(wasmBytes) {
  const sec = readCustomSection(wasmBytes, "tess.mod");
  if (!sec) return null;
  return JSON.parse(TEXT_DECODER.decode(sec));
}

/**
 * Extract and decode all inline SPIR-V shaders from the embedded `tess.shaders` (`TSSH` v1)
 * custom section of a `.wasm` binary. Returns an empty array when no `tess.shaders` section exists.
 *
 * @param {Uint8Array|ArrayBuffer} wasmBytes
 * @returns {Array<{name: string, target: "spirv32"|"spirv64", spvHash: bigint, manifestJson: string, manifest: object, spirvBytes: Uint8Array, spirvWords: Uint32Array}>}
 */
export function readShadersSection(wasmBytes) {
  const sec = readCustomSection(wasmBytes, "tess.shaders");
  if (!sec) return [];
  if (sec.byteLength < 12) {
    throw new Error("invalid tess.shaders custom section: too short");
  }
  const magic = TEXT_DECODER.decode(sec.subarray(0, 4));
  if (magic !== "TSSH") {
    throw new Error(`invalid tess.shaders custom section magic: ${magic}`);
  }
  const view = new DataView(sec.buffer, sec.byteOffset, sec.byteLength);
  const version = view.getUint32(4, true);
  if (version !== 1) {
    throw new Error(`unsupported tess.shaders section version: ${version}`);
  }
  const count = view.getUint32(8, true);
  let pos = 12;
  const entries = [];
  for (let i = 0; i < count; i++) {
    const nameLen = view.getUint32(pos, true);
    pos += 4;
    const name = TEXT_DECODER.decode(sec.subarray(pos, pos + nameLen));
    pos += nameLen;
    const targetCode = view.getUint32(pos, true);
    pos += 4;
    const spvHash = view.getBigUint64(pos, true);
    pos += 8;
    const manifestLen = view.getUint32(pos, true);
    pos += 4;
    const manifestJson = TEXT_DECODER.decode(sec.subarray(pos, pos + manifestLen));
    pos += manifestLen;
    const spvByteLen = view.getUint32(pos, true);
    pos += 4;
    if (spvByteLen % 4 !== 0 || pos + spvByteLen > sec.byteLength) {
      throw new Error(`invalid SPIR-V byte length for inline shader '${name}'`);
    }
    const spirvBytes = new Uint8Array(sec.subarray(pos, pos + spvByteLen));
    pos += spvByteLen;
    const spirvWords = new Uint32Array(
      spirvBytes.buffer,
      0,
      spirvBytes.byteLength / 4,
    );
    entries.push({
      name,
      target: targetCode === 1 ? "spirv64" : "spirv32",
      spvHash,
      manifestJson,
      manifest: JSON.parse(manifestJson),
      spirvBytes,
      spirvWords,
    });
  }
  return entries;
}

export const CapPolicy = Object.freeze({
  ALLOW: "allow",
  DENY: "deny",
  MOCK: "mock",
  ATTENUATE: "attenuate",
});

export const MemAccess = Object.freeze({
  NONE: "none",
  READ: "read",
  WRITE: "write",
  READ_WRITE: "read_write",
});

export const ValidationIssueKind = Object.freeze({
  MISSING_CAPABILITY: "missing_capability",
  DENIED_CAPABILITY: "denied_capability",
  MISSING_MEMORY: "missing_memory",
  MEMORY_ACCESS_VIOLATION: "memory_access_violation",
  LAYOUT_HASH_MISMATCH: "layout_hash_mismatch",
  SIGNATURE_MISMATCH: "signature_mismatch",
  INCOMPATIBLE_RELOAD: "incompatible_reload",
});

export const HookPhase = Object.freeze({
  BEFORE: "before",
  AROUND: "around",
  AFTER: "after",
});

export function memAccessIsSubsetOf(access, limit) {
  const aRead = access === MemAccess.READ || access === MemAccess.READ_WRITE;
  const aWrite = access === MemAccess.WRITE || access === MemAccess.READ_WRITE;
  const lRead = limit === MemAccess.READ || limit === MemAccess.READ_WRITE;
  const lWrite = limit === MemAccess.WRITE || limit === MemAccess.READ_WRITE;
  return (!aRead || lRead) && (!aWrite || lWrite);
}

function normalizeAbi(wasmBytes, abiJson) {
  if (typeof abiJson === "string") return JSON.parse(abiJson);
  if (abiJson && typeof abiJson === "object") return abiJson;
  return readAbiManifest(wasmBytes);
}

function normalizeHexHash(h) {
  if (typeof h === "bigint") return `0x${h.toString(16).padStart(16, "0")}`;
  if (typeof h === "number") return `0x${BigInt(h).toString(16).padStart(16, "0")}`;
  if (typeof h === "string") {
    const clean = h.startsWith("0x") || h.startsWith("0X") ? h.slice(2) : h;
    return `0x${clean.toLowerCase().padStart(16, "0")}`;
  }
  return "";
}

function resolveLoadHookName(abi, exportsObj) {
  if (abi?.lifecycle?.on_load || typeof exportsObj?.on_load === "function") return "on_load";
  if (abi?.lifecycle?.on_init || typeof exportsObj?.on_init === "function") return "on_init";
  return null;
}

function resolveReloadHookName(abi, exportsObj) {
  if (abi?.lifecycle?.on_reload || typeof exportsObj?.on_reload === "function") return "on_reload";
  if (abi?.lifecycle?.on_load || typeof exportsObj?.on_load === "function") return "on_load";
  if (abi?.lifecycle?.on_init || typeof exportsObj?.on_init === "function") return "on_init";
  return null;
}

function findManifestExport(abi, name) {
  return (abi?.functions?.exported ?? []).find((f) => f.name === name) ?? null;
}

function defaultZeroForValType(vt) {
  if (vt === "i64") return 0n;
  return 0;
}

function makeMockStub(wasmResults) {
  const wrs = wasmResults ?? [];
  if (wrs.length === 0) return () => undefined;
  if (wrs.length === 1) {
    const z = defaultZeroForValType(wrs[0]);
    return () => z;
  }
  const zeros = wrs.map(defaultZeroForValType);
  return () => [...zeros];
}

function valTypeArraysEqual(a, b) {
  if (!a || !b) return true;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Validate a parsed Schema v1/v2 `abi` manifest against a declarative policy object.
 *
 * @param {object} abi
 * @param {object} policy
 * @returns {{ ok: boolean, issues: Array<{ kind: string, subject: string, detail: string }> }}
 */
export function validateManifest(abi, policy = {}) {
  const issues = [];
  if (!abi) {
    issues.push({
      kind: ValidationIssueKind.INCOMPATIBLE_RELOAD,
      subject: "tess.abi",
      detail: "missing ABI manifest (no embedded tess.abi section or sidecar JSON)",
    });
    return { ok: false, issues };
  }

  const capRules = policy.capRules ?? new Map();
  const memRules = policy.memRules ?? new Map();
  const providedFuncs = policy.providedFuncs ?? new Map();
  const expectedTypes = policy.expectedTypes ?? new Map();
  const allowTessHook = policy.allowTessHook ?? true;
  const allowTessRt = policy.allowTessRt ?? false;

  const declaredCaps = new Set();
  for (const cap of abi.capabilities ?? []) {
    const abiName = cap.abi_name;
    declaredCaps.add(abiName);
    const isHookCap = abiName === "tess.hook";
    const rule = capRules.get(abiName);

    if (rule) {
      if (rule.policy === CapPolicy.DENY) {
        issues.push({
          kind: ValidationIssueKind.DENIED_CAPABILITY,
          subject: abiName,
          detail: rule.reason || "capability denied by host policy",
        });
      } else if (rule.policy === CapPolicy.MOCK) {
        for (const op of cap.ops ?? []) {
          const key = `${op.module}/${op.symbol}`;
          const pf = providedFuncs.get(key);
          if (pf?.wasmParams && pf?.wasmResults) {
            if (!valTypeArraysEqual(pf.wasmParams, op.wasm_params) || !valTypeArraysEqual(pf.wasmResults, op.wasm_results)) {
              issues.push({
                kind: ValidationIssueKind.SIGNATURE_MISMATCH,
                subject: key,
                detail: "mocked capability op signature does not match manifest",
              });
            }
          }
        }
      } else {
        for (const op of cap.ops ?? []) {
          const key = `${op.module}/${op.symbol}`;
          const pf = providedFuncs.get(key);
          if (pf) {
            if (pf.wasmParams && pf.wasmResults) {
              if (!valTypeArraysEqual(pf.wasmParams, op.wasm_params) || !valTypeArraysEqual(pf.wasmResults, op.wasm_results)) {
                issues.push({
                  kind: ValidationIssueKind.SIGNATURE_MISMATCH,
                  subject: key,
                  detail: "provided capability op signature does not match manifest",
                });
              }
            }
          } else if (!(isHookCap && allowTessHook)) {
            issues.push({
              kind: ValidationIssueKind.MISSING_CAPABILITY,
              subject: key,
              detail: "capability is allowed/attenuated but required operation is not provided",
            });
          }
        }
      }
    } else if (!(isHookCap && allowTessHook)) {
      issues.push({
        kind: ValidationIssueKind.MISSING_CAPABILITY,
        subject: abiName,
        detail: "guest requires capability not granted by host policy",
      });
    }
  }

  for (const imf of abi.functions?.imported ?? []) {
    if (declaredCaps.has(imf.module)) continue;
    const key = `${imf.module}/${imf.symbol}`;
    const isHook = imf.module === "tess.hook";
    const isRt = imf.module === "tess_rt";
    const rule = capRules.get(imf.module);
    const pf = providedFuncs.get(key);

    if (rule) {
      if (rule.policy === CapPolicy.DENY) {
        issues.push({
          kind: ValidationIssueKind.DENIED_CAPABILITY,
          subject: key,
          detail: rule.reason || "import module denied by host policy",
        });
      } else if (rule.policy === CapPolicy.MOCK) {
        if (pf?.wasmParams && pf?.wasmResults) {
          if (!valTypeArraysEqual(pf.wasmParams, imf.wasm_params) || !valTypeArraysEqual(pf.wasmResults, imf.wasm_results)) {
            issues.push({
              kind: ValidationIssueKind.SIGNATURE_MISMATCH,
              subject: key,
              detail: "mocked import function signature does not match manifest",
            });
          }
        }
      } else if (pf) {
        if (pf.wasmParams && pf.wasmResults) {
          if (!valTypeArraysEqual(pf.wasmParams, imf.wasm_params) || !valTypeArraysEqual(pf.wasmResults, imf.wasm_results)) {
            issues.push({
              kind: ValidationIssueKind.SIGNATURE_MISMATCH,
              subject: key,
              detail: "provided import function signature does not match manifest",
            });
          }
        }
      } else if (!((isHook && allowTessHook) || (isRt && allowTessRt))) {
        issues.push({
          kind: ValidationIssueKind.MISSING_CAPABILITY,
          subject: key,
          detail: "imported function not provided by host",
        });
      }
    } else if ((isHook && allowTessHook) || (isRt && allowTessRt) || pf) {
      if (pf?.wasmParams && pf?.wasmResults) {
        if (!valTypeArraysEqual(pf.wasmParams, imf.wasm_params) || !valTypeArraysEqual(pf.wasmResults, imf.wasm_results)) {
          issues.push({
            kind: ValidationIssueKind.SIGNATURE_MISMATCH,
            subject: key,
            detail: "provided import function signature does not match manifest",
          });
        }
      }
    } else {
      issues.push({
        kind: ValidationIssueKind.MISSING_CAPABILITY,
        subject: key,
        detail: "guest imports unauthorized or missing host function",
      });
    }
  }

  for (const im of abi.memories?.imported ?? []) {
    const key = `${im.module}/${im.symbol}`;
    const mrule = memRules.get(key);
    if (!mrule) {
      issues.push({
        kind: ValidationIssueKind.MISSING_MEMORY,
        subject: key,
        detail: "guest imports linear memory not provided by host",
      });
      continue;
    }
    if (mrule.policy === CapPolicy.DENY) {
      issues.push({
        kind: ValidationIssueKind.DENIED_CAPABILITY,
        subject: key,
        detail: mrule.reason || "imported memory denied by host policy",
      });
      continue;
    }
    const reqAccess = im.access ?? MemAccess.NONE;
    if (!memAccessIsSubsetOf(reqAccess, mrule.maxAccess ?? MemAccess.READ_WRITE)) {
      issues.push({
        kind: ValidationIssueKind.MEMORY_ACCESS_VIOLATION,
        subject: key,
        detail: `guest memory access '${reqAccess}' exceeds host policy '${mrule.maxAccess}'`,
      });
    }
    if (mrule.maxPages != null && (im.initial_pages ?? 0) > mrule.maxPages) {
      issues.push({
        kind: ValidationIssueKind.MEMORY_ACCESS_VIOLATION,
        subject: key,
        detail: `guest initial_pages (${im.initial_pages}) exceeds host maxPages (${mrule.maxPages})`,
      });
    }
  }

  const manifestTypes = new Map((abi.types ?? []).map((t) => [t.name, t]));
  for (const [name, exp] of expectedTypes.entries()) {
    const mt = manifestTypes.get(name);
    if (!mt) continue;
    const hashOk = exp.layoutHash == null || normalizeHexHash(mt.layout_hash) === normalizeHexHash(exp.layoutHash);
    const sizeOk = exp.sizeBytes == null || mt.size_bytes === exp.sizeBytes;
    const alignOk = exp.alignBytes == null || mt.align_bytes === exp.alignBytes;
    if (!hashOk || !sizeOk || !alignOk) {
      issues.push({
        kind: ValidationIssueKind.LAYOUT_HASH_MISMATCH,
        subject: name,
        detail: `type '${name}' layout mismatch (guest ${mt.layout_hash}, size=${mt.size_bytes}, align=${mt.align_bytes})`,
      });
    }
  }

  return { ok: issues.length === 0, issues };
}

/**
 * Validate that `newAbi` can safely hot-reload over `oldAbi`.
 *
 * @param {object} oldAbi
 * @param {object} newAbi
 * @returns {{ ok: boolean, issues: Array<{ kind: string, subject: string, detail: string }> }}
 */
export function validateReload(oldAbi, newAbi) {
  const issues = [];
  if (!oldAbi || !newAbi) return { ok: true, issues };

  if (oldAbi.schema_version !== newAbi.schema_version) {
    issues.push({
      kind: ValidationIssueKind.INCOMPATIBLE_RELOAD,
      subject: "schema_version",
      detail: `ABI schema_version mismatch: ${oldAbi.schema_version} vs ${newAbi.schema_version}`,
    });
  }
  if (oldAbi.target && newAbi.target && oldAbi.target !== newAbi.target) {
    issues.push({
      kind: ValidationIssueKind.INCOMPATIBLE_RELOAD,
      subject: "target",
      detail: `ABI target mismatch: ${oldAbi.target} vs ${newAbi.target}`,
    });
  }

  const oldMems = new Map((oldAbi.memories?.imported ?? []).map((m) => [`${m.module}/${m.symbol}`, m]));
  for (const nm of newAbi.memories?.imported ?? []) {
    const key = `${nm.module}/${nm.symbol}`;
    const om = oldMems.get(key);
    if (!om) {
      issues.push({
        kind: ValidationIssueKind.INCOMPATIBLE_RELOAD,
        subject: key,
        detail: `hot-reload added or renamed imported memory ${key}`,
      });
    } else if (nm.max_pages != null && (om.max_pages == null || nm.max_pages < om.max_pages)) {
      issues.push({
        kind: ValidationIssueKind.INCOMPATIBLE_RELOAD,
        subject: key,
        detail: `hot-reload reduced max_pages for ${key}`,
      });
    }
  }

  const oldTypes = new Map((oldAbi.types ?? []).map((t) => [t.name, t]));
  for (const nt of newAbi.types ?? []) {
    const ot = oldTypes.get(nt.name);
    if (
      ot &&
      (normalizeHexHash(ot.layout_hash) !== normalizeHexHash(nt.layout_hash) ||
        ot.size_bytes !== nt.size_bytes ||
        ot.align_bytes !== nt.align_bytes)
    ) {
      issues.push({
        kind: ValidationIssueKind.LAYOUT_HASH_MISMATCH,
        subject: nt.name,
        detail: `hot-reload changed layout for type '${nt.name}' (${ot.layout_hash} -> ${nt.layout_hash})`,
      });
    }
  }

  return { ok: issues.length === 0, issues };
}

function formatValidationError(prefix, report) {
  const lines = report.issues.map((i) => `[${i.kind}] ${i.subject}: ${i.detail}`);
  return `${prefix}:\n${lines.join("\n")}`;
}

export const HookCodecs = Object.freeze({
  void: {
    byteSize: 0,
    encode: () => new Uint8Array(0),
    decode: () => undefined,
  },
  i32: {
    byteSize: 4,
    encode(v) {
      const buf = new ArrayBuffer(4);
      new DataView(buf).setInt32(0, v | 0, true);
      return new Uint8Array(buf);
    },
    decode(bytes) {
      return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getInt32(0, true);
    },
  },
  u32: {
    byteSize: 4,
    encode(v) {
      const buf = new ArrayBuffer(4);
      new DataView(buf).setUint32(0, v >>> 0, true);
      return new Uint8Array(buf);
    },
    decode(bytes) {
      return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, true);
    },
  },
  i64: {
    byteSize: 8,
    encode(v) {
      const buf = new ArrayBuffer(8);
      new DataView(buf).setBigInt64(0, BigInt(v), true);
      return new Uint8Array(buf);
    },
    decode(bytes) {
      return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigInt64(0, true);
    },
  },
  u64: {
    byteSize: 8,
    encode(v) {
      const buf = new ArrayBuffer(8);
      new DataView(buf).setBigUint64(0, BigInt(v), true);
      return new Uint8Array(buf);
    },
    decode(bytes) {
      return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(0, true);
    },
  },
  f32: {
    byteSize: 4,
    encode(v) {
      const buf = new ArrayBuffer(4);
      new DataView(buf).setFloat32(0, Number(v), true);
      return new Uint8Array(buf);
    },
    decode(bytes) {
      return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getFloat32(0, true);
    },
  },
  f64: {
    byteSize: 8,
    encode(v) {
      const buf = new ArrayBuffer(8);
      new DataView(buf).setFloat64(0, Number(v), true);
      return new Uint8Array(buf);
    },
    decode(bytes) {
      return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getFloat64(0, true);
    },
  },
  bytes: {
    byteSize: -1,
    encode: (v) => toUint8Array(v),
    decode: (b) => new Uint8Array(b),
  },
});

function resolveCodec(spec) {
  if (typeof spec === "string") {
    const c = HookCodecs[spec];
    if (!c) throw new Error(`Unknown HookCodec '${spec}'`);
    return c;
  }
  if (spec && typeof spec.encode === "function" && typeof spec.decode === "function") {
    return spec;
  }
  return HookCodecs.i32;
}

function isRawByteWasmHook(phase, wasmParams, wasmResults) {
  if (!wasmParams || !wasmResults) return false;
  if (wasmResults.length !== 1 || wasmResults[0] !== "i32") return false;
  const expectedLen = phase === HookPhase.BEFORE ? 4 : phase === HookPhase.AROUND ? 5 : 6;
  if (wasmParams.length !== expectedLen) return false;
  return wasmParams.every((t) => t === "i32");
}

function packBytesIntoWasmArgs(valTypes, bytes, startOff) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let off = startOff;
  const out = [];
  for (const vt of valTypes) {
    if (vt === "i32") {
      if (off + 4 > bytes.byteLength) break;
      out.push(view.getInt32(off, true));
      off += 4;
    } else if (vt === "i64") {
      if (off + 8 > bytes.byteLength) break;
      out.push(view.getBigInt64(off, true));
      off += 8;
    } else if (vt === "f32") {
      if (off + 4 > bytes.byteLength) break;
      out.push(view.getFloat32(off, true));
      off += 4;
    } else if (vt === "f64") {
      if (off + 8 > bytes.byteLength) break;
      out.push(view.getFloat64(off, true));
      off += 8;
    } else {
      throw new Error(`Unsupported Wasm value type '${vt}' in hook export`);
    }
  }
  return { args: out, nextOff: off };
}

function unpackWasmResultsToBytes(valTypes, rawResult) {
  if (!valTypes || valTypes.length === 0) return new Uint8Array(0);
  const vals = valTypes.length === 1 ? [rawResult] : Array.isArray(rawResult) ? rawResult : [rawResult];
  let total = 0;
  for (const vt of valTypes) {
    total += vt === "i64" || vt === "f64" ? 8 : 4;
  }
  const buf = new ArrayBuffer(total);
  const view = new DataView(buf);
  let off = 0;
  for (let i = 0; i < valTypes.length; i += 1) {
    const vt = valTypes[i];
    const v = vals[i];
    if (vt === "i32") {
      view.setInt32(off, v | 0, true);
      off += 4;
    } else if (vt === "i64") {
      view.setBigInt64(off, BigInt(v), true);
      off += 8;
    } else if (vt === "f32") {
      view.setFloat32(off, Number(v), true);
      off += 4;
    } else if (vt === "f64") {
      view.setFloat64(off, Number(v), true);
      off += 8;
    } else {
      throw new Error(`Unsupported Wasm result type '${vt}' in hook export`);
    }
  }
  return new Uint8Array(buf);
}

function compareHookOrder(a, b) {
  if (a.depRank !== b.depRank) return a.depRank - b.depRank;
  if (a.priority !== b.priority) return a.priority - b.priority;
  return a.regSeq - b.regSeq;
}

/**
 * Deterministic cross-boundary Hook Chain registry mirroring Layer 1 `/ext/HookRegistry`.
 * Supports JS and multi-mod Wasm `before` / re-entrant `around` (`tess.hook/next`) / `after`
 * interceptors ordered by `(depRank, priority, regSeq)` with owner-scoped cleanup.
 */
export class HookRegistry {
  constructor() {
    this._points = new Map();
    this._entries = [];
    this._activeChains = new Map();
    this._nextRegSeq = 1;
    this._nextHandle = 1;
    this._nextToken = 1;
  }

  definePoint(name, { input = "i32", output = "i32" } = {}) {
    const existing = this._points.get(name);
    if (existing) return existing;
    const pt = {
      name,
      inCodec: resolveCodec(input),
      outCodec: resolveCodec(output),
    };
    this._points.set(name, pt);
    return pt;
  }

  register(pointName, { ownerId = 0, phase = HookPhase.BEFORE, depRank = 0, priority = 0, fn }) {
    if (!this._points.has(pointName)) {
      this.definePoint(pointName);
    }
    if (typeof fn !== "function") {
      throw new TypeError("HookRegistry.register requires a callback function 'fn'");
    }
    const handle = this._nextHandle++;
    const regSeq = this._nextRegSeq++;
    this._entries.push({
      handle,
      pointName,
      ownerId,
      phase,
      depRank,
      priority,
      regSeq,
      kind: "js",
      fn,
    });
    return handle;
  }

  registerWasm(pointName, { ownerId = 0, phase = HookPhase.BEFORE, depRank = 0, priority = 0, guest, exportName }) {
    if (!this._points.has(pointName)) {
      this.definePoint(pointName);
    }
    const handle = this._nextHandle++;
    const regSeq = this._nextRegSeq++;
    this._entries.push({
      handle,
      pointName,
      ownerId,
      phase,
      depRank,
      priority,
      regSeq,
      kind: "wasm",
      guest,
      exportName,
    });
    return handle;
  }

  unregister(handle) {
    const idx = this._entries.findIndex((e) => e.handle === handle);
    if (idx < 0) return false;
    this._entries.splice(idx, 1);
    return true;
  }

  removeOwner(ownerId) {
    const before = this._entries.length;
    this._entries = this._entries.filter((e) => e.ownerId !== ownerId);
    return before - this._entries.length;
  }

  countByOwner(ownerId) {
    return this._entries.filter((e) => e.ownerId === ownerId).length;
  }

  countForPoint(pointName) {
    return this._entries.filter((e) => e.pointName === pointName).length;
  }

  /**
   * Create the `"tess.hook"` import object (`{ next }`) bound to a guest reference accessor.
   *
   * @param {() => TessHostInstance|null} getGuest
   */
  createHookImport(getGuest) {
    return {
      next: (chainToken, inPtr, inLen, outPtr, outLen) => {
        const guest = getGuest();
        const mem = guest?.exports?.memory;
        if (!mem) {
          throw new Error("tess.hook/next caller missing default 'memory' export");
        }
        const tok = chainToken >>> 0;
        const ip = inPtr >>> 0;
        const il = inLen >>> 0;
        const op = outPtr >>> 0;
        const ol = outLen >>> 0;

        // Copy input out of guest Memory 0 before stepping (nested calls may grow memory)
        const inBytes = il > 0 ? new Uint8Array(mem.buffer, ip, il).slice() : new Uint8Array(0);
        const outBytes = this._stepAroundBytes(tok, inBytes);

        // Re-fetch live guest Memory 0 buffer after nested dispatch
        const liveMem = guest.exports.memory;
        const copyLen = Math.min(outBytes.length, ol);
        if (copyLen > 0) {
          new Uint8Array(liveMem.buffer, op, copyLen).set(outBytes.subarray(0, copyLen));
        }
        return outBytes.length >>> 0;
      },
    };
  }

  _invokeWasmEntry(entry, phase, chainToken, inBytes, extraBytes, outHintSize) {
    const guest = entry.guest;
    const fn = guest?.exports?.[entry.exportName];
    if (typeof fn !== "function") {
      throw new Error(`Wasm guest missing hook export '${entry.exportName}'`);
    }
    const expInfo = findManifestExport(guest.abi, entry.exportName);
    const wps = expInfo?.wasm_params ?? null;
    const wrs = expInfo?.wasm_results ?? null;

    if (isRawByteWasmHook(phase, wps, wrs)) {
      const mark = guest.saveScratch();
      try {
        const inPtr = inBytes.length > 0 ? guest.allocScratch(inBytes.length, 8) : 0;
        if (inBytes.length > 0) guest.writeMem0(inPtr, inBytes);
        const outCap = Math.max(outHintSize, inBytes.length, extraBytes.length, 64);
        const outPtr = guest.allocScratch(outCap, 8);
        let written = 0;
        if (phase === HookPhase.BEFORE) {
          written = fn(inPtr, inBytes.length, outPtr, outCap) >>> 0;
        } else if (phase === HookPhase.AROUND) {
          written = fn(chainToken >>> 0, inPtr, inBytes.length, outPtr, outCap) >>> 0;
        } else {
          const exPtr = extraBytes.length > 0 ? guest.allocScratch(extraBytes.length, 8) : 0;
          if (extraBytes.length > 0) guest.writeMem0(exPtr, extraBytes);
          written = fn(inPtr, inBytes.length, exPtr, extraBytes.length, outPtr, outCap) >>> 0;
        }
        return guest.readMem0(outPtr, Math.min(written, outCap));
      } finally {
        guest.resetScratch(mark);
      }
    }

    // Typed scalar / flat-struct export ABI
    const callArgs = [];
    let paramIdx = 0;
    if (phase === HookPhase.AROUND) {
      callArgs.push(chainToken >>> 0);
      paramIdx = 1;
    }

    if (wps && wps.length > paramIdx) {
      const remTypes = wps.slice(paramIdx);
      const { args: inArgs } = packBytesIntoWasmArgs(remTypes, inBytes, 0);
      callArgs.push(...inArgs);
      if (phase === HookPhase.AFTER) {
        const exTypes = remTypes.slice(inArgs.length);
        const { args: exArgs } = packBytesIntoWasmArgs(exTypes, extraBytes, 0);
        callArgs.push(...exArgs);
      }
    }

    const rawRes = fn(...callArgs);
    return unpackWasmResultsToBytes(wrs ?? (rawRes === undefined ? [] : ["i32"]), rawRes);
  }

  _stepAroundBytes(token, inBytes) {
    const frame = this._activeChains.get(token);
    if (!frame) {
      throw new Error(`Invalid or inactive HookNext chain token: ${token}`);
    }
    if (frame.depth >= MAX_HOOK_NESTING_DEPTH) {
      throw new Error("Hook around recursion limit exceeded");
    }

    const idx = frame.nextIdx;
    if (idx >= frame.arounds.length) {
      const typedIn = frame.point.inCodec.decode(inBytes);
      const typedOut = frame.baseFn(typedIn);
      return frame.point.outCodec.encode(typedOut);
    }

    const entry = frame.arounds[idx];
    frame.nextIdx = idx + 1;
    frame.depth += 1;
    try {
      if (entry.kind === "js") {
        const typedIn = frame.point.inCodec.decode(inBytes);
        const nextFn = (nextInput) => {
          const nextInBytes = frame.point.inCodec.encode(nextInput);
          const nextOutBytes = this._stepAroundBytes(token, nextInBytes);
          return frame.point.outCodec.decode(nextOutBytes);
        };
        const outVal = entry.fn(nextFn, typedIn);
        return frame.point.outCodec.encode(outVal);
      }
      return this._invokeWasmEntry(
        entry,
        HookPhase.AROUND,
        token,
        inBytes,
        new Uint8Array(0),
        Math.max(frame.point.outCodec.byteSize, 0),
      );
    } finally {
      frame.nextIdx = idx;
      frame.depth -= 1;
    }
  }

  invoke(pointName, baseFn, input) {
    const point = this._points.get(pointName) ?? this.definePoint(pointName);
    const befores = this._entries
      .filter((e) => e.pointName === pointName && e.phase === HookPhase.BEFORE)
      .sort(compareHookOrder);
    const arounds = this._entries
      .filter((e) => e.pointName === pointName && e.phase === HookPhase.AROUND)
      .sort(compareHookOrder);
    const afters = this._entries
      .filter((e) => e.pointName === pointName && e.phase === HookPhase.AFTER)
      .sort(compareHookOrder);

    let curInBytes = point.inCodec.encode(input);
    for (const entry of befores) {
      if (entry.kind === "js") {
        const nextIn = entry.fn(point.inCodec.decode(curInBytes));
        curInBytes = point.inCodec.encode(nextIn);
      } else {
        curInBytes = this._invokeWasmEntry(
          entry,
          HookPhase.BEFORE,
          0,
          curInBytes,
          new Uint8Array(0),
          Math.max(point.inCodec.byteSize, curInBytes.length),
        );
      }
    }

    const token = this._nextToken;
    this._nextToken = token === 0xffffffff ? 1 : token + 1;
    this._activeChains.set(token, {
      token,
      point,
      baseFn,
      arounds,
      nextIdx: 0,
      depth: 0,
    });

    let curOutBytes;
    try {
      curOutBytes = this._stepAroundBytes(token, curInBytes);
    } finally {
      this._activeChains.delete(token);
    }

    for (const entry of afters) {
      if (entry.kind === "js") {
        const nextOut = entry.fn(point.inCodec.decode(curInBytes), point.outCodec.decode(curOutBytes));
        curOutBytes = point.outCodec.encode(nextOut);
      } else {
        curOutBytes = this._invokeWasmEntry(
          entry,
          HookPhase.AFTER,
          0,
          curInBytes,
          curOutBytes,
          Math.max(point.outCodec.byteSize, curOutBytes.length),
        );
      }
    }

    return point.outCodec.decode(curOutBytes);
  }
}

function alignForward(v, align) {
  const a = align > 0 ? align : 1;
  return (v + (a - 1)) & ~(a - 1);
}

function resolveScratchBase(exportsObj) {
  const hb = exportsObj?.__heap_base;
  if (hb instanceof WebAssembly.Global) {
    return alignForward(Number(hb.value) >>> 0, 16);
  }
  if (typeof hb === "number") {
    return alignForward(hb >>> 0, 16);
  }
  return 65536;
}

function captureGuestState(guest) {
  const exp = guest.abi ? findManifestExport(guest.abi, "export_state") : null;
  if (typeof guest.exports?.export_state !== "function") return null;
  const wrs = exp?.wasm_results ?? [];
  const raw = guest.exports.export_state();
  if (wrs.length === 2 && wrs[0] === "i32" && wrs[1] === "i32") {
    const [ptr, len] = raw;
    return { kind: "bytes", bytes: guest.readMem0(ptr >>> 0, len >>> 0) };
  }
  if (Array.isArray(raw) && raw.length === 2) {
    return { kind: "bytes", bytes: guest.readMem0(raw[0] >>> 0, raw[1] >>> 0) };
  }
  if (raw !== undefined) {
    return { kind: "scalar", value: raw };
  }
  return null;
}

function restoreGuestState(guest, saved) {
  if (!saved || typeof guest.exports?.import_state !== "function") return;
  const imp = guest.abi ? findManifestExport(guest.abi, "import_state") : null;
  const wps = imp?.wasm_params ?? [];
  if (saved.kind === "bytes" && (wps.length === 0 || (wps.length === 2 && wps[0] === "i32" && wps[1] === "i32"))) {
    const mark = guest.saveScratch();
    try {
      const len = saved.bytes.length;
      const ptr = len > 0 ? guest.allocScratch(len, 8) : 0;
      if (len > 0) guest.writeMem0(ptr, saved.bytes);
      guest.exports.import_state(ptr, len);
    } finally {
      guest.resetScratch(mark);
    }
  } else if (saved.kind === "scalar") {
    guest.exports.import_state(saved.value);
  }
}

export class TessHostInstance {
  constructor(instance, abi, importedMemories = {}, extraImports = {}, ownerId = 0) {
    this.instance = instance;
    this.exports = instance.exports;
    this.abi = abi;
    this.importedMemories = importedMemories;
    this.extraImports = extraImports;
    this.ownerId = ownerId;
    this.generation = 1;
    this.scratchBase = resolveScratchBase(instance.exports);
    this.scratchCursor = this.scratchBase;
  }

  /**
   * Instantiates a Tess Wasm guest bound to persistent host-owned `WebAssembly.Memory` objects.
   * Automatically extracts embedded `tess.abi` custom section when `abiJson` is omitted.
   *
   * @param {Uint8Array|ArrayBuffer} wasmBytes
   * @param {object|string|null} [abiJson]
   * @param {Record<string, Record<string, WebAssembly.Memory>>} [importedMemories]
   * @param {Record<string, Record<string, any>>} [extraImports]
   */
  static async create(wasmBytes, abiJson = null, importedMemories = {}, extraImports = {}) {
    const abi = normalizeAbi(wasmBytes, abiJson);
    const importObj = TessHostInstance._buildImportObject(importedMemories, extraImports);
    const { instance } = await WebAssembly.instantiate(wasmBytes, importObj);
    const host = new TessHostInstance(instance, abi, importedMemories, extraImports);
    const loadHook = resolveLoadHookName(abi, instance.exports);
    if (loadHook && typeof instance.exports[loadHook] === "function") {
      instance.exports[loadHook]();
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
    const report = validateReload(oldAbi, newAbi);
    if (!report.ok) {
      throw new Error(formatValidationError("ABI reload compatibility error", report));
    }
  }

  saveScratch() {
    return this.scratchCursor;
  }

  resetScratch(mark) {
    this.scratchCursor = mark;
  }

  allocScratch(byteLen, align = 8) {
    const mem = this.exports?.memory;
    if (!mem) throw new Error("Guest missing default 'memory' export");
    const off = alignForward(this.scratchCursor, align);
    const endOff = off + byteLen;
    if (endOff > mem.buffer.byteLength) {
      const neededPages = Math.ceil((endOff - mem.buffer.byteLength) / 65536);
      mem.grow(neededPages);
    }
    this.scratchCursor = endOff;
    return off;
  }

  writeMem0(offset, src) {
    const bytes = toUint8Array(src);
    if (bytes.length === 0) return;
    const mem = this.exports?.memory;
    if (!mem) throw new Error("Guest missing default 'memory' export");
    new Uint8Array(mem.buffer, offset >>> 0, bytes.length).set(bytes);
  }

  readMem0(offset, len) {
    if (len === 0) return new Uint8Array(0);
    const mem = this.exports?.memory;
    if (!mem) throw new Error("Guest missing default 'memory' export");
    return new Uint8Array(mem.buffer, offset >>> 0, len >>> 0).slice();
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
   * Guest-local Memory 0 resets cleanly; `export_state`, `on_unload`, `import_state`, and
   * `on_reload`/`on_load`/`on_init` lifecycle hooks run if exported.
   */
  async reload(newWasmBytes, newAbiJson = null) {
    const newAbi = normalizeAbi(newWasmBytes, newAbiJson);
    if (this.abi && newAbi) {
      TessHostInstance.verifyReloadCompatible(this.abi, newAbi);
    }
    const newModule = await WebAssembly.compile(newWasmBytes);
    const importObj = TessHostInstance._buildImportObject(this.importedMemories, this.extraImports);
    const newInstance = await WebAssembly.instantiate(newModule, importObj);

    const saved = captureGuestState(this);
    if (typeof this.exports.on_unload === "function") {
      try {
        this.exports.on_unload();
      } catch {
        // Best-effort unload so reload completes
      }
    }

    this.instance = newInstance;
    this.exports = newInstance.exports;
    if (newAbi) this.abi = newAbi;
    this.generation += 1;
    this.scratchBase = resolveScratchBase(newInstance.exports);
    this.scratchCursor = this.scratchBase;

    restoreGuestState(this, saved);

    const reloadHook = resolveReloadHookName(this.abi, this.exports);
    if (reloadHook && typeof this.exports[reloadHook] === "function") {
      this.exports[reloadHook]();
    }
  }
}

function isByteSliceParam(p) {
  if (!p || p.repr !== "pair" || typeof p.type !== "string") return false;
  return /^slice<.*,\s*u8>$/i.test(p.type) || p.type.includes("slice U8");
}

function wrapCapOpWithMarshaling(fn, opDesc, getGuest, options = {}) {
  const decodeSlices = options.decodeSlices ?? true;
  const decodeStrings = options.decodeStrings ?? false;
  const params = opDesc?.params ?? [];
  const hasSliceParam = decodeSlices && params.some(isByteSliceParam);
  if (!hasSliceParam) return fn;

  const memByParam = new Map();
  for (const m of opDesc?.memories ?? []) {
    if (!m.is_result) memByParam.set(m.param_index, m.name);
  }

  return (...rawArgs) => {
    const guest = getGuest();
    const marshaled = [];
    let wi = 0;
    for (let pi = 0; pi < params.length; pi += 1) {
      const p = params[pi];
      if (p.repr === "void") {
        continue;
      } else if (isByteSliceParam(p)) {
        const ptr = rawArgs[wi] >>> 0;
        const len = rawArgs[wi + 1] >>> 0;
        wi += 2;
        const memName = memByParam.get(pi) ?? "memory";
        const mem = guest?.exports?.[memName] ?? guest?.exports?.memory;
        if (!mem) throw new Error(`Guest missing memory '${memName}' for slice parameter`);
        const slice = len > 0 ? new Uint8Array(mem.buffer, ptr, len) : new Uint8Array(0);
        marshaled.push(decodeStrings ? TEXT_DECODER.decode(slice) : slice);
      } else if (p.repr === "pair") {
        marshaled.push([rawArgs[wi], rawArgs[wi + 1]]);
        wi += 2;
      } else if (p.repr === "flat_mem") {
        const n = (p.flat_atoms ?? []).length;
        for (let k = 0; k < n; k += 1) {
          marshaled.push(rawArgs[wi + k]);
        }
        wi += n;
      } else {
        marshaled.push(rawArgs[wi]);
        wi += 1;
      }
    }
    return fn(...marshaled);
  };
}

/**
 * Declarative JS/WebAssembly host `EnvBuilder` mirroring native `/tess/embed` `EnvBuilder`.
 * Validates Schema v2 `tess.abi` manifests against `.allow` / `.deny` / `.mock` / `.attenuate`
 * policies, wires re-entrant `tess.hook/next` chains, and manages atomic hot-reload.
 */
export class EnvBuilder {
  constructor() {
    this._capRules = new Map();
    this._memRules = new Map();
    this._providedFuncs = new Map();
    this._providedMemories = new Map();
    this._expectedTypes = new Map();
    this._hooks = null;
    this._allowTessHook = true;
    this._allowTessRt = false;
  }

  attachHooks(hookRegistry) {
    this._hooks = hookRegistry;
    this._allowTessHook = true;
    return this;
  }

  allowTessRt(enabled = true) {
    this._allowTessRt = enabled;
    return this;
  }

  provideFunc(modName, symName, fn, sig = {}) {
    if (!this._capRules.has(modName)) {
      this._capRules.set(modName, { policy: CapPolicy.ALLOW, reason: "" });
    }
    this._providedFuncs.set(`${modName}/${symName}`, {
      modName,
      symName,
      fn,
      raw: true,
      wasmParams: sig.wasmParams ?? null,
      wasmResults: sig.wasmResults ?? null,
      options: {},
    });
    return this;
  }

  provide(abiName, opNameOrMap, fnOrOptions = null, options = {}) {
    if (!this._capRules.has(abiName)) {
      this._capRules.set(abiName, { policy: CapPolicy.ALLOW, reason: "" });
    }
    if (typeof opNameOrMap === "object" && opNameOrMap !== null) {
      const opts = fnOrOptions ?? {};
      for (const [op, fn] of Object.entries(opNameOrMap)) {
        this._providedFuncs.set(`${abiName}/${op}`, {
          modName: abiName,
          symName: op,
          fn,
          raw: false,
          wasmParams: null,
          wasmResults: null,
          options: opts,
        });
      }
      return this;
    }
    this._providedFuncs.set(`${abiName}/${opNameOrMap}`, {
      modName: abiName,
      symName: opNameOrMap,
      fn: fnOrOptions,
      raw: false,
      wasmParams: options.wasmParams ?? null,
      wasmResults: options.wasmResults ?? null,
      options,
    });
    return this;
  }

  provideGuestForward(abiName, opName, providerGuest, exportName, { wasmParams = null, wasmResults = null, sliceSlotMask = 0 } = {}) {
    const providerFn = providerGuest?.exports?.[exportName];
    if (typeof providerFn !== "function") {
      throw new Error(`provider guest missing export '${exportName}'`);
    }
    if (!this._capRules.has(abiName)) {
      this._capRules.set(abiName, { policy: CapPolicy.ALLOW, reason: "" });
    }
    this._providedFuncs.set(`${abiName}/${opName}`, {
      modName: abiName,
      symName: opName,
      raw: false,
      wasmParams,
      wasmResults,
      crossGuest: { providerGuest, providerFn, exportName, sliceSlotMask },
      fn: null,
      options: {},
    });
    return this;
  }

  wireCapabilityFromGuest(abiName, providerGuest, consumerAbi) {
    const cap = (consumerAbi?.capabilities ?? []).find((c) => c.abi_name === abiName);
    if (!cap) return 0;
    const defMem = (consumerAbi?.memories?.defined ?? []).find((m) => m.is_default);
    const defMemIdx = defMem ? defMem.wasm_index : 0;
    const providerExports = providerGuest?.abi?.functions?.exported ?? [];
    const prefix = `${abiName.replace(/[.\-/]/g, "_")}_`;

    let wired = 0;
    for (const op of cap.ops ?? []) {
      const pexp =
        providerExports.find((e) => e.name === op.op) ??
        providerExports.find((e) => e.name === `${prefix}${op.op}`);
      if (!pexp) {
        throw new Error(`provider guest missing required capability export for '${abiName}/${op.op}'`);
      }
      const pParams = pexp.wasm_params ?? [];
      const pResults = pexp.wasm_results ?? [];
      const cParams = op.wasm_params ?? [];
      const cResults = op.wasm_results ?? [];
      if (
        pParams.length !== cParams.length ||
        pResults.length !== cResults.length ||
        pParams.some((v, i) => v !== cParams[i]) ||
        pResults.some((v, i) => v !== cResults[i])
      ) {
        throw new Error(`signature mismatch wiring '${abiName}/${op.op}' to '${pexp.name}'`);
      }
      let sliceSlotMask = 0;
      let priorSlices = 0;
      for (const pm of op.memories ?? []) {
        if (!pm.is_result && pm.wasm_index === defMemIdx) {
          const slot = (pm.param_index ?? 0) + priorSlices;
          if (slot + 1 < cParams.length && cParams[slot] === "i32" && cParams[slot + 1] === "i32" && slot < 31) {
            sliceSlotMask |= 1 << slot;
            priorSlices++;
          }
        }
      }
      this.provideGuestForward(op.module, op.symbol, providerGuest, pexp.name, {
        wasmParams: cParams,
        wasmResults: cResults,
        sliceSlotMask,
      });
      wired++;
    }
    return wired;
  }

  provideMemory(modName, symName, memory, { maxAccess = MemAccess.READ_WRITE, maxPages = null } = {}) {
    const key = `${modName}/${symName}`;
    this._memRules.set(key, {
      policy: CapPolicy.ALLOW,
      maxAccess,
      maxPages,
      reason: "",
    });
    this._providedMemories.set(key, { modName, symName, memory });
    return this;
  }

  deny(abiName, reason = "") {
    this._capRules.set(abiName, { policy: CapPolicy.DENY, reason });
    return this;
  }

  denyMemory(modName, symName, reason = "") {
    const key = `${modName}/${symName}`;
    this._memRules.set(key, {
      policy: CapPolicy.DENY,
      maxAccess: MemAccess.NONE,
      maxPages: null,
      reason,
    });
    return this;
  }

  mock(abiName, overrides = {}, options = {}) {
    this._capRules.set(abiName, { policy: CapPolicy.MOCK, reason: "" });
    for (const [op, fn] of Object.entries(overrides)) {
      this._providedFuncs.set(`${abiName}/${op}`, {
        modName: abiName,
        symName: op,
        fn,
        raw: false,
        wasmParams: null,
        wasmResults: null,
        options,
      });
    }
    return this;
  }

  attenuate(abiName, opNameOrMap, fnOrOptions = null, options = {}) {
    this._capRules.set(abiName, { policy: CapPolicy.ATTENUATE, reason: "" });
    if (typeof opNameOrMap === "object" && opNameOrMap !== null) {
      const opts = fnOrOptions ?? {};
      for (const [op, fn] of Object.entries(opNameOrMap)) {
        this._providedFuncs.set(`${abiName}/${op}`, {
          modName: abiName,
          symName: op,
          fn,
          raw: false,
          wasmParams: null,
          wasmResults: null,
          options: opts,
        });
      }
      return this;
    }
    this._providedFuncs.set(`${abiName}/${opNameOrMap}`, {
      modName: abiName,
      symName: opNameOrMap,
      fn: fnOrOptions,
      raw: false,
      wasmParams: options.wasmParams ?? null,
      wasmResults: options.wasmResults ?? null,
      options,
    });
    return this;
  }

  attenuateMemory(modName, symName, maxAccess) {
    const key = `${modName}/${symName}`;
    const existing = this._memRules.get(key);
    this._memRules.set(key, {
      policy: CapPolicy.ATTENUATE,
      maxAccess,
      maxPages: existing?.maxPages ?? null,
      reason: "",
    });
    return this;
  }

  expectType(name, { layoutHash = null, sizeBytes = null, alignBytes = null } = {}) {
    this._expectedTypes.set(name, { layoutHash, sizeBytes, alignBytes });
    return this;
  }

  validateManifest(abi) {
    return validateManifest(abi, {
      capRules: this._capRules,
      memRules: this._memRules,
      providedFuncs: this._providedFuncs,
      expectedTypes: this._expectedTypes,
      allowTessHook: this._allowTessHook,
      allowTessRt: this._allowTessRt,
    });
  }

  _buildImportsForGuest(abi, getGuest) {
    const importedMemories = {};
    const extraImports = {};

    for (const [key, entry] of this._providedMemories.entries()) {
      const rule = this._memRules.get(key);
      if (rule?.policy === CapPolicy.DENY) continue;
      if (!importedMemories[entry.modName]) importedMemories[entry.modName] = {};
      importedMemories[entry.modName][entry.symName] = entry.memory;
    }

    const capOpLookup = new Map();
    for (const cap of abi?.capabilities ?? []) {
      for (const op of cap.ops ?? []) {
        capOpLookup.set(`${op.module}/${op.symbol}`, op);
      }
    }

    for (const [key, pf] of this._providedFuncs.entries()) {
      const rule = this._capRules.get(pf.modName);
      if (rule?.policy === CapPolicy.DENY) continue;
      if (!extraImports[pf.modName]) extraImports[pf.modName] = {};
      const opDesc = capOpLookup.get(key) ?? null;
      if (pf.crossGuest) {
        const { providerGuest, providerFn, sliceSlotMask } = pf.crossGuest;
        extraImports[pf.modName][pf.symName] = (...rawArgs) => {
          if (!sliceSlotMask) return providerFn(...rawArgs);
          const consumerGuest = getGuest();
          const args = rawArgs.slice();
          const mark = providerGuest.saveScratch();
          try {
            let si = 0;
            while (si + 1 < args.length && si < 31) {
              if ((sliceSlotMask & (1 << si)) !== 0) {
                const cOff = args[si] >>> 0;
                const cLen = args[si + 1] >>> 0;
                if (cLen > 0) {
                  const bytes = consumerGuest.readMem0(cOff, cLen);
                  const pOff = providerGuest.allocScratch(cLen, 8);
                  providerGuest.writeMem0(pOff, bytes);
                  args[si] = pOff;
                } else {
                  args[si] = 0;
                }
                si += 2;
              } else {
                si += 1;
              }
            }
            return providerFn(...args);
          } finally {
            providerGuest.resetScratch(mark);
          }
        };
      } else {
        extraImports[pf.modName][pf.symName] = pf.raw
          ? pf.fn
          : wrapCapOpWithMarshaling(pf.fn, opDesc, getGuest, pf.options);
      }
    }

    if (this._hooks && !this._providedFuncs.has("tess.hook/next")) {
      extraImports["tess.hook"] = {
        ...(extraImports["tess.hook"] ?? {}),
        ...this._hooks.createHookImport(getGuest),
      };
    }

    // Auto-generate zero-returning stubs for any `.mock` capability ops or imports not explicitly overridden
    for (const cap of abi?.capabilities ?? []) {
      const rule = this._capRules.get(cap.abi_name);
      if (rule?.policy !== CapPolicy.MOCK) continue;
      for (const op of cap.ops ?? []) {
        const key = `${op.module}/${op.symbol}`;
        if (!this._providedFuncs.has(key)) {
          if (!extraImports[op.module]) extraImports[op.module] = {};
          extraImports[op.module][op.symbol] = makeMockStub(op.wasm_results);
        }
      }
    }
    for (const imf of abi?.functions?.imported ?? []) {
      const rule = this._capRules.get(imf.module);
      if (rule?.policy !== CapPolicy.MOCK) continue;
      const key = `${imf.module}/${imf.symbol}`;
      if (!this._providedFuncs.has(key)) {
        if (!extraImports[imf.module]) extraImports[imf.module] = {};
        extraImports[imf.module][imf.symbol] = makeMockStub(imf.wasm_results);
      }
    }

    return { importedMemories, extraImports };
  }

  async instantiate(wasmBytes, { abiJson = null, ownerId = 0 } = {}) {
    const abi = normalizeAbi(wasmBytes, abiJson);
    const report = this.validateManifest(abi);
    if (!report.ok) {
      throw new Error(formatValidationError("Manifest validation failed", report));
    }

    let guestRef = null;
    const { importedMemories, extraImports } = this._buildImportsForGuest(abi, () => guestRef);
    const importObj = TessHostInstance._buildImportObject(importedMemories, extraImports);
    const { instance } = await WebAssembly.instantiate(wasmBytes, importObj);
    const guest = new TessHostInstance(instance, abi, importedMemories, extraImports, ownerId);
    guestRef = guest;

    const loadHook = resolveLoadHookName(abi, instance.exports);
    if (loadHook && typeof instance.exports[loadHook] === "function") {
      instance.exports[loadHook]();
    }
    return guest;
  }

  async reload(guest, newWasmBytes, { abiJson = null } = {}) {
    const newAbi = normalizeAbi(newWasmBytes, abiJson);
    const reloadReport = validateReload(guest.abi, newAbi);
    if (!reloadReport.ok) {
      throw new Error(formatValidationError("Reload validation failed", reloadReport));
    }
    const policyReport = this.validateManifest(newAbi);
    if (!policyReport.ok) {
      throw new Error(formatValidationError("Reload policy validation failed", policyReport));
    }

    const newModule = await WebAssembly.compile(newWasmBytes);
    const { importedMemories, extraImports } = this._buildImportsForGuest(newAbi, () => guest);
    const importObj = TessHostInstance._buildImportObject(importedMemories, extraImports);
    const newInstance = await WebAssembly.instantiate(newModule, importObj);

    const saved = captureGuestState(guest);
    if (typeof guest.exports.on_unload === "function") {
      try {
        guest.exports.on_unload();
      } catch {
        // Best-effort unload so reload completes
      }
    }

    if (this._hooks && guest.ownerId !== 0) {
      this._hooks.removeOwner(guest.ownerId);
    }

    guest.instance = newInstance;
    guest.exports = newInstance.exports;
    guest.abi = newAbi;
    guest.importedMemories = importedMemories;
    guest.extraImports = extraImports;
    guest.generation += 1;
    guest.scratchBase = resolveScratchBase(newInstance.exports);
    guest.scratchCursor = guest.scratchBase;

    restoreGuestState(guest, saved);

    const reloadHook = resolveReloadHookName(guest.abi, guest.exports);
    if (reloadHook && typeof guest.exports[reloadHook] === "function") {
      guest.exports[reloadHook]();
    }
    return guest;
  }
}
