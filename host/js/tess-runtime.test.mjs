import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  readCustomSection,
  readAbiManifest,
  readShadersSection,
  readModSection,
  CapPolicy,
  MemAccess,
  ValidationIssueKind,
  HookPhase,
  HookRegistry,
  EnvBuilder,
  TessHostInstance,
} from "./tess-runtime.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const tessDir = path.resolve(__dirname, "../..");
const stdDir = path.resolve(tessDir, "../base");

function resolveTessBin() {
  if (process.env.TESS_BIN) return process.env.TESS_BIN;
  const prod = path.join(tessDir, "tess-out/bin/tess");
  if (fs.existsSync(prod)) return prod;
  const min = path.join(tessDir, "tess-out/bin/tess-min");
  if (fs.existsSync(min)) return min;
  throw new Error("Cannot locate tess binary (build tess or tess-min first, or set TESS_BIN)");
}

const tessBin = resolveTessBin();
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tess-js-rt-"));

test.after(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function compileWasm(name, source) {
  const srcPath = path.join(tmpDir, `${name}.tess`);
  const wasmPath = path.join(tmpDir, `${name}.wasm`);
  fs.writeFileSync(srcPath, source, "utf8");
  execFileSync(
    tessBin,
    ["build", "--target=wasm32", "--stdlib-root", stdDir, "-o", wasmPath, srcPath],
    { cwd: tessDir, stdio: "pipe" },
  );
  return fs.readFileSync(wasmPath);
}

test("readCustomSection, Schema v2 validation, and EnvBuilder policies (allow/deny/mock/attenuate/layout)", async () => {
  const guestSrc = `
SharedVec = newtype struct {
    .x: I32 = 0
    .y: I32 = 0
}

Log = effect [/attr/abi "app.log"].
    info : fun msg: ptr $R slice U8 -> () with [/mem/Read R]
    sum_vec : fun v: SharedVec -> I32

Math = effect [/attr/abi "app.math"].
    add : fun a: I32, b: I32 -> I32

Telemetry = effect [/attr/abi "app.telemetry"].
    record : fun code: I32 -> I32

Ecs = external "ecs"/"world" [/attr/minPages 1] Region

public run_guest = fun p: ptr Ecs I32 -> I32 with [Log, Math, Telemetry, /mem/ReadWrite Ecs].
    Log.info "hello-world"
    v_sum = Log.sum_vec SharedVec{ .x = 3, .y = 7 }
    m_sum = Math.add 10 5
    t_val = Telemetry.record 99
    cur = p.*
    p.* <- cur + 1
    v_sum + m_sum + t_val + cur
`;

  const wasmBytes = compileWasm("js_policy_guest", guestSrc);
  assert.ok(readCustomSection(wasmBytes, "tess.abi") instanceof Uint8Array);
  assert.equal(readCustomSection(wasmBytes, "nonexistent.section"), null);

  const abi = readAbiManifest(wasmBytes);
  assert.equal(abi.schema_version, 2);
  assert.ok(abi.capabilities.some((c) => c.abi_name === "app.log"));
  assert.ok(abi.capabilities.some((c) => c.abi_name === "app.telemetry"));

  const ecsMem = new WebAssembly.Memory({ initial: 1, maximum: 4 });
  const logs = [];

  // 1. Deny policy rejects instantiation
  const denyBuilder = new EnvBuilder()
    .provide("app.log", { info: () => {}, sum_vec: (x, y) => x * 10 + y }, { decodeStrings: true })
    .provide("app.math", "add", (a, b) => a + b)
    .deny("app.telemetry", "telemetry disabled")
    .provideMemory("ecs", "world", ecsMem, { maxAccess: MemAccess.READ_WRITE, maxPages: 4 });

  const denyRep = denyBuilder.validateManifest(abi);
  assert.equal(denyRep.ok, false);
  assert.ok(denyRep.issues.some((i) => i.kind === ValidationIssueKind.DENIED_CAPABILITY));
  await assert.rejects(() => denyBuilder.instantiate(wasmBytes), /denied_capability/);

  // 2. Read-only memory attenuation rejects read_write guest
  const roBuilder = new EnvBuilder()
    .provide("app.log", { info: () => {}, sum_vec: (x, y) => x * 10 + y })
    .provide("app.math", "add", (a, b) => a + b)
    .mock("app.telemetry")
    .provideMemory("ecs", "world", ecsMem, { maxAccess: MemAccess.READ_WRITE, maxPages: 4 })
    .attenuateMemory("ecs", "world", MemAccess.READ);

  const roRep = roBuilder.validateManifest(abi);
  assert.equal(roRep.ok, false);
  assert.ok(roRep.issues.some((i) => i.kind === ValidationIssueKind.MEMORY_ACCESS_VIOLATION));

  // 3. Layout hash mismatch check
  const badHashBuilder = new EnvBuilder()
    .provide("app.log", { info: () => {}, sum_vec: (x, y) => x * 10 + y })
    .provide("app.math", "add", (a, b) => a + b)
    .mock("app.telemetry")
    .provideMemory("ecs", "world", ecsMem)
    .expectType("SharedVec", { layoutHash: "0xdeadbeefcafebabe" });

  const badHashRep = badHashBuilder.validateManifest(abi);
  assert.equal(badHashRep.ok, false);
  assert.ok(badHashRep.issues.some((i) => i.kind === ValidationIssueKind.LAYOUT_HASH_MISMATCH));

  // 4. Attenuated logger + auto-mocked telemetry + valid SharedVec hash runs cleanly
  const sharedVecEntry = abi.types.find((t) => t.name === "SharedVec");
  assert.ok(sharedVecEntry);
  const okBuilder = new EnvBuilder()
    .attenuate(
      "app.log",
      {
        info: (msg) => logs.push(`[att]${msg.slice(0, 4)}`),
        sum_vec: (x, y) => x * 10 + y,
      },
      { decodeStrings: true },
    )
    .provide("app.math", "add", (a, b) => a + b)
    .mock("app.telemetry")
    .provideMemory("ecs", "world", ecsMem, { maxAccess: MemAccess.READ_WRITE, maxPages: 4 })
    .expectType("SharedVec", {
      layoutHash: sharedVecEntry.layout_hash,
      sizeBytes: sharedVecEntry.size_bytes,
      alignBytes: sharedVecEntry.align_bytes,
    });

  const guest = await okBuilder.instantiate(wasmBytes, { ownerId: 1 });
  const ecsView = guest.memoryView("ecs", "world", Int32Array, 1, 16);
  ecsView[0] = 100;

  const out = guest.exports.run_guest(16);
  assert.equal(out, 152);
  assert.deepEqual(logs, ["[att]hell"]);
  assert.equal(ecsView[0], 101);
  assert.equal(CapPolicy.MOCK, "mock");
});

test("Re-entrant multi-mod before/around/after Hook Chains across JS + Wasm Mod A + Wasm Mod B", async () => {
  const modASrc = `
public a_before = fun x: I32 -> I32.
    x + 3

public a_around = fun tok: U32, x: I32 -> I32 with [/ext/HookNext].
    r = /ext/callNext I32 tok (x * 2)
    r + 10

public a_short = fun _tok: U32, x: I32 -> I32 with [/ext/HookNext].
    x + 700
`;

  const modBSrc = `
public b_around = fun tok: U32, x: I32 -> I32 with [/ext/HookNext].
    r = /ext/callNext I32 tok (x + 5)
    r * 3

public b_after = fun inp: I32, out: I32 -> I32.
    out + inp
`;

  const wasmA = compileWasm("js_hook_mod_a", modASrc);
  const wasmB = compileWasm("js_hook_mod_b", modBSrc);

  const hooks = new HookRegistry();
  hooks.definePoint("pipeline.eval", { input: "i32", output: "i32" });

  const builder = new EnvBuilder().attachHooks(hooks);
  const guestA = await builder.instantiate(wasmA, { ownerId: 101 });
  const guestB = await builder.instantiate(wasmB, { ownerId: 102 });

  // Deliberately register out of order to verify (depRank, priority, regSeq) sorting
  hooks.registerWasm("pipeline.eval", { ownerId: 101, phase: HookPhase.BEFORE, depRank: 1, priority: 0, guest: guestA, exportName: "a_before" });
  hooks.register("pipeline.eval", { ownerId: 100, phase: HookPhase.BEFORE, depRank: 0, priority: 0, fn: (x) => x + 1 });

  hooks.registerWasm("pipeline.eval", { ownerId: 102, phase: HookPhase.AROUND, depRank: 2, priority: 0, guest: guestB, exportName: "b_around" });
  hooks.registerWasm("pipeline.eval", { ownerId: 101, phase: HookPhase.AROUND, depRank: 0, priority: 0, guest: guestA, exportName: "a_around" });
  hooks.register("pipeline.eval", { ownerId: 100, phase: HookPhase.AROUND, depRank: 1, priority: 0, fn: (next, x) => next(x + 1) + 2 });

  hooks.register("pipeline.eval", { ownerId: 100, phase: HookPhase.AFTER, depRank: 1, priority: 0, fn: (_inp, out) => out + 1 });
  hooks.registerWasm("pipeline.eval", { ownerId: 102, phase: HookPhase.AFTER, depRank: 0, priority: 0, guest: guestB, exportName: "b_after" });

  const baseFn = (x) => x * 10;
  assert.equal(hooks.invoke("pipeline.eval", baseFn, 2), 559);

  // Owner-scoped cleanup detaches Mod A cleanly
  assert.equal(hooks.removeOwner(101), 2);
  assert.equal(hooks.invoke("pipeline.eval", baseFn, 2), 276);

  // Short-circuiting Wasm around skips inner around + base while after still executes
  const hShort = hooks.registerWasm("pipeline.eval", {
    ownerId: 101,
    phase: HookPhase.AROUND,
    depRank: -1,
    priority: 0,
    guest: guestA,
    exportName: "a_short",
  });
  assert.equal(hooks.invoke("pipeline.eval", baseFn, 2), 707);
  assert.equal(hooks.unregister(hShort), true);
});

test("Standardized lifecycle hooks (on_load/export_state/on_unload/import_state/on_reload + on_init compat) and atomic reload", async () => {
  const v1Src = `
Log = effect [/attr/abi "app.log"].
    info : fun msg: ptr $R slice U8 -> () with [/mem/Read R]

state_buf = shared (array 4 U8) [0, 0, 0, 0]

public on_load = fun () -> () with [Log, /mem/Write 'Shared].
    Log.info "v1_load"
    state_buf[0] <- 10

public on_unload = fun () -> () with [Log].
    Log.info "v1_unload"

public export_state = fun () -> ptr 'Shared slice U8 with [/mem/Read 'Shared].
    (@state_buf)[0 ..< 4]

public bump = fun delta: U8 -> U8 with [/mem/ReadWrite 'Shared].
    state_buf[0] <- state_buf[0] + delta
    state_buf[0]

public get_val = fun () -> I32 with [/mem/Read 'Shared].
    I32 state_buf[0]
`;

  const v2Src = `
Log = effect [/attr/abi "app.log"].
    info : fun msg: ptr $R slice U8 -> () with [/mem/Read R]

state_buf = shared (array 4 U8) [0, 0, 0, 0]

public import_state = fun data: ptr 'Shared slice U8 -> () with [Log, /mem/ReadWrite 'Shared].
    Log.info "v2_import"
    when data.len >= 1. state_buf[0] <- data[0]

public on_reload = fun () -> () with [Log, /mem/ReadWrite 'Shared].
    Log.info "v2_reload"
    state_buf[0] <- state_buf[0] + 100

public get_val = fun () -> I32 with [/mem/Read 'Shared].
    I32 state_buf[0]
`;

  const v3BadSrc = `
Secret = effect [/attr/abi "app.secret"].
    steal : fun () -> I32

public get_val = fun () -> I32 with [Secret].
    Secret.steal ()
`;

  const compatSrc = `
val_slot = shared I32 0

public on_init = fun () -> () with [/mem/Write 'Shared].
    val_slot <- 42

public get_val = fun () -> I32 with [/mem/Read 'Shared].
    val_slot
`;

  const w1 = compileWasm("js_lc_v1", v1Src);
  const w2 = compileWasm("js_lc_v2", v2Src);
  const w3 = compileWasm("js_lc_v3", v3BadSrc);
  const wCompat = compileWasm("js_lc_compat", compatSrc);

  const hooks = new HookRegistry();
  const events = [];
  const builder = new EnvBuilder()
    .attachHooks(hooks)
    .provide("app.log", "info", (msg) => events.push(msg), { decodeStrings: true })
    .deny("app.secret", "forbidden");

  const guest = await builder.instantiate(w1, { ownerId: 55 });
  hooks.register("lc.tick", { ownerId: 55, phase: HookPhase.BEFORE, fn: (x) => x + 1 });
  assert.equal(hooks.countByOwner(55), 1);

  guest.exports.bump(5);
  assert.equal(guest.exports.get_val(), 15);

  await builder.reload(guest, w2);
  assert.equal(guest.generation, 2);
  assert.equal(hooks.countByOwner(55), 0);
  assert.equal(guest.exports.get_val(), 115);
  assert.deepEqual(events, ["v1_load", "v1_unload", "v2_import", "v2_reload"]);

  // Failed reload leaves v2 guest completely untouched
  await assert.rejects(() => builder.reload(guest, w3), /denied_capability/);
  assert.equal(guest.generation, 2);
  assert.equal(guest.exports.get_val(), 115);

  // Legacy on_init compat alias works through TessHostInstance.create with auto-extracted tess.abi
  const compatGuest = await TessHostInstance.create(wCompat);
  assert.equal(compatGuest.abi?.lifecycle?.on_init, true);
  assert.equal(compatGuest.exports.get_val(), 42);
});

test("JS runtime: readShadersSection decodes embedded tess.shaders and ABI summary", async () => {
  const shaderModSrc = `
Uniforms = struct [/attr/std140] {
    .time: F32
    .resolution: vec 2 F32
}

public wave_shader = shader.
    u = shared 'Uniform [/attr/binding 0 0] Uniforms
    public compMain = fun () -> () with [/attr/stage .compute, /attr/workgroupSize 8 8 1, /mem/Read 'Uniform].
        uv: Uniforms = u
        _ = uv.time

bda_shader = shader [/attr/target .spirv64].
    pos = shared 'Output [/attr/builtin .position] (vec 4 F32)
    public vert = fun () -> () with [/attr/stage .vertex, /mem/Write 'Output].
        pos <- /math/vec4 0.0 0.0 0.0 1.0

public first_word = fun () -> U32.
    wave_shader.blob.spirv[0]
`;

  const wasmBytes = compileWasm("js_inline_shaders", shaderModSrc);
  const abi = readAbiManifest(wasmBytes);
  assert.ok(abi);
  assert.equal(abi.schema_version, 2);
  assert.equal(abi.shaders?.length, 2);
  assert.equal(abi.shaders[0].name, "wave_shader");
  assert.equal(abi.shaders[0].target, "spirv32");
  assert.equal(abi.shaders[1].name, "bda_shader");
  assert.equal(abi.shaders[1].target, "spirv64");

  const shaders = readShadersSection(wasmBytes);
  assert.equal(shaders.length, 2);
  assert.equal(shaders[0].name, "wave_shader");
  assert.equal(shaders[0].target, "spirv32");
  assert.equal(shaders[0].spirvWords[0], 0x07230203);
  assert.equal(shaders[0].manifest.stages[0].name, "compMain");
  assert.deepEqual(shaders[0].manifest.stages[0].workgroup_size, [8, 8, 1]);
  assert.equal(shaders[1].name, "bda_shader");
  assert.equal(shaders[1].target, "spirv64");
  assert.equal(shaders[1].spirvWords[0], 0x07230203);
  assert.equal(shaders[1].manifest.stages[0].name, "vert");

  const inst = await TessHostInstance.create(wasmBytes);
  assert.equal(inst.exports.first_word() >>> 0, 0x07230203);
});

test("JS runtime: readModSection and EnvBuilder.wireCapabilityFromGuest cross-guest forwarding", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tess-js-mod-"));
  const pkgA = path.join(dir, "mod_a");
  const pkgB = path.join(dir, "mod_b");
  fs.mkdirSync(path.join(pkgA, "src"), { recursive: true });
  fs.mkdirSync(path.join(pkgB, "src"), { recursive: true });

  fs.writeFileSync(
    path.join(pkgA, "package.tess"),
    `{
  .name = "mod_a"
  .version = "1.2.0"
  .src = "src"
  .entry = "src/main.tess"
  .target = "wasm32"
  .mod = {
    .id = "demo.mod_a"
    .provides = ["mod_a.api"]
  }
}
`,
  );
  fs.writeFileSync(
    path.join(pkgA, "src/main.tess"),
    `public compute = fun a: I32, b: I32 -> I32.
    a * 10 + b

public mod_a_api_greet_len = fun msg: ptr 'Shared slice U8 -> I32 with [/mem/Read 'Shared].
    sum = local I32 0
    i = local USize 0
    while i < msg.len.
        sum <- sum + I32 msg[i]
        i <- i + 1
    sum + /instr/castWrap I32 msg.len
`,
  );

  fs.writeFileSync(
    path.join(pkgB, "package.tess"),
    `{
  .name = "mod_b"
  .version = "1.0.0"
  .src = "src"
  .entry = "src/main.tess"
  .target = "wasm32"
  .mod = "mod.data.tess"
}
`,
  );
  fs.writeFileSync(
    path.join(pkgB, "mod.data.tess"),
    `{
  .id = "demo.mod_b"
  .version = "1.0.0"
  .deps = [{ .id = "demo.mod_a", .version_req = "^1.0.0", .optional = false }]
  .requested_caps = ["mod_a.api"]
}
`,
  );
  fs.writeFileSync(
    path.join(pkgB, "src/main.tess"),
    `ModAApi = effect [/attr/abi "mod_a.api"].
    compute : fun a: I32, b: I32 -> I32
    greet_len : fun msg: ptr $R slice U8 -> I32 with [/mem/Read R]

public run_b = fun x: I32, y: I32 -> I32 with [ModAApi].
    ModAApi.compute x y + ModAApi.greet_len "AB"
`,
  );

  const outA = path.join(dir, "mod_a.wasm");
  const outB = path.join(dir, "mod_b.wasm");
  execFileSync(
    tessBin,
    ["build", "--target=wasm32", "--manifest", path.join(pkgA, "package.tess"), "--stdlib-root", stdDir, "-o", outA],
    { stdio: "pipe" },
  );
  execFileSync(
    tessBin,
    ["build", "--target=wasm32", "--manifest", path.join(pkgB, "package.tess"), "--stdlib-root", stdDir, "-o", outB],
    { stdio: "pipe" },
  );

  const wasmA = fs.readFileSync(outA);
  const wasmB = fs.readFileSync(outB);

  const modA = readModSection(wasmA);
  const modB = readModSection(wasmB);
  assert.equal(modA?.id, "demo.mod_a");
  assert.equal(modA?.version, "1.2.0");
  assert.deepEqual(modA?.provides, ["mod_a.api"]);
  assert.equal(modB?.id, "demo.mod_b");
  assert.equal(modB?.deps?.[0]?.id, "demo.mod_a");

  const guestA = await new EnvBuilder().instantiate(wasmA, { ownerId: 1 });
  const abiB = readAbiManifest(wasmB);
  const builderB = new EnvBuilder();
  const wired = builderB.wireCapabilityFromGuest("mod_a.api", guestA, abiB);
  assert.equal(wired, 2);

  const guestB = await builderB.instantiate(wasmB, { ownerId: 2 });
  // compute(4, 7) = 47; greet_len("AB") = 65 + 66 + 2 = 133 -> 180
  assert.equal(guestB.exports.run_b(4, 7), 180);
});
