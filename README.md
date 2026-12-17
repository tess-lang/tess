# Tess

**Tess** is a statically typed, self-hosted systems programming language designed to bring high-level programming-language theory like phase-directed staged dependent types, polar algebraic subtyping, first-class orphan-free interfaces, and row-polymorphic algebraic effects down to predictable machine code with no garbage collector and no borrow checker.

Instead of aliasing exclusivity, Tess tracks memory safety statically through **capability-based regions** (`/mem/Read`, `/mem/Write`) and non-escaping scoped lifetimes (`:'Scope`), while giving you explicit control over layout with pointers to dynamically sized types (`ptr R slice T`, `ptr R buffer T`) and composable attribute rows (`/attr/*`). The effect system stratifies cleanly by runtime cost: capability effects erase completely, errors lower to status-return unwinding with a cold TLS payload sideband (native), WebAssembly Exception Handling (`try_table`), or caught-only `Private`-state unwinding (SPIR-V), tail-resumptive handlers compile to direct evidence passing, and affine one-shot `/ctrl/Cont` continuations run on **WasmFX stack-switching** (or lightweight x86_64/aarch64 fibers on native).

One toolchain compiles Tess directly to:
- **Native `x86_64` & `aarch64`** — via the self-hosted **Native SSA** backend (`ssa/` + `isa/`, default) or **C11** (`--backend=c`) with direct `external "c"` FFI
- **WebAssembly (`wasm32`)** — freestanding multi-memory modules, Wasm EH, WasmFX, `.tess-abi.json`, and multi-language bindgen
- **SPIR-V 1.6 (`spirv32` / `spirv64`)** — Vulkan & WebGPU vertex, fragment, and compute shaders with `.tess-spv.json` reflection

**Links:** [Website (`tess-lang.dev`)](https://tess-lang.dev/) · [Interactive Playground](https://tess-lang.dev/playground/) · [Guided Walkthrough](https://tess-lang.dev/walkthrough/) · [Quick Reference](https://tess-lang.dev/docs/) · [Stdlib API](https://tess-lang.dev/docs/std/) · [Build Guide](https://tess-lang.dev/docs/build-guide/) · [Language Specification](https://tess-lang.dev/docs/spec/)

---

## A Taste of Tess

```tess
;;; Capability-checked slices, user-defined effect handlers, and LIFO cleanup
State = /ctrl/State

sumSlice = fun items: ptr $R slice I32 -> I32
    with [/mem/Read R, State I32].
        i = local USize 0
        while i < items.len.
            (State I32).put ((State I32).get () + items[i])
            i <- i + 1
        (State I32).get ()

public main = fun () -> () with /ctrl/BuiltinEffects.
    scores: array 3 I32 = local [10, 20, 12]
    total = local I32 0
    defer /io/stdout.println "done"

    sum = do sumSlice scores[0 ..< 3] where
        (State I32).get () => total
        (State I32).put v => total <- v

    /io/stdout.print "sum = "
    /io/stdout.printlnVal sum
```

Notice there are no lifetime annotations cluttering call sites (`$R` is bound inline on `ptr $R slice I32` and inferred from `scores[0 ..< 3]`), no heap allocations, and `where` handles `(State I32)` in place while `defer` still runs on every exit path.

---

## Quick Start

### Install via `tessup` (Recommended)

`tessup` manages Tess toolchains (`~/.tess/`) and exposes a single `tess` binary with full native SSA/C11, Wasmtime, SPIR-V, REPL, and LSP (`tess lsp`) support:

```bash
# Linux & macOS
curl -fsSL https://tess-lang.dev/install.sh | sh

# Windows (PowerShell)
irm https://tess-lang.dev/install.ps1 | iex
```

Manage versions with `tessup`:

```bash
tessup install latest        # Install latest release (single `bin/tess` + `std/`)
tessup install 0.2.0         # Install a specific release version
tessup default 0.2.0         # Switch default toolchain
tessup show                  # Show active toolchain and installed versions
tess +0.2.0 version          # Run a one-off command with a specific toolchain
```

### Bootstrapping from Source

Tess is 100% self-hosted, including its build system (`build/main.tess`) and [`tessup`](https://github.com/tess-lang/tessup). Cold-bootstrapping from a fresh checkout requires only a C11 compiler (`cc`, `gcc`, or `clang`), `ar`, and `xz` to unpack the portable C11 Stage 0 seed in [`stage0`](https://github.com/tess-lang/stage0):

```bash
# Clone `tess` and `stage0` side by side
git clone https://github.com/tess-lang/tess.git
git clone https://github.com/tess-lang/stage0.git
cd tess

# Unpack & compile the Stage 0 C11 compiler once, then build minimal `tess-min` (zero Rust) or full `tess`
mkdir -p tess-out/bin
xz -dc ../stage0/tess0.c.xz | ${CC:-cc} -std=c11 -O1 -x c - -lm -o tess-out/bin/tess-stage0
./tess-out/bin/tess-stage0 build min

# Build the full production `tess` binary (with Native SSA + embedded Wasmtime + LSP)
./tess-out/bin/tess-min build
./tess-out/bin/tess build --list-steps
```

Optional external tools:
- **Rust / Cargo** — for the default production `tess` build (`tess build` / `tess build dist` / `tess build release`, which links embedded Wasmtime v51 for `run`/`test` on `wasm32`, `dump wat`, `--sandbox`, `repl`); omit with `tess build min` for zero-Rust `tess-min`
- **`wasm-opt` / `spirv-opt` / `spirv-val`** — optional post-pass optimizers and validators on `PATH` (or `$WASM_OPT`, `$SPIRV_OPT`, `$SPIRV_VAL`)
- **`zig translate-c`** — optional helper only for C header bindgen (`tess bindgen --lang=tess <header.h>`)

### Common Commands

```bash
# Run or build native binaries (self-hosted Native SSA default, or `--backend=c` for C11)
tess run --target=native examples/basics/hello.tess
tess build --target=native --mode=release-safe examples/basics/fibonacci.tess -o fib
tess build --target=native --backend=c --emit-c=out.c examples/basics/hello.tess -o hello_c

# Compile & run WebAssembly modules + ABI manifests & SPIR-V shaders
tess build --target=wasm32 --emit-abi examples/basics/interface.tess -o interface.wasm
tess run --target=wasm32 examples/effects/generators.tess
tess dump wat examples/basics/fibonacci.tess
tess build --target=spirv32 --validate examples/shaders/sdf_raymarch.tess -o sdf.spv
tess bindgen --lang=tess interface.tess-abi.json -o bindings.tess

# Check, format, run unit tests, inspect IR, REPL, or start LSP
tess check examples/basics/patterns.tess
tess fmt --check src/ std/ examples/ test/*.tess
tess test --target=native --manifest package.tess
tess dump mir examples/effects/user_effects.tess
tess repl
tess lsp
```

When developing the compiler from source, `tess build` builds the production Wasmtime-enabled binary (`tess-out/bin/tess`, with Native SSA + Wasmtime + `tess lsp`), `tess build min` builds the fast pure-Tess zero-Rust minimal compiler (`tess-out/bin/tess-min`, Native SSA + `tess lsp`), and `tess build dist` / `tess build release` packages `bin/tess` + `std/`.

---

## Documentation

- **[Guided Walkthrough](https://tess-lang.dev/walkthrough/)** ([source](https://github.com/tess-lang/docs/blob/main/walkthrough.md)) — Progressive tour from syntax and regions to effects, concurrency, `patt` extractors, interfaces, and multi-target builds.
- **[Quick Reference](https://tess-lang.dev/docs/)** ([source](https://github.com/tess-lang/docs/blob/main/reference.md)) — Concise overview of syntax, staging, conversions, operators, concurrency, Unicode, and the standard library (`/` modules).
- **[Standard Library API](https://tess-lang.dev/docs/std/)** ([source](https://github.com/tess-lang/docs/blob/main/std/index.md)) — Generated API reference for the Prelude, intrinsics, and all 23 standard library modules.
- **[Tess Kit Documentation](https://tess-lang.dev/docs/kit/)** ([source](https://github.com/tess-lang/docs/tree/main/kit)) — Architecture guide, quick reference, and generated API docs for the first-party Layer 2 App Kit (`/kit/*`).
- **[Build System Guide](https://tess-lang.dev/docs/build-guide/)** ([source](https://github.com/tess-lang/docs/blob/main/build-guide.md)) — Guide to `package.tess` manifests, native cached DAG `build.tess` scripts, and sandboxed Wasmtime builds.
- **[Language Specification](https://tess-lang.dev/docs/spec/)** ([source](https://github.com/tess-lang/docs/blob/main/spec.md)) — Complete specification covering lexical/layout syntax, semantics & NbE, Runtime MIR & backends, the CLI driver, and LSP 3.17.

---

## Architecture

```text
Source (.tess)
  │
  ▼  Lexer & Pratt/Layout Parser (`src/text/`)
Token stream -> Lossless CST -> Typed AST
  │
  ▼  Elaborator & NbE Typechecker (`src/sema/`)
Hash-consed Core IR (`src/ir/` — closed de Bruijn terms, polar subtyping, Tarjan SCC)
  │
  ▼  Core-to-MIR Lowering & Optimizer (`src/mir/`)
Closed Runtime MIR (multi-memory, Wasm EH/FX, SROA, DCE, inlining, SIMD loop vectorization, ICF)
  │
  ▼  Codegen (`src/native/` + `ssa/` + `isa/`, `src/c/`, `src/wasm/`, `src/spv/`)
Native x86_64/aarch64 (Native SSA | C11) · WebAssembly (wasm32) · SPIR-V 1.6 (spirv32 | spirv64)
```

---

## Editor & LSP Support

Tess ships with a self-hosted LSP 3.17 server built directly into `tess` (`tess lsp`):

- **Diagnostics:** live lex, parse, multi-error elaboration, MIR verification, and cross-file diagnostics across unsaved buffers
- **Navigation & refactoring:** `hover` (inferred types, effects, and doc comments), `definition`, `references`, `documentHighlight`, `prepareRename`, and `rename`
- **Authoring & structure:** `completion`, `signatureHelp`, `inlayHint`, `textDocument/formatting`, `documentSymbol`, `semanticTokens/full`, `foldingRange`, and `selectionRange`

Editor setup:
- **VS Code:** See [`tess-lang/vscode-tess`](https://github.com/tess-lang/vscode-tess) (`npm install && npm run compile`). The extension automatically finds `tess-out/bin/tess` in compiler workspaces, falling back to `tess` on `PATH` (invoked as `tess lsp`).
- **Neovim (`vim.lsp.config`):**
  ```lua
  vim.lsp.config('tess', {
    cmd = { 'tess', 'lsp' },
    filetypes = { 'tess' },
    root_markers = { 'package.tess', '.git' },
  })
  vim.lsp.enable('tess')
  ```
- **Helix (`languages.toml`):**
  ```toml
  [language-server.tess]
  command = "tess"
  args = ["lsp"]

  [[language]]
  name = "tess"
  scope = "source.tess"
  file-types = ["tess"]
  comment-token = ";;"
  language-servers = ["tess"]
  ```

---

## Repository Layout

```text
package.tess            # Project manifest (`.targets.min`, `.targets.tess`, `.targets.lib`, `.targets.stage0`, `.build = "build/main.tess"`)
build/                  # Self-hosted pure-Tess build system (`main.tess`, `cli_tests.tess`, `bootstrap.tess`, `dist.tess`, `publish.tess`, `unicode_gen.tess`)
src/                    # Self-hosted compiler (`core/`, `text/`, `ir/`, `sema/`, `mir/`, `runtime/`, `native/`, `c/`, `wasm/`, `spv/`, `lsp/`, `driver/`, `embed.tess`, `lib_c.tess`)
std/                    # Standard library (23 modules: `/asset`, `/async`, `/bits`, `/build`, `/c`, `/ctrl`, `/ext`, `/fs`, `/gpu`, `/hash`, `/host`, `/io`, `/json`, `/math`, `/mem`, `/ops`, `/process`, `/refl`, `/str`, `/testing`, `/thread`, `/time`, `/unicode`)
examples/               # Runnable programs (`basics/`, `effects/`, `shaders/`)
test/                   # Self-hosted unit tests (`*_test.tess`) and conformance fixtures (`fixtures/`)
deps/                   # Optional Wasmtime v51 bridge (`wasmtime/`)
host/js/                # JavaScript multi-memory Wasm guest host runtime (`tess-runtime.mjs`)
```

Related repositories in [`github.com/tess-lang`](https://github.com/tess-lang):
- [`tess-lang/isa`](https://github.com/tess-lang/isa) — Standalone `x86_64` & `aarch64` single-source-of-truth encode/decode/disassemble libraries (`libx86_64`, `libaarch64`)
- [`tess-lang/ssa`](https://github.com/tess-lang/ssa) — Standalone freestanding SSA compiler backend & native object emitter (`libssa`, ELF64/Mach-O 64/COFF-PE64)
- [`tess-lang/tessup`](https://github.com/tess-lang/tessup) — Self-hosted `tessup` toolchain manager and `install.sh` / `install.ps1` installers
- [`tess-lang/docs`](https://github.com/tess-lang/docs) — Guided walkthrough (`walkthrough.md`), quick reference (`reference.md`), build guide (`build-guide.md`), stdlib API (`std/`), Kit docs & API (`kit/`), and language specification (`spec.md`)
- [`tess-lang/kit`](https://github.com/tess-lang/kit) — First-party portable Layer 2 App Kit (multi-world ECS, two-tier mod orchestrator, `.tesspack` asset server, hot reload + `/refl` migration, `/kit/gfx`, vendored GLFW 3.4 `/kit/window`, and WebGPU host demo)
- [`tess-lang/stage0`](https://github.com/tess-lang/stage0) — Portable C11 Stage 0 bootstrap seed (`tess0.c.xz`)
- [`tess-lang/site`](https://github.com/tess-lang/site) — Browser Playground (`tess.wasm` + `naga.wasm`) and `tess-lang.dev` static site generator
- [`tess-lang/vscode-tess`](https://github.com/tess-lang/vscode-tess) — VS Code syntax highlighting & LSP extension

---

## Testing & Self-Hosting Verification

```bash
./tess-out/bin/tess build test-unit                        # Self-hosted compiler & backend unit tests
./tess-out/bin/tess build test-cli                         # End-to-end CLI, Native SSA/C11/Wasm/SPIR-V/LSP/watch/Wasmtime tests
./tess-out/bin/tess build bootstrap -Dfixed-point-only=true  # Prove Stage 2 == Stage 3 `.ssa`, `_rt.c`, and `.text` identity
./tess-out/bin/tess build dist -Dverify=true               # Package & verify standalone single-binary dist (bin/tess + std/)
./tess-out/bin/tess build release -Dmode=release-safe      # Package verified release archive + SHA-256 checksum
```

---

## Contributing & AI Policy

Tess is a personal project with no release cadence or support schedule; bug reports, ideas, and human-authored contributions are welcome.

This repository contains [AI:W](https://0rwx.com/) level content. See [AI Usage](https://tess-lang.dev/ai-usage/) for the full disclosure. Agent-authored PRs and bot/agent co-authored commits will not be accepted; contributors must stand behind their work under their own handle and email.

---

## License

Tess is licensed under the **zlib License**. See [LICENSE](LICENSE).
