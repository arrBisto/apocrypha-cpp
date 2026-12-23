# apocrypha-cpp

**Zero-Copy Virtual Context & Cognitive Paging Engine** written in strict C++20 (`-fno-exceptions -fno-rtti`, zero custom templates, zero third-party dependencies in the core library).

`apocrypha-cpp` replaces unbounded in-memory prompt arrays with a persistent dual-aperture sparse `mmap` workspace, ARM64 NEON SimHash cognitive paging, a surgical Page 0 blueprint state machine, deterministic 4-slot KV-cache-friendly prompt assembly, and an optional Unix domain socket verification co-processor (`apocrypha-verifierd`).

---

## 3-Tier Capability Matrix

| Tier | Component | Dependencies | Required? | Key Capabilities |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1** | `libapocrypha` (Core C++20 + C ABI) | C++20 STL, POSIX, optional `<arm_neon.h>` | **Required** | Dual-aperture sparse `mmap` (`history.mmap`, packed 26-byte `history.idx`, 32-byte `history.sim`, optional `history.emb`, `blueprint.mmap`), NEON 256-bit SimHash + cosine ranking (with scalar fallback), Page 0 `BlueprintMachine`, 4-slot `SlotComposer` with exact `unchanged_prefix_bytes`, non-blocking `AF_UNIX` client, `extern "C"` ABI. |
| **Tier 2** | Host Harness Hooks (`IEmbedder`, `IPatcher`, `IVerifier`, `BlueprintObserverFn`, `apocrypha_cordis.hpp`) | None (header-only interfaces) | **Optional** | Plug in dense float32 embeddings (e.g., on-device GGUF/ONNX embedder), UI state observers (Kotlin/Jetpack Compose via JNI or desktop UI), custom patch policies, and `CordisContextAdapter` with RAII `ResourceGuard` cleanup. |
| **Tier 3** | `apocrypha-verifierd` Daemon | `libsymengine-dev`, `libcapstone-dev`, `libunicorn-dev` | **Optional** | Out-of-process verification over `<workspace_dir>/apocrypha_verifier.sock`: `OP_MATH_SIMPLIFY` / `OP_MATH_VERIFY` (SymEngine), `OP_ASM_DISASM` (Capstone), and `OP_ASM_EMULATE` (Unicorn ARM64/x86_64 sandbox capped at `max_insns = 10000`). Core engine degrades gracefully with `ERR_DAEMON_OFFLINE` when absent. |

---

## Architecture

```text
+=============================================================================+
|                           HOST HARNESS / ANDROID APP                        |
|        (Cordis-cpp Adapter  |  C++20 API  |  Kotlin/JNI via apocrypha_c.h)  |
+=============================================================================+
        |                               |                              |
        v                               v                              v
+-----------------------------------------------------------------------------+
|                         libapocrypha (Zero-Dep Core)                        |
|                                                                             |
|  APERTURE A: Persistent Sparse mmap Workspace (<workspace_dir>/)            |
|  +-----------------------+  +-----------------------+  +-----------------+  |
|  | blueprint.mmap        |  | history.idx           |  | history.sim     |  |
|  | (Page 0 live markdown)|  | 26B MessagePointer[]  |  | 32B SimHash256  |  |
|  +-----------------------+  +-----------------------+  +-----------------+  |
|  | history.mmap (256 MiB sparse via ftruncate; stable base pointer)      |  |
|  | [TurnRecordHeader][UTF-8 Payload] ... zero-copy std::string_view      |  |
|  +-----------------------------------------------------------------------+  |
|  | history.emb (optional contiguous float32 dense embeddings sidecar)    |  |
|  +-----------------------------------------------------------------------+  |
|                                                                             |
|  NEON SIMHASH SCANNER                                                       |
|  Stage 1: veorq_u8 + vcntq_u8 (100k+ pages -> top 64 candidates)            |
|  Stage 2: vfmaq_f32 cosine rerank (when embeddings are present)             |
|                                                                             |
|  BLUEPRINT STATE MACHINE (Page 0)                                           |
|  [SPEC-XX] | [T-XX] (PENDING | ACTIVE | DONE | VERIFIED_DONE)               |
|  Delta ops: ADD_SPEC, UPDATE_SPEC, SET_STATE, ADD_GOTCHA, COLLAPSE_MILESTONE|
|  Failure / untick_task() -> ACTIVE GOTCHA tripwire + C observer callback    |
|                                                                             |
|  APERTURE B: SlotComposer (KV-Cache Prefix Reuse)                           |
|  +-----------------------------------------------------------------------+  |
|  | SLOT_1_KERNEL       | Immutable system prompt / kernel instructions   |  |
|  | SLOT_2_BLUEPRINT    | Live Page 0 state machine markdown              |  |
|  | SLOT_3_SWAP_FRAME   | Paged-in turns from NeonSimhashScanner          |  |
|  | SLOT_4_ROLLING_TAIL | Recent active turns within token budget         |  |
|  +-----------------------------------------------------------------------+  |
|  Tracks exact `unchanged_prefix_bytes` against prior composition buffer.    |
+-----------------------------------------------------------------------------+
                                        |
                      AF_UNIX SOCK_STREAM + poll() timeout
                   <workspace_dir>/apocrypha_verifier.sock
                                        |
                                        v  (optional — offline = graceful skip)
+-----------------------------------------------------------------------------+
|                apocrypha-verifierd (Linux / Kali proot Daemon)              |
|  +-------------------+  +----------------------+  +----------------------+  |
|  | SymEngine         |  | Capstone             |  | Unicorn Sandbox      |  |
|  | OP_MATH_SIMPLIFY  |  | OP_ASM_DISASM        |  | OP_ASM_EMULATE       |  |
|  | OP_MATH_VERIFY    |  | ARM64 / X86_64       |  | max_insns <= 10000   |  |
|  +-------------------+  +----------------------+  +----------------------+  |
+-----------------------------------------------------------------------------+
```

---

## Compiler & Design Guarantees

- **Language standard:** C++20 (`-std=c++20`) and C11 (`-std=c11`).
- **Hardening flags:** `-fno-exceptions -fno-rtti` across all targets.
- **No custom templates:** Concrete types, `std::span`, `std::string_view`, byte buffers, C function pointers, and virtual interfaces (`IEmbedder`, `IVerifier`, `IPatcher`).
- **Packed index layout:** `static_assert(sizeof(MessagePointer) == 26);` enforced at compile time.
- **ARM64 NEON with scalar fallback:** Uses `<arm_neon.h>` intrinsics (`veorq_u8`, `vcntq_u8`, `vfmaq_f32`) when targeting AArch64 and compiles cleanly with portable fallbacks on x86_64.

---

## Building on Linux

### Core Library Only (Zero External Dependencies)

```bash
cmake -B build -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DAPOCRYPHA_BUILD_DAEMON=OFF \
    -DAPOCRYPHA_BUILD_TESTS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

### Full Build (Core + `apocrypha-verifierd` Daemon + Tests)

```bash
./scripts/install_daemon_deps.sh
cmake -B build -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DAPOCRYPHA_BUILD_DAEMON=ON \
    -DAPOCRYPHA_BUILD_TESTS=ON \
    -DAPOCRYPHA_BUILD_EXAMPLES=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

---

## Android NDK Integration (`arm64-v8a`)

### Option A: Prebuilt Release Tarball

Download `apocrypha-android-arm64.tar.gz` from the repository Releases page and extract it into your app's `app/src/main/cpp/third_party/apocrypha/` directory:

```bash
mkdir -p app/src/main/cpp/third_party/apocrypha
tar -xzf apocrypha-android-arm64.tar.gz -C app/src/main/cpp/third_party/apocrypha
```

Reference it in your Android `CMakeLists.txt`:

```cmake
add_library(apocrypha STATIC IMPORTED)
set_target_properties(apocrypha PROPERTIES
    IMPORTED_LOCATION "${CMAKE_CURRENT_SOURCE_DIR}/third_party/apocrypha/lib/libapocrypha.a"
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/third_party/apocrypha/include"
)

target_link_libraries(native-lib PRIVATE apocrypha log)
```

### Option B: Build from Source with Android NDK r27

```bash
cmake -B build-android -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="${ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI=arm64-v8a \
    -DANDROID_PLATFORM=android-26 \
    -DANDROID_STL=c++_static \
    -DCMAKE_BUILD_TYPE=Release \
    -DAPOCRYPHA_BUILD_DAEMON=OFF \
    -DAPOCRYPHA_BUILD_TESTS=OFF \
    -DAPOCRYPHA_BUILD_EXAMPLES=OFF
cmake --build build-android --target apocrypha --parallel
```

Use `include/apocrypha/apocrypha_c.h` for Kotlin/JNI bindings. Register a `apocrypha_blueprint_observer_fn` callback to stream live Page 0 task badge updates directly into Jetpack Compose state.

---

## Running `apocrypha-verifierd` in Kali `proot`

Inside your Kali `proot` environment (sharing a workspace directory bind-mounted with the host app):

```bash
./scripts/install_daemon_deps.sh
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DAPOCRYPHA_BUILD_DAEMON=ON -DAPOCRYPHA_BUILD_TESTS=OFF
cmake --build build --target apocrypha-verifierd --parallel

# Start daemon bound to the shared workspace socket
./build/apocrypha-verifierd --workspace /shared/apocrypha_workspace
```

If the daemon is stopped or not installed, `VerifierSocketClient` immediately returns `ApocryphaStatus::ERR_DAEMON_OFFLINE` after a non-blocking `poll()` check, allowing the core engine to continue operating uninterrupted.

---

## Integrating with `Cordis-cpp`

Include the header-only adapter `include/apocrypha/apocrypha_cordis.hpp`:

```cpp
#include "apocrypha/apocrypha_cordis.hpp"

apocrypha::CordisAdapterConfig cfg{};
cfg.arena.workspace_dir = "/path/to/workspace";
cfg.kernel_prompt = "You are a deterministic systems engineering agent.";

apocrypha::CordisContextAdapter adapter{};
if (adapter.initialize(cfg) == apocrypha::ApocryphaStatus::OK) {
    uint32_t turn_idx = 0;
    (void)adapter.record_turn(apocrypha::TurnRole::USER, "Verify ARM64 loop invariants", 0, &turn_idx);

    apocrypha::ComposedContext ctx{};
    apocrypha::CordisTurnSnapshot snap{};
    (void)adapter.prepare_step_context("loop invariants", &ctx, &snap);
}
// CordisContextAdapter::shutdown() syncs and closes all mmaps deterministically via RAII.
```

---

## Repository Layout

```text
CMakeLists.txt
.github/workflows/build.yml
scripts/install_daemon_deps.sh
include/apocrypha/
  types.hpp
  storage.hpp
  scanner.hpp
  blueprint.hpp
  context.hpp
  ipc_client.hpp
  apocrypha_c.h
  apocrypha_cordis.hpp
  apocrypha.hpp
src/
  storage/sparse_mmap_arena.cpp
  scanner/neon_simhash_scanner.cpp
  blueprint/blueprint_machine.cpp
  context/slot_composer.cpp
  ipc/verifier_socket_client.cpp
  apocrypha_c.cpp
  daemon/verifierd_main.cpp
examples/
  minimal_harness.cpp
tests/
  test_apocrypha.cpp
```
