# Catarsis: Running Modern macOS Apps on macOS 10.15.7 Catalina (PoC Plan)

> [!NOTE]
> **Target Machine Baseline (Verified)**
> - **OS / Kernel:** macOS 10.15.7 Catalina (`19H15`), XNU `19.6.0` (`xnu-6153.141.2.2`, `x86_64`)
> - **Hardware:** `MacBookPro16,1`, 6-Core Intel Core i7 @ 2.6 GHz, 8 GB RAM, 98 GiB free
> - **Security Posture:** SIP is **fully disabled** (Filesystem, Kext Signing, Debugging, DTrace, NVRAM, BaseSystem Verification all disabled)
> - **Installed Toolchain:** Apple Command Line Tools (`clang`, `swiftc`, `otool`, `install_name_tool`, `vtool`, `codesign`)

---

## 1. Why Modern macOS Apps Fail on Catalina (The 6 Walls)

When you try to launch a modern `x86_64` macOS app (built for macOS 11 Big Sur through macOS 15 Sequoia) on Catalina, it hits six distinct walls in order:

| # | Wall | When It Hits | What Breaks on Catalina (10.15.7) |
|---|---|---|---|
| 1 | **LaunchServices & `Info.plist`** | Finder / `open` | `LSMinimumSystemVersion` > `10.15` blocks launch with the crossed-out app icon. |
| 2 | **Mach-O `LC_BUILD_VERSION`** | `execve` / `dyld` | Catalina's `dyld` rejects binaries whose `minos` exceeds `10.15`. |
| 3 | **`LC_DYLD_CHAINED_FIXUPS`** | `dyld` load | Mandatory for apps built with deployment target **macOS 12+**. Catalina's `dyld` only understands legacy `LC_DYLD_INFO_ONLY` opcode streams and aborts immediately on chained fixups. |
| 4 | **Missing Symbols & Frameworks** | `dyld` bind / runtime | Missing C++20/23 (`libc++.1.dylib`), ICU (`_ubrk_clone`), `libSystem` additions, Swift 5.5+ Concurrency (`libswift_Concurrency.dylib`), and newer frameworks (`UniformTypeIdentifiers`, `ScreenCaptureKit`, modern `SwiftUI`, modern `WebKit`). |
| 5 | **Runtime OS & Availability Checks** | App init | Apps query `NSProcessInfo`, `sysctl("kern.osproductversion")`, or `_availability_version_check` and intentionally bail or take broken code paths. |
| 6 | **XNU Kernel, XPC/Mach & Metal ABI** | Deep runtime | Newer frameworks invoke syscalls/flags absent in XNU `19.6.0`, speak changed MIG/XPC wire protocols to `WindowServer`/`lsd`/`coreservicesd`, or require Metal 3 / MSL 3.x shaders unsupported by Catalina's GPU drivers. |

> [!WARNING]
> **CPU Architecture Constraint:** Because this machine is Intel `x86_64`, native execution requires apps with an **`x86_64` or Universal binary slice**. Pure Apple Silicon (`arm64`-only) binaries cannot run natively without a separate CPU emulator (e.g., QEMU user-mode).

---

## 2. Two-Track Architecture (Inspired by LowerRun on iOS)

On iOS, **LowerRun** bridges large OS gaps (e.g., iOS 17/18 apps on iOS 13/16) not just by patching binaries, but by bringing a **foreign userspace** (`dyld_shared_cache`, WebKit, system frameworks) down onto the older kernel with **syscall, Mach/XPC, and Metal translation layers**.

On Catalina, trying to build a full LowerRun clone on day one is slow to debug because everything fails at once. Instead, we structure **Catarsis** into **two progressive tracks** that share the same `/opt/catarsis` workspace:

```mermaid
flowchart TD
    App["Modern macOS x86_64 App\n(macOS 11 - 15)"] --> Decision{"What frameworks does it need?"}

    Decision -->|"CLI, Electron, Chromium, Bun,\nRust/Go, C++20, standard AppKit"| T1["Track 1: Binary Rewriter + Shim Layer\n(Native Catalina dyld & Shared Cache)"]
    Decision -->|"Modern SwiftUI, Modern WebKit,\nDeep macOS 12-15 Apple Frameworks"| T2["Track 2: LowerRun-Style Foreign Userspace\n(Custom dyld + Foreign Shared Cache)"]

    subgraph Track1["Track 1 (Fast PoC)"]
        P1["catarsis-patch\nInfo.plist + LC_BUILD_VERSION\n+ Chained Fixups -> LC_DYLD_INFO_ONLY"]
        P2["libcatarsis_shims\nRe-exporting dylibs + framework stubs\n(libc++, ICU, Swift Concurrency, UTType)"]
        P3["libcatarsis_inject.dylib\nCaller-aware OS spoofing\n+ crash symbol logger"]
        P1 --> P2 --> P3
    end

    subgraph Track2["Track 2 (LowerRun PoC)"]
        L1["Foreign Sysroot\nExtracted macOS 12-15 x86_64h\ndyld_shared_cache + Frameworks"]
        L2["Custom dyld (LC_LOAD_DYLINKER)\nMaps foreign DSC in user-space\n(or via optional KEXT)"]
        L3["XNU 19.6.0 Syscall Bridge\nHybrid libsystem_kernel\n(+ optional syscall KEXT)"]
        L4["catarsisd & GUI Bridge\nXPC/Mach proxy + IOSurface\ncompositor into Catalina window"]
        L1 --> L2 --> L3 --> L4
    end

    T1 --> P1
    T2 --> L1
    P3 --> Host["Catalina XNU 19.6.0 + Native WindowServer"]
    L4 --> Host
```

### Why Both Tracks Matter
- **Track 1** gives you working modern apps on Catalina **very quickly** (days, not months), stays lightweight on your 8 GB RAM, and natively uses Catalina's WindowServer and GPU drivers with zero visual glitches.
- **Track 2** is the true **LowerRun equivalent** for macOS — required when an app leans heavily on modern `SwiftUI`, modern `WebKit`, or deeply updated `AppKit`/`CoreUI` internals that have too many private symbols to hand-shim.

---

## 3. Track 1 Design: Mach-O Rewriter + Compatibility Shim Runtime

Everything lives cleanly in `/opt/catarsis/` (no risky mutations to `/` required for the PoC, though SIP is off if we later want transparent system-wide hooks).

### 3.1 `catarsis-patch` — Mach-O & Bundle Rewriter
A standalone C/Python CLI tool (`catarsis-patch /path/to/App.app`) that recursively processes the main executable, embedded `.dylib`s, `.framework`s, XPC services, and Helper `.app`s:

1. **Plist Downgrade:** Sets `LSMinimumSystemVersion` in `Info.plist` to `10.15.0`.
2. **Minimum OS Lowering:** Rewrites `LC_BUILD_VERSION` (`minos` -> `10.15.0`, optionally keeping `sdk` or clamping as needed) via `vtool` or direct Mach-O rewriting.
3. **`LC_DYLD_CHAINED_FIXUPS` -> `LC_DYLD_INFO_ONLY` Converter (Key Breakthrough):**
   This is what unlocks **macOS 12+ binaries** on Catalina's native `dyld`:
   - Parse `LC_DYLD_CHAINED_FIXUPS` (`dyld_chained_fixups_header`, `dyld_chained_starts_in_image`, `dyld_chained_starts_in_segment`, and the imports table).
   - Walk every per-page pointer chain in `__DATA` and `__DATA_CONST` (handling `DYLD_CHAINED_PTR_64` and `DYLD_CHAINED_PTR_64_OFFSET` formats used on `x86_64`).
   - For each chained slot:
     - **Rebase entries:** Restore the un-encoded target VM address in place inside the data segment and record a rebase location.
     - **Bind entries:** Zero/normalize the slot and record `(segment, offset, dylib_ordinal, symbol_name, addend, weak_import)`.
   - Serialize sorted rebase & bind entries into standard `REBASE_OPCODE_*` and `BIND_OPCODE_*` compressed bytecode streams appended to `__LINKEDIT`.
   - Copy the existing `LC_DYLD_EXPORTS_TRIE` blob into the export range of the new `LC_DYLD_INFO_ONLY` load command.
   - Replace `LC_DYLD_CHAINED_FIXUPS` + `LC_DYLD_EXPORTS_TRIE` with `LC_DYLD_INFO_ONLY`, recalculate `__LINKEDIT` filesize/vmsize, and strip/rebuild `LC_CODE_SIGNATURE`.
4. **Dependency Rerouting & Signing:**
   - Rewrite target library paths with `install_name_tool -change` to point at `/opt/catarsis/shims/...` where needed (or use `DYLD_LIBRARY_PATH` / `DYLD_FRAMEWORK_PATH` in the launcher).
   - Re-sign recursively from inside out with `codesign --force --sign -` (stripping restricted entitlements like `com.apple.developer.*` that AMFI rejects on ad-hoc signatures, OR optionally setting `nvram boot-args="amfi_get_out_of_my_way=1"`).

### 3.2 `libcatarsis_shims` — Re-Exporting System Libraries & Framework Shims
Rather than replacing entire Catalina system libraries, each shim uses Mach-O **library re-export** (`-Wl,-reexport_library,/usr/lib/...`) so all existing Catalina symbols pass straight through at zero overhead while only missing symbols are implemented:

| Target Library / Framework | Common Missing Symbols / Gaps | Shim Strategy |
|---|---|---|
| `libc++.1.dylib` & `libc++abi.dylib` | C++20/23 ABI (`std::to_chars`, `__hash_memory`, newer `std::filesystem`, `<format>`) | Build modern LLVM `libc++` targeting `-mmacosx-version-min=10.15` and install in `/opt/catarsis/shims/`. |
| `libicucore.A.dylib` | `_ubrk_clone`, newer Unicode 14–16 entry points | Tiny C shim re-exporting Catalina's `/usr/lib/libicucore.A.dylib` + implementing missing wrappers over older ICU calls. |
| `libSystem.B.dylib` | `_os_unfair_lock_lock_with_flags`, `_os_workgroup_*`, `_dispatch_async_and_wait`, `_posix_spawnattr_set_qos_clamp_np`, `_os_log_with_type` variants | Re-export shim implementing fallbacks over Catalina's `libSystem` / `os_unfair_lock_lock` / `dispatch_sync`. |
| `libswift_Concurrency.dylib` & Swift overlays | Swift 5.5–6.0 `async`/`await`, actors, `Task` | Bundle Apple's official Swift back-deployment concurrency dylib (built for macOS 10.15) + incremental Swift symbol stubs. |
| `UniformTypeIdentifiers.framework` | `UTType` ObjC/Swift class (introduced in macOS 11) | Lightweight ObjC implementation wrapping Catalina's `CoreServices` `UTTypeCopyPreferredTagWithClass` / `UTTypeConformsTo`. |
| `OSLog.framework`, `ScreenCaptureKit.framework`, `UserNotifications` additions | Weakly or strongly linked macOS 11–14 frameworks | Minimal ObjC/C stub frameworks returning graceful "unsupported/empty" results so apps don't crash on load. |
| `AppKit` / `Foundation` / `QuartzCore` additions | New selectors (e.g., `NSWindow.toolbarStyle`, `NSImage.imageWithSystemSymbolName:accessibilityDescription:`, `NSColor` newer dynamic colors) | Objective-C categories injected via `libcatarsis_inject.dylib` that dynamically register fallback selectors (`class_addMethod`) and map SF Symbols to a bundled vector/PNG fallback atlas. |

### 3.3 `libcatarsis_inject.dylib` — Caller-Aware Runtime Interposer
Loaded via `DYLD_INSERT_LIBRARIES` (or added via `LC_LOAD_DYLIB` into the patched app):

- **Caller-Aware OS Version Spoofing (Critical Design Detail):**
  - *Why naive spoofing breaks:* If you globally spoof `NSProcessInfo.operatingSystemVersion` or `kern.osproductversion` to `14.0`, Catalina's **own** `AppKit` and `CoreFoundation` frameworks read the spoofed version and try to call macOS 14 behaviors that crash!
  - *Solution:* Inspect `__builtin_return_address(0)` with `dladdr()` inside swizzled `NSProcessInfo`, `sysctlbyname`, and interposed `_availability_version_check`. Return the spoofed OS version (e.g., `13.6` or `14.5`) **only when the caller lives inside the target `.app` bundle** (or its bundled frameworks), and return true `10.15.7` when called from `/System/Library/...`.
- **Diagnostic Crash & Missing-Selector Tracer:**
  - Installs a `doesNotRecognizeSelector:` hook and `SIGABRT`/`SIGSEGV` handler that writes a clean report to `/tmp/catarsis-trace.log` listing the exact missing symbol, ObjC class/selector, or failed syscall — turning trial-and-error porting into a fast feedback loop.

---

## 4. Track 2 Design: LowerRun-Style Foreign Userspace on Catalina

Once Track 1 is working, Track 2 tackles the hard problem LowerRun solves on iOS: running apps that depend on **hundreds/thousands of new private symbols** inside `SwiftUI`, `WebKit`, `CoreUI`, or `AppKit`.

### 4.1 Foreign Sysroot Extraction
- Download a stock Intel-compatible macOS installer package (recommended progression: **macOS 12 Monterey** first for smaller ABI delta, then **macOS 14 Sonoma** or **macOS 15 Sequoia**, the latest `x86_64` Apple OS).
- Extract its `/System/Library/dyld/dyld_shared_cache_x86_64h*` (plus `/System/Library/Frameworks`, `/usr/lib`, and CoreUI/SF Symbols assets) into `/opt/catarsis/sysroots/macos14/`.
- Do **not** overwrite Catalina's own `/System/Library/Caches/com.apple.dyld/` — host macOS stays 100% intact and bootable.

### 4.2 Custom `dyld` (`LC_LOAD_DYLINKER`)
Modern apps point `LC_LOAD_DYLINKER` to `/usr/lib/dyld`. Because SIP is disabled, Catalina's XNU kernel (`load_dylinker` in `mach_loader.c`) will happily execute a custom linker path we patch into the binary (e.g., `/opt/catarsis/dyld`):

- **Base Code:** Build Apple's open-source `dyld` (e.g., `dyld-955+` from `apple-oss-distributions/dyld`) modified for Catalina's XNU `19.6.0`.
- **The Shared-Cache Subcache Hurdle:**
  - macOS 12+ splits the shared cache into subcaches (`.01`, `.02`, ...) and maps them via the newer kernel syscall `shared_region_map_and_slide_2_np`, which XNU `19.6.0` lacks.
  - **PoC Solution A (Pure Userspace, Zero Kernel Risk):** Patch custom `dyld` to map the foreign DSC subcaches directly into the process's private `mmap()` virtual address space (`DYLD_SHARED_REGION=private` path already exists inside Apple's `dyld`!).
    - *Trade-off:* Higher per-process RAM usage (important to monitor on 8 GB RAM — works fine for 1–2 PoC apps at a time).
  - **PoC Solution B (Optional KEXT):** Since `Kext Signing: disabled`, a tiny Catalina KEXT can expose a custom shared-region mapping or syscall shim if we later want shared memory across multiple foreign processes.
- **Result:** Native support for `LC_DYLD_CHAINED_FIXUPS`, modern Objective-C/Swift metadata, and the entire foreign `dyld_shared_cache` with zero Mach-O fixup conversion needed!

### 4.3 XNU `19.6.0` Kernel & Syscall Translation Layer
Inside the foreign sysroot, `libsystem_kernel.dylib` expects XNU 21–24 syscalls and Mach trap flags, whereas the running kernel is Catalina's XNU `19.6.0`.

- **Primary Strategy (Userspace `libsystem_kernel` Bridge):**
  - Force custom `dyld` to interpose/override `libsystem_kernel.dylib` (and `libsystem_platform.dylib` / `libsystem_pthread.dylib` where needed) from `/opt/catarsis/sysroots/.../compat/` ahead of the DSC's copy.
  - Base it on Catalina's native `libsystem_kernel` ABI so all standard BSD syscalls & Mach traps match XNU `19.6.0` natively, and add **userspace wrappers** for newer syscalls:
    - `ulock_wait2` -> downgrade timeout to 32-bit `ulock_wait`
    - `os_fault_with_payload` / `abort_with_reason` -> fallback to Catalina equivalents
    - Newer `posix_spawnattr_*`, `necp_*`, `bsdthread_ctl` flags -> strip unsupported flag bits or emulate
    - Missing `sysctl` keys (`kern.osproductversion`, `hw.optional.*`) -> synthesize expected values
- **Fallback Strategy (Tiny Syscall-Translation KEXT):**
  - For raw inline `syscall` instructions or Mach traps that bypass `libsystem_kernel`, a minimal KEXT can patch unused entries in `sysent[]` to emulate newer BSD syscall numbers directly in kernel space.
  - *Safety Note:* Only introduce a KEXT if userspace interception proves insufficient, and keep it manual-load (`sudo kextload`) — never install into `/Library/Extensions` until verified — so a kernel panic just reboots cleanly back to stock Catalina.

### 4.4 Bridging WindowServer, XPC/Mach Services & Graphics (The LowerRun Core)
This is where GUI apps succeed or crash:

1. **`catarsisd` — XPC / Mach Bootstrap Proxy:**
   - Interpose `bootstrap_look_up` and `xpc_connection_create_mach_service` inside the foreign process.
   - **Pass-through list:** Stable Catalina daemons (`com.apple.cfprefsd.*`, `com.apple.mDNSResponder`, `com.apple.SecurityServer`, `com.apple.SystemConfiguration.configd`).
   - **Proxy / Stub list:** Services whose XPC schema changed significantly (`com.apple.lsd.*`, `com.apple.coreservices.*`, `com.apple.iconservices`, `com.apple.tccd`). `catarsisd` returns minimal valid replies or translates requests to Catalina's daemons.
2. **Graphics & WindowServer Boundary (Two Options):**
   - **Option 2A — Out-of-Process `IOSurface` Compositor (Closest to LowerRun):**
     - Foreign `AppKit`/`SwiftUI`/`CoreAnimation` renders offscreen into a shared `IOSurface` (or `CAContext` remote slot).
     - A thin **native Catalina host app** (`CatarsisHost.app`) owns the real Catalina `NSWindow`, displays the shared `IOSurface` via Catalina's native `CALayer.contents`, and forwards mouse/keyboard/resize events back over a local Mach port / Unix socket.
     - *Why this is awesome:* Decouples Catalina's incompatible `WindowServer`/`SkyLight` wire protocol from foreign `AppKit`/`SwiftUI`!
   - **Option 2B — Hybrid Framework Split (Simpler for Non-SwiftUI Apps):**
     - Load foreign `Foundation`/`WebKit`/Swift libraries from the foreign DSC, while binding `SkyLight`/`CoreGraphics`/`Metal` to Catalina's native libraries (works best for WebKit/Chromium/custom-rendered apps).
3. **Metal / GPU Compatibility:**
   - Keep Catalina's native GPU driver stack (`MTLDevice` / `IOAccelerator`) at the bottom.
   - Intercept `newLibraryWithSource:` / `MTLLibrary` creation to log or downgrade MSL version flags (and provide a software/OpenGL-or-CPU fallback path for unsupported Metal 3 features).

---

## 5. Phased Implementation Roadmap

We will build and verify incrementally, getting real working milestones at every step:

| Phase | Milestone | Deliverable | Verification Test |
|---|---|---|---|
| **Phase 0** | **Scaffold & Toolchain** | Create `/opt/catarsis/` layout, verify `clang`/`vtool`/`codesign`, set up automated crash/symbol tracer. | Build & inject a no-op `DYLD_INSERT_LIBRARIES` dylib into a stock Catalina binary. |
| **Phase 1** | **Track 1: Modern CLI Runner** | Build `catarsis-patch` including the **`LC_DYLD_CHAINED_FIXUPS` -> `LC_DYLD_INFO_ONLY` rewriter** + `libc++`/`libicucore`/`libSystem` shims. | Run a real macOS 13/14-targeted `x86_64` CLI binary (e.g., modern `ripgrep`, `bun`, `node`, or `claude`) natively on Catalina. |
| **Phase 2** | **Track 1: Modern GUI App Runner** | Add `libswift_Concurrency` back-deploy, `UniformTypeIdentifiers` shim, `AppKit` ObjC fallback categories, and caller-aware OS spoofing. | Launch and interact with a modern macOS 12–14 Electron/Chromium or AppKit `.app` on Catalina. |
| **Phase 3** | **Track 2: Foreign `dyld` + DSC Boot** | Extract a macOS 12+ `x86_64h` sysroot, compile patched open-source `dyld` with private-mmap DSC loading, build initial `libsystem_kernel` syscall bridge. | Execute a modern `x86_64` binary linked against foreign `Foundation` / Swift runtime using the foreign DSC on Catalina's XNU `19.6.0` (no chained-fixups rewriting needed!). |
| **Phase 4** | **Track 2: GUI / SwiftUI / WebKit PoC** | Build `catarsisd` Mach/XPC proxy + `CatarsisHost.app` `IOSurface` compositor bridge (or hybrid SkyLight split). | Render a modern macOS 13/14 SwiftUI window or modern WebKit page on Catalina. |
| **Phase 5** | **Polish (Optional)** | Seamless app launching (wrapper `.app` generator or Finder integration) + optional manual-load KEXT if needed for shared DSC or missing syscalls. | Double-click a patched/wrapped modern `.app` directly from Finder. |

---

## 6. Key Constraints & Safety Notes

1. **Avoid Heavy GPU Hardware Probing:** Since `system_profiler SPDisplaysDataType` froze the machine (likely a Catalina GPU driver / virtualized graphics quirk on this toy setup), we will avoid probing GPU/display profiler APIs during development and stick to lightweight userspace/OpenGL/Metal tests.
2. **8 GB RAM Budget:** Track 1 uses negligible extra RAM. In Track 2, private-mmap foreign DSC mapping uses extra memory per process (~500 MB–1.5 GB depending on touched pages), so Track 2 PoCs should run one foreign app at a time unless we later implement shared-region KEXT mapping.
3. **Recovery Safety:** Keep all Catarsis files inside `/opt/catarsis` and never modify `/System` or `/usr/lib/dyld` directly until a feature is fully proven via per-app `LC_LOAD_DYLINKER` and launcher scripts. If we ever test a KEXT in Phase 3/5, only load it manually with `kextload` so a reboot always restores a clean system.
