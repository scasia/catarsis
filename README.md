# Catarsis

**Zero-patch compatibility layer for running modern macOS 11–15 `x86_64` apps on macOS 10.15.7 Catalina.**

Catarsis lets you launch untouched modern `.app` bundles (even straight off a read-only `.dmg`) on macOS Catalina without modifying app binaries, `Info.plist`, or `/System`. When auto-interception is enabled, apps that require newer macOS versions automatically launch through Catarsis—complete with the crossed-out icon badge removed—while stock Catalina apps continue to run completely untouched.

---

## Highlights

- **Zero binary patching:** Stock Catalina `/usr/lib/dyld` already supports `LC_DYLD_CHAINED_FIXUPS` (including `DYLD_CHAINED_PTR_64_OFFSET`) and `LC_DYLD_EXPORTS_TRIE`. Catarsis resolves missing frameworks and symbols purely at runtime.
- **Automatic Finder, Dock, Spotlight, and `open` integration:** `catarsis-auto` inspects each app's `LSMinimumSystemVersion` and Mach-O `LC_BUILD_VERSION`. Apps requiring macOS > 10.15.7 automatically launch via `catarsis`; stock Catalina apps pass straight through.
- **Removes the crossed-out app icon badge** in Finder, Dock, Spotlight, and `iconservicesagent` while enabled (and restores stock behavior immediately on `catarsis-auto disable`).
- **Smart runtime detection:** Automatically handles Electron/Chromium apps (`--no-sandbox --disable-gpu`), avoids flat-namespace collisions on Gecko/Firefox custom allocators (`libmozglue.dylib`), supports macOS 11+ small ObjC method lists in `dlopen()`'d `.node`/`.dylib` plugins, and warns cleanly on `arm64`-only bundles.
- **100% reversible & `/System`-safe:** Never modifies `/System` or `/usr/lib/dyld`.

---

## Compatibility

### What Should Work
Catarsis works best on modern `x86_64` (or Universal) apps that bundle their own UI engine or stick mostly to standard macOS frameworks:

- **Electron & Chromium-based apps** (VS Code forks, Discord, GitHub Desktop, Slack-like apps, modern Chromium browsers) — these bring their own Blink/V8/Skia stack and only touch a small set of macOS 11–14 APIs that Catarsis shims.
- **Gecko / Firefox-based browsers** (Firefox, Zen Browser, Librewolf, etc.) — Catarsis automatically disables `DYLD_FORCE_FLAT_NAMESPACE` when `libmozglue.dylib` or `XUL` is detected.
- **Cross-platform GUI & CLI tools** (Qt, GTK, Flutter, Tauri, Java/JetBrains, Rust, Go, Node/Bun, Python, C/C++ tools) that only bump `LSMinimumSystemVersion` or reference a few newer C/AppKit/Metal symbols.
- **Classic AppKit / Cocoa apps** with light macOS 11–14 adoption (SF Symbols, `UniformTypeIdentifiers`, `NSWindow.toolbarStyle`, `NSScreen` ProMotion queries, `ScreenCaptureKit` weak/stub links).

#### Verified Working (Zero-Patch, Untouched `.app`)
| App | Min OS / Engine | Notes |
|---|---|---|
| **Antigravity** | macOS 11+ / Electron | Launches straight from read-only `.dmg` or `/Applications` |
| **Discord** | macOS 13.0 / Electron | Full main window + all helper processes |
| **GitHub Desktop 4.0.1** | macOS 12+ / Electron 44.11.2 | Runs cleanly including `desktop-notifications.node` |
| **Zen Browser** | macOS 11+ / Gecko (Universal) | Auto-disables flat namespace for `libmozglue.dylib` |

### What Probably Won't Work
Because Catarsis runs on Catalina's native system frameworks and GPU drivers, some categories of apps are outside its scope:

- **Apple Silicon (`arm64`-only) apps** (e.g., GitHub Copilot, Vibe, iOS/Catalyst `arm64`-only builds) — an Intel Mac cannot natively execute `arm64` instructions.
- **Heavy macOS 12–15 SwiftUI & Swift Concurrency apps** — apps built deeply around modern `SwiftUI`, `SwiftData`, `AppIntents`, `Observation`, or newer `libswift_Concurrency` runtime features that have hundreds of missing symbols and private ABI differences on Catalina.
- **Modern Apple first-party / Pro apps** (e.g., Logic Pro 11+, Final Cut Pro 11+, Xcode 13+) — these rely heavily on private Apple frameworks and deep OS internals introduced in macOS 12–15.
- **Metal 3 / GPU-shader-dependent apps & games** — Catalina ships Metal 2.2; apps that require Metal 3 / MSL 3.x shaders (and cannot fall back to CPU/OpenGL/software rendering) will fail or render blank.
- **System / DriverKit / Kernel extensions** — apps requiring newer XNU syscalls, EndpointSecurity/DriverKit APIs, or kernel features absent in Catalina (XNU 19.6.0).

---

## Requirements

- **macOS 10.15.7 Catalina** (`x86_64`)
- **SIP disabled** (`csrutil disable` from Recovery, so `DYLD_*` interposition is permitted)
- **Apple Command Line Tools** (`xcode-select --install` — `clang`, `codesign`, `python3`)
- Target apps must include an **`x86_64` or Universal slice**

---

## Quick Start

```bash
git clone https://github.com/scasia/catarsis.git
cd catarsis
make
```

### Run an untouched modern app directly

```bash
./bin/catarsis /Applications/SomeModernApp.app
```

### Enable automatic launch for Finder, Dock, Spotlight, and `open`

```bash
./bin/catarsis-auto enable
```

Now double-clicking any modern `x86_64` `.app` in Finder (or running `open /Applications/SomeModernApp.app`) automatically routes it through Catarsis, while stock Catalina apps launch normally.

To check status or turn it off anytime:

```bash
./bin/catarsis-auto status
./bin/catarsis-auto disable
```

### Optional: Build a Finder drag-and-drop droplet

```bash
make droplet
# Drag any untouched .app onto Catarsis.app
```

---

## CLI Options (`catarsis`)

```text
catarsis [options] <App.app | /path/to/binary> [-- app args...]

Options:
  --flat          Force DYLD_FORCE_FLAT_NAMESPACE=1 (auto-detected by default)
  --no-flat       Disable DYLD_FORCE_FLAT_NAMESPACE
  --gpu           Keep GPU acceleration enabled on Electron/Chromium apps
  --sandbox       Keep sandbox enabled on Electron/Chromium apps
  --spoof-os VER  Caller-aware OS version spoof (e.g. --spoof-os 14.5.0)
  --debug         Print verbose Catarsis runtime diagnostics
  --dry-run       Print resolved environment and command without executing
```

---

## How It Works

Catarsis is split into four lightweight runtime components built by `runtime/build_runtime.py`:

1. **`runtime/missing_frameworks/`** (`DYLD_FALLBACK_FRAMEWORK_PATH`)
   Provides frameworks absent on Catalina (`AVFAudio`, `Accessibility`, `UniformTypeIdentifiers` with 50+ `UTType*` globals backed by `CoreServices`, `QuickLookUI`, `ScreenCaptureKit`, `OSLog`, `DeveloperToolsSupport`) without causing circular dependencies against Catalina's own system frameworks.
2. **`runtime/libcatarsis_symbols.dylib`**
   A single unified dylib (no re-exports) exporting missing macOS 11–15 C and Objective-C symbols from existing Catalina frameworks (`AppKit`, `AuthenticationServices`, `CoreAudio`, `CoreFoundation`, `CoreGraphics`, `CoreMIDI`, `CoreText`, `CoreVideo`, `GameController`, `IOKit`, `Metal`, `Security`, `ServiceManagement`, `VideoToolbox`, and `libSystem`).
3. **`runtime/libcatarsis_inject.dylib`**
   Runtime compatibility interposer:
   - Interposes `CFBundleGetInfoDictionary` and `CFBundleGetValueForInfoDictionaryKey` to downgrade `LSMinimumSystemVersion` to `10.15.0` in memory (bypassing `HIServices` `_RegisterApplication` aborts on untouched `.app` bundles).
   - Interposes `_dyld_is_memory_immutable` (lock-free via `_dyld_register_func_for_add_image`) so Catalina's `libobjc` accepts macOS 11+ small ObjC method lists in `dlopen()`'d `.node`/`.dylib` plugins.
   - Interposes `sysctlbyname` for macOS 11+ keys (`kern.hv_vmm_present`, `sysctl.proc_translated`).
   - Provides optional **caller-aware** `NSProcessInfo` OS version spoofing (`dladdr(__builtin_return_address(0))` ensures `/System/` frameworks still see real `10.15.7`).
   - Registers macOS 11–14 Objective-C fallback categories on `NSImage`, `NSWindow`, `NSView`, `NSColor`, `NSScreen`, `NSAppearance`, and Metal `MTLDevice`/`MTLCompileOptions`.
4. **`runtime/libcatarsis_auto.dylib`** (activated by `catarsis-auto`)
   - Interposes `LSOpenCFURLRef`, `LSOpenFromURLSpec`, and `LSOpenURLsWithRole` to transparently route modern apps (> 10.15.7) to `bin/catarsis`.
   - Swizzles `_LSConcreteBinding` and `ISIconDecoration` / `ISIcon` / `ISGenerationRequest` to hide the crossed-out unsupported badge while enabled.

Also included in `tools/`:
- `tools/cf2dyldinfo.c`: Standalone Mach-O converter (`LC_DYLD_CHAINED_FIXUPS` -> `LC_DYLD_INFO_ONLY` + `LC_BUILD_VERSION` lowering) for offline inspection or edge cases where an older tool (`install_name_tool` / `codesign_allocate`) needs to edit a macOS 12+ binary.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for deeper technical details.

---

## Contributing

If a modern `x86_64` app fails to launch, run it with `--debug` to capture the missing framework, symbol, or selector:

```bash
./bin/catarsis --debug /path/to/App.app
```

Adding the missing symbol once to `runtime/build_runtime.py` or `runtime/src/catarsis_inject.m` makes it available to every app automatically.

## License

MIT — see [LICENSE](LICENSE).
