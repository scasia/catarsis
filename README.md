# Catarsis

**Zero-patch (slopped) compatibility layer for running modern macOS 11–15 `x86_64` apps on macOS 10.15.7 Catalina.**

Catarsis lets you launch untouched modern `.app` bundles (even straight off a read-only `.dmg`) on macOS Catalina without modifying app binaries, `Info.plist`, or `/System`. When auto-interception is enabled, apps that require newer macOS versions automatically launch through Catarsis—complete with the crossed-out icon badge removed—while stock Catalina apps continue to run completely untouched.

btw if this tool helped u, u should star this repo ;3

![Catarsis running GitHub Desktop, Deezer, Discord, and Antigravity on macOS 10.15.7 Catalina](docs/screenshot.jpg)

---

## How to Use

### Requirements
- **macOS 10.15.7 Catalina** (`x86_64`)
- **SIP disabled** (`csrutil disable` from Recovery, so `DYLD_*` interposition is permitted)
- **Apple Command Line Tools** (`xcode-select --install` — `clang`, `codesign`, `python3`)
- Target apps must include an **`x86_64` or Universal slice** (`arm64`-only Apple Silicon binaries cannot run natively on Intel)

### Install & Build

```bash
git clone https://github.com/scasia/catarsis.git
cd catarsis
make
```

### Run an app directly

```bash
./bin/catarsis /Applications/SomeModernApp.app
```

### Automatic mode (Finder, Dock, Spotlight, `open`, and browser OAuth redirects)

```bash
./bin/catarsis-auto enable
```

Once enabled, opening any modern `x86_64` app from Finder, Dock, Spotlight, `open`, or a browser sign-in redirect automatically runs it through Catarsis, and hides the crossed-out icon badge. Stock Catalina apps pass straight through untouched.

Check status or turn it off anytime:

```bash
./bin/catarsis-auto status
./bin/catarsis-auto disable
```

### Optional: Finder drag-and-drop droplet

```bash
make droplet
# Drag any untouched .app onto Catarsis.app
```

---

## How to Report Issues

If a modern `x86_64` app crashes or fails to launch, please include the following in your issue so it can be reproduced and fixed quickly:

1. **App name and version** (and where you downloaded it, if relevant).
2. **Confirm it has an `x86_64` slice** (pure `arm64` Apple Silicon apps cannot run on Intel Catalina):
   ```bash
   lipo -archs "/Applications/SomeApp.app/Contents/MacOS/SomeApp"
   ```
3. **Debug output from `catarsis --debug`:**
   ```bash
   ./bin/catarsis --debug "/Applications/SomeApp.app"
   ```
4. **The crash report** (if the app crashed), located in:
   ```text
   ~/Library/Logs/DiagnosticReports/
   ```
   The most useful parts are the top section (`Termination Reason`, `Dyld Error Message`, `Application Specific Information`) and the crashed thread's backtrace (`Thread 0 Crashed`).

---

## Compatibility

### What Should Work
Catarsis works best on modern `x86_64` (or Universal) apps that bundle their own UI engine or stick mostly to standard macOS frameworks:

- **Electron & Chromium-based apps** (VS Code forks, Discord, GitHub Desktop, Deezer, Slack-like apps, modern Chromium browsers) — these bring their own Blink/V8/Skia stack and only touch a small set of macOS 11–14 APIs that Catarsis shims.
- **Gecko / Firefox-based browsers** (Firefox, LibreWolf, etc.) — Catarsis automatically disables `DYLD_FORCE_FLAT_NAMESPACE` when `libmozglue.dylib` or `XUL` is detected.
- **Cross-platform GUI & CLI tools** (Qt, GTK, Flutter, Tauri, Java/JetBrains, Rust, Go, Node/Bun, Python, C/C++ tools) that only bump `LSMinimumSystemVersion` or reference a few newer C/AppKit/Metal symbols.
- **Classic AppKit / Cocoa apps** with light macOS 11–14 adoption (SF Symbols, `UniformTypeIdentifiers`, `NSWindow.toolbarStyle`, `NSScreen` ProMotion queries, `ScreenCaptureKit` weak/stub links).

### What Probably Won't Work
Because Catarsis runs on Catalina's native system frameworks and GPU drivers, some categories of apps are outside its scope:

- **Apple Silicon (`arm64`-only) apps** (e.g., GitHub Copilot, Vibe, iOS/Catalyst `arm64`-only builds) — an Intel Mac cannot natively execute `arm64` instructions.
- **Heavy macOS 12–15 SwiftUI & Swift Concurrency apps** — apps built deeply around modern `SwiftUI`, `SwiftData`, `AppIntents`, `Observation`, or newer `libswift_Concurrency` runtime features that have hundreds of missing symbols and private ABI differences on Catalina.
- **Modern Apple first-party / Pro apps** (e.g., Logic Pro 11+, Final Cut Pro 11+, Xcode 13+) — these rely heavily on private Apple frameworks and deep OS internals introduced in macOS 12–15.
- **Metal 3 / GPU-shader-dependent apps & games** — Catalina ships Metal 2.2; apps that require Metal 3 / MSL 3.x shaders (and cannot fall back to CPU/OpenGL/software rendering) will fail or render blank.
- **System / DriverKit / Kernel extensions** — apps requiring newer XNU syscalls, EndpointSecurity/DriverKit APIs, or kernel features absent in Catalina (XNU 19.6.0).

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

Stock Catalina `/usr/lib/dyld` already supports `LC_DYLD_CHAINED_FIXUPS` (including `DYLD_CHAINED_PTR_64_OFFSET`) and `LC_DYLD_EXPORTS_TRIE`, and does not reject `minos > 10.15` binaries. Catarsis bridges the remaining runtime gaps with four lightweight components built by `runtime/build_runtime.py`:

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
   - Interposes `LSOpenCFURLRef`, `LSOpenFromURLSpec`, `LSOpenURLsWithRole`, `LSCopyDefaultApplicationURLForURL`, `LSCopyApplicationURLsForURL`, `LSCopyDefaultHandlerForURLScheme`, `dlopen`, and `NSWorkspace` to transparently route modern apps (> 10.15.7) to `bin/catarsis` and deliver custom URL scheme (`GURL`) callbacks.
   - Swizzles `_LSConcreteBinding` and `ISIconDecoration` / `ISIcon` / `ISGenerationRequest` to hide the crossed-out unsupported badge while enabled.

Also included in `tools/`:
- `tools/cf2dyldinfo.c`: Standalone Mach-O converter (`LC_DYLD_CHAINED_FIXUPS` -> `LC_DYLD_INFO_ONLY` + `LC_BUILD_VERSION` lowering) for offline inspection or edge cases where an older tool (`install_name_tool` / `codesign_allocate`) needs to edit a macOS 12+ binary.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for deeper technical details.

---

## Contributing

Adding a missing symbol once to `runtime/build_runtime.py` or `runtime/src/catarsis_inject.m` makes it available to every app automatically. PRs for new symbol shims, framework stubs, and tested app reports are welcome.

## License

MIT — see [LICENSE](LICENSE).
