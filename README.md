# Catarsis

**Zero-patch compatibility layer for running modern macOS 11–15 `x86_64` apps on macOS 10.15.7 Catalina.**

Catarsis lets you launch untouched modern `.app` bundles (even straight off a read-only `.dmg`) on macOS Catalina without modifying app binaries, `Info.plist`, or `/System`. When auto-interception is enabled, apps that require newer macOS versions automatically launch through Catarsis—complete with the crossed-out icon badge removed—while stock Catalina apps continue to run completely untouched.

---

## Highlights

- **Zero binary patching:** Stock Catalina `/usr/lib/dyld` already supports `LC_DYLD_CHAINED_FIXUPS` (including `DYLD_CHAINED_PTR_64_OFFSET`) and `LC_DYLD_EXPORTS_TRIE`. Catarsis resolves missing frameworks and symbols purely at runtime.
- **Automatic Finder, Dock, Spotlight, and `open` integration:** `catarsis-auto` inspects each app's `LSMinimumSystemVersion` and Mach-O `LC_BUILD_VERSION`. Apps requiring macOS > 10.15.7 automatically launch via `catarsis`; stock Catalina apps pass straight through.
- **Removes the crossed-out app icon badge** in Finder, Dock, Spotlight, and `iconservicesagent` while enabled (and restores stock behavior immediately on `catarsis-auto disable`).
- **Smart runtime detection:** Automatically handles Electron/Chromium apps (`--no-sandbox --disable-gpu`), avoids flat-namespace collisions on Gecko/Firefox custom allocators (`libmozglue.dylib`), and warns cleanly on `arm64`-only bundles.
- **100% reversible & `/System`-safe:** Never modifies `/System` or `/usr/lib/dyld`.

---

## Requirements

- **macOS 10.15.7 Catalina** (`x86_64`)
- **SIP disabled** (`csrutil disable` from Recovery, so `DYLD_*` interposition is permitted)
- **Apple Command Line Tools** (`xcode-select --install` — `clang`, `codesign`, `python3`)
- Target apps must include an **`x86_64` or Universal slice** (`arm64`-only Apple Silicon binaries cannot run natively on Intel)

---

## Quick Start

```bash
git clone https://github.com/<your-username>/catarsis.git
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
   Provides frameworks absent on Catalina (`AVFAudio`, `Accessibility`, `UniformTypeIdentifiers` with 50+ `UTType*` globals backed by `CoreServices`, `QuickLookUI`, `ScreenCaptureKit`, `OSLog`) without causing circular dependencies against Catalina's own system frameworks.
2. **`runtime/libcatarsis_symbols.dylib`**
   A single unified dylib (no re-exports) exporting missing macOS 11–15 C and Objective-C symbols from existing Catalina frameworks (`AppKit`, `AuthenticationServices`, `CoreAudio`, `CoreFoundation`, `CoreGraphics`, `CoreMIDI`, `CoreText`, `CoreVideo`, `GameController`, `IOKit`, `Metal`, `Security`, `ServiceManagement`, `VideoToolbox`, and `libSystem`).
3. **`runtime/libcatarsis_inject.dylib`**
   Runtime compatibility interposer:
   - Interposes `CFBundleGetInfoDictionary` and `CFBundleGetValueForInfoDictionaryKey` to downgrade `LSMinimumSystemVersion` to `10.15.0` in memory (bypassing `HIServices` `_RegisterApplication` aborts on untouched `.app` bundles).
   - Interposes `sysctlbyname` for macOS 11+ keys (`kern.hv_vmm_present`, `sysctl.proc_translated`).
   - Provides optional **caller-aware** `NSProcessInfo` OS version spoofing (`dladdr(__builtin_return_address(0))` ensures `/System/` frameworks still see real `10.15.7`).
   - Registers macOS 11–14 Objective-C fallback categories on `NSImage`, `NSWindow`, `NSView`, `NSColor`, `NSScreen`, `NSAppearance`, and Metal `MTLDevice`/`MTLCompileOptions`.
4. **`runtime/libcatarsis_auto.dylib`** (activated by `catarsis-auto`)
   - Interposes `LSOpenCFURLRef`, `LSOpenFromURLSpec`, and `LSOpenURLsWithRole` to transparently route modern apps (> 10.15.7) to `bin/catarsis`.
   - Swizzles `_LSConcreteBinding` and `ISIconDecoration` / `ISIcon` / `ISGenerationRequest` to hide the crossed-out unsupported badge while enabled.

Also included in `tools/`:
- `tools/cf2dyldinfo.c`: Standalone Mach-O converter (`LC_DYLD_CHAINED_FIXUPS` -> `LC_DYLD_INFO_ONLY` + `LC_BUILD_VERSION` lowering) for offline inspection or edge cases where an older tool (`install_name_tool` / `codesign_allocate`) needs to edit a macOS 12+ binary.

For the full two-track architecture and roadmap (including a LowerRun-style foreign userspace track for modern SwiftUI / WebKit), see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Known Limitations

- **Intel `x86_64` only:** Pure `arm64` Apple Silicon apps cannot run natively on Intel Catalina.
- **Hardware Metal shaders on Chromium/Electron:** Modern Skia Metal shaders may fail silently on Catalina's Metal 2.2 driver, so `catarsis` passes `--disable-gpu` by default for Electron/Chromium apps (override with `--gpu`).
- **Deep macOS 13–15 SwiftUI / Swift Concurrency apps:** Apps relying heavily on modern `SwiftUI` or `libswift_Concurrency` symbols may require additional shims or the Track 2 foreign userspace approach.

---

## Contributing

If a modern `x86_64` app fails to launch, run it with `--debug` to capture the missing framework, symbol, or selector:

```bash
./bin/catarsis --debug /path/to/App.app
```

Adding the missing symbol once to `runtime/build_runtime.py` or `runtime/src/catarsis_inject.m` makes it available to every app automatically.

## License

MIT — see [LICENSE](LICENSE).
