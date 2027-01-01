# Catarsis Architecture

Catarsis runs untouched modern macOS 11–15 `x86_64` apps on macOS 10.15.7 Catalina using pure runtime interposition and fallback shims—without modifying `/System`, `/usr/lib/dyld`, or target `.app` bundles.

---

## Key Insight: Why Zero-Patch Works on Catalina

Two common assumptions about Catalina's loader turn out to be false:

1. **Catalina's `/usr/lib/dyld` (dyld-750.6) already supports `LC_DYLD_CHAINED_FIXUPS`** (including `DYLD_CHAINED_PTR_64_OFFSET`, format 6) and `LC_DYLD_EXPORTS_TRIE`.
2. **Catalina's `dyld` does not reject binaries with `LC_BUILD_VERSION` `minos` > `10.15`.**

Instead, modern `x86_64` apps fail on Catalina at five specific runtime boundaries:

| # | Boundary | Symptom on Stock Catalina | How Catarsis Solves It |
|---|---|---|---|
| 1 | **LaunchServices & IconServices** | Crossed-out app icon; Finder refuses to open apps with `LSMinimumSystemVersion > 10.15.7`. | `libcatarsis_auto.dylib` interposes `LSOpen*` to route modern `x86_64` apps to `bin/catarsis`, and swizzles `_LSConcreteBinding` / `ISIcon*` to hide the unsupported badge. |
| 2 | **`HIServices` `_RegisterApplication`** | App aborts immediately on launch if `Info.plist` declares `LSMinimumSystemVersion > 10.15.7`. | `libcatarsis_inject.dylib` interposes `CFBundleGetInfoDictionary` and `CFBundleGetValueForInfoDictionaryKey` to report `10.15.0` in memory. |
| 3 | **Missing Frameworks** | `dyld: Library not loaded` for frameworks introduced in macOS 11–14 (`UniformTypeIdentifiers`, `ScreenCaptureKit`, `AVFAudio`, `Accessibility`, `OSLog`, `DeveloperToolsSupport`, top-level `QuickLookUI`). | `DYLD_FALLBACK_FRAMEWORK_PATH=runtime/missing_frameworks` supplies lightweight stub/wrapper frameworks **only** for frameworks absent on Catalina, avoiding circular re-export dependencies. |
| 4 | **Missing Symbols in Existing Frameworks** | `dyld: Symbol not found` for macOS 11–15 C/ObjC symbols in `AppKit`, `Metal`, `CoreGraphics`, `Security`, `libSystem`, etc. | `libcatarsis_symbols.dylib` (injected via `DYLD_INSERT_LIBRARIES` with `DYLD_FORCE_FLAT_NAMESPACE=1` where safe) exports missing symbols with **zero** re-exports. |
| 5 | **ObjC Runtime & Newer Selectors** | `libobjc` aborts on macOS 11+ small method lists in `dlopen()`'d `.node`/`.dylib` plugins (`small method list ... is not in immutable memory`); apps call macOS 11–14 AppKit/Metal selectors or query macOS 11+ `sysctl` keys. | `libcatarsis_inject.dylib` interposes `_dyld_is_memory_immutable` (lock-free via `_dyld_register_func_for_add_image`), interposes `sysctlbyname`, provides optional caller-aware `NSProcessInfo` OS spoofing, and registers ObjC fallback categories on `NSImage`, `NSWindow`, `NSView`, `NSColor`, `NSScreen`, `NSAppearance`, and `MTLDevice`/`MTLCompileOptions`. |

---

## Component Breakdown

```text
catarsis/
├── bin/
│   ├── catarsis            # Universal zero-patch CLI launcher
│   └── catarsis-auto       # Manages LaunchAgent (Finder/Dock/Spotlight) + zsh open() hook
├── runtime/
│   ├── build_runtime.py    # Generates & compiles all runtime dylibs and missing frameworks
│   └── src/
│       ├── catarsis_inject.m   # Runtime interposer & ObjC/Metal compatibility layer
│       └── catarsis_auto.m     # LaunchServices & IconServices auto-interception dylib
└── tools/
    └── cf2dyldinfo.c       # Standalone Mach-O chained-fixups -> LC_DYLD_INFO_ONLY converter
```

### Avoiding Circular Framework Dependencies
A classic pitfall with `DYLD_FRAMEWORK_PATH` is wrapping an existing Catalina framework (like `AppKit` or `CoreFoundation`) with `-reexport_framework`, which can cause `dyld` circular-dependency aborts when another system framework depends on it.

Catarsis avoids this completely by separating:
- **Absent frameworks** -> placed in `runtime/missing_frameworks/` and loaded via `DYLD_FALLBACK_FRAMEWORK_PATH` (only consulted when `/System/Library/Frameworks` does not have the framework).
- **Missing symbols in existing frameworks** -> consolidated into a single flat `libcatarsis_symbols.dylib` with **no** `-reexport_*` flags.

### Lock-Free `_dyld_is_memory_immutable` Interposition
macOS 11+ compilers emit compact relative ("small") Objective-C method lists. Catalina's `libobjc` (objc4-787.1) supports reading them, but aborts in `realizeClassWithoutSwift()` if `_dyld_is_memory_immutable()` returns `false` (which Catalina's `dyld` does for `dlopen()`'d images like Electron `.node` native addons).

- Returning `true` unconditionally breaks `__sel_registerName`, which relies on `_dyld_is_memory_immutable` returning `false` for stack/heap strings so it knows to `strdup()` them.
- Calling `dladdr()` inside `_dyld_is_memory_immutable` deadlocks with `dyld`'s lock when invoked from `libobjc`.
- Catarsis registers a `_dyld_register_func_for_add_image` callback at init to record non-shared-cache Mach-O segment ranges into an atomic lock-free table, returning `true` only for addresses inside mapped Mach-O images and `false` for stack/heap memory.

### Engine-Specific Detection (`bin/catarsis`)
- **Electron / Chromium:** Automatically detected via `Electron Framework.framework` or `Chromium Framework.framework`; passes `--no-sandbox --disable-gpu` by default (Catalina's Metal 2.2 driver cannot compile newer Skia MSL 3.x shaders). Override with `--gpu` or `--sandbox`.
- **Gecko / Firefox:** Automatically disables `DYLD_FORCE_FLAT_NAMESPACE=1` when `libmozglue.dylib` or `XUL` is present, preventing Gecko's custom `free()` allocator from colliding with `libobjc`.
- **Architecture check:** Inspects Mach-O headers (including Universal/fat binaries) and skips/warns cleanly on `arm64`-only bundles.

### Caller-Aware OS Version Spoofing (`--spoof-os`)
Global OS version spoofing breaks Catalina's own `/System/Library` frameworks when they branch on `operatingSystemVersion`. When `--spoof-os <ver>` is passed, `catarsis_inject.m` inspects `dladdr(__builtin_return_address(0))` and returns the spoofed version **only** to non-`/System/`, non-`/usr/lib/` callers.
