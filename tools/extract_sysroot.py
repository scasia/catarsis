#!/usr/bin/env python3
"""
Extract macOS 14.x x86_64h Swift 5.9+ runtime libraries and frameworks from
a downloaded dyld_shared_cache into ~/catarsis/sysroots/macos14/root/
for Catarsis Track 2.

Clears MH_DYLIB_IN_CACHE (0x80000000) and ad-hoc signs each extracted dylib
so Catalina's dyld can load them from disk.
"""
import glob
import os
import struct
import subprocess
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
CATARSIS = os.path.join(ROOT_DIR, "bin", "catarsis")
IPSW = os.path.join(ROOT_DIR, "sysroots", "tools", "ipsw")
SYSROOT = os.path.join(ROOT_DIR, "sysroots", "macos14")
OUT_LIB = os.path.join(SYSROOT, "lib")
OUT_FW = os.path.join(SYSROOT, "frameworks")

SWIFT_DYLIBS = [
    "/usr/lib/swift/libswiftObservation.dylib",
    "/usr/lib/swift/libswift_Concurrency.dylib",
    "/usr/lib/swift/libswiftSpatial.dylib",
    "/usr/lib/swift/libswiftUniformTypeIdentifiers.dylib",
    "/usr/lib/swift/libswift_StringProcessing.dylib",
    "/usr/lib/swift/libswift_RegexParser.dylib",
]

FRAMEWORKS = [
    "/System/Library/Frameworks/DeveloperToolsSupport.framework/Versions/A/DeveloperToolsSupport",
    "/System/Library/Frameworks/UniformTypeIdentifiers.framework/Versions/A/UniformTypeIdentifiers",
    "/System/Library/Frameworks/ScreenCaptureKit.framework/Versions/A/ScreenCaptureKit",
    "/System/Library/Frameworks/Accessibility.framework/Versions/A/Accessibility",
    "/System/Library/Frameworks/OSLog.framework/Versions/A/OSLog",
]


def find_dsc():
    candidates = glob.glob(os.path.join(SYSROOT, "**", "dyld_shared_cache_x86_64h"), recursive=True)
    if not candidates:
        candidates = glob.glob(os.path.join(SYSROOT, "**", "dyld_shared_cache_x86_64"), recursive=True)
    if not candidates:
        sys.exit(f"No dyld_shared_cache_x86_64h found under {SYSROOT}")
    return candidates[0]


def clear_in_cache_flag(path):
    with open(path, "r+b") as f:
        hdr = f.read(32)
        if len(hdr) < 32:
            return
        magic = struct.unpack("<I", hdr[:4])[0]
        if magic != 0xFEEDFACF:
            return
        flags = struct.unpack("<I", hdr[24:28])[0]
        if flags & 0x80000000:
            flags &= ~0x80000000
            f.seek(24)
            f.write(struct.pack("<I", flags))


def extract_one(dsc, image_path, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.basename(image_path)
    out_path = os.path.join(out_dir, base)
    print(f"Extracting {image_path} ...")
    res = subprocess.run(
        [CATARSIS, IPSW, "--", "dyld", "extract", dsc, image_path, "--slide", "--objc", "--force", "-o", out_dir],
        capture_output=True, text=True
    )
    if res.returncode != 0 or not os.path.exists(out_path):
        print(f"  [warn] failed to extract {image_path}: {res.stderr.strip() or res.stdout.strip()}")
        return None
    clear_in_cache_flag(out_path)
    subprocess.run(["codesign", "--force", "--sign", "-", out_path], stderr=subprocess.DEVNULL)
    return out_path


def main():
    dsc = find_dsc()
    print(f"Using DSC: {dsc}")
    os.makedirs(OUT_LIB, exist_ok=True)
    os.makedirs(OUT_FW, exist_ok=True)

    for lib in SWIFT_DYLIBS:
        extract_one(dsc, lib, OUT_LIB)

    for fw_path in FRAMEWORKS:
        parts = fw_path.split("/")
        # /System/Library/Frameworks/<Name>.framework/Versions/A/<Name>
        fw_idx = next(i for i, p in enumerate(parts) if p.endswith(".framework"))
        rel_dir = os.path.join(*parts[fw_idx:-1])
        target_dir = os.path.join(OUT_FW, rel_dir)
        out = extract_one(dsc, fw_path, target_dir)
        if out:
            name = os.path.basename(fw_path)
            top = os.path.join(OUT_FW, parts[fw_idx], name)
            if os.path.lexists(top):
                os.unlink(top)
            os.symlink(f"Versions/A/{name}", top)

    print("Track 2 extraction complete!")


if __name__ == "__main__":
    main()
