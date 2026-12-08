#!/usr/bin/env python3
import argparse
import re
import subprocess
import sys

INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+\s*(.*)$")
GUARD_RE = re.compile(r"\b(cpuid|xgetbv)\b")
SIMD_RE = re.compile(r"\b(v[a-z0-9_]+|pshufb|pblendvb|pcmpgtq|lzcnt|tzcnt|pdep|pext|adox|adcx)\b")


def get_ifunc_symbols(binary_path: str) -> list[tuple[str, int, int]]:
    proc = subprocess.run(["readelf", "-sW", binary_path], capture_output=True, text=True, check=False)
    results = []
    for line in proc.stdout.splitlines():
        if "IFUNC" not in line:
            continue
        parts = line.split()
        # Typical readelf -sW columns: Num Value Size Type Bind Vis Ndx Name
        if len(parts) >= 8 and "IFUNC" in parts:
            idx = parts.index("IFUNC")
            try:
                addr = int(parts[1], 16)
                size = int(parts[2], 0)
                name = parts[-1]
                results.append((name, addr, size))
            except ValueError:
                continue
    return results


def scan_guards(binary_path: str, window: int = 24) -> None:
    ifuncs = get_ifunc_symbols(binary_path)
    if ifuncs:
        print(f"Found {len(ifuncs)} IFUNC symbol(s):")
        for name, addr, size in ifuncs:
            print(f"  - {name} @ 0x{addr:x} (size={size})")
        print()

    proc = subprocess.run(["objdump", "-d", binary_path], capture_output=True, text=True, check=False)
    insns: list[tuple[int, str]] = []
    for line in proc.stdout.splitlines():
        m = INSN_RE.match(line)
        if m:
            insns.append((int(m.group(1), 16), m.group(2).strip()))

    guard_hits = 0
    for i, (addr, asm) in enumerate(insns):
        if not GUARD_RE.search(asm):
            continue
        guard_hits += 1
        lo = max(0, i - window)
        hi = min(len(insns), i + window + 1)
        nearby_simd = sorted({
            m.group(0)
            for _, neighbor_asm in insns[lo:hi]
            for m in SIMD_RE.finditer(neighbor_asm)
        })
        print(f"[GUARD @ 0x{addr:x}] {asm}")
        if nearby_simd:
            print(f"   nearby SIMD mnemonics (within ±{window} insns): {', '.join(nearby_simd)}")

    print(f"\nTotal cpuid/xgetbv guard instructions found: {guard_hits}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Scan ELF binary for cpuid/xgetbv dispatch guards and IFUNCs.")
    parser.add_argument("binary", help="Path to target ELF binary")
    parser.add_argument("--window", type=int, default=24, help="Instruction window around guard (default: 24)")
    args = parser.parse_args()
    scan_guards(args.binary, args.window)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(1)
    main()