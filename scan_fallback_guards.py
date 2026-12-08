#!/usr/bin/env python3
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import re
import subprocess
import sys
import threading

INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+\s*(.*)$")
GUARD_RE = re.compile(r"\b(cpuid|xgetbv)\b")
SIMD_RE = re.compile(
    r"\b(v[a-z0-9_]+|pshufb|pblendvb|pcmpgtq|pinsrq|pinsrd|pinsrb|pextrq|pextrd|pextrb|lzcnt|tzcnt|pdep|pext|adox|adcx)\b"
)

DEFAULT_THREADS = min(4, os.cpu_count() or 1)
_STDERR_LOCK = threading.Lock()


def render_bar(done: int, total: int, label: str, suffix: str = "", width: int = 30) -> str:
    safe_total = max(total, 1)
    clamped = min(max(done, 0), safe_total)
    pct = (clamped / safe_total) * 100.0
    filled = int(width * clamped / safe_total)
    bar = "#" * filled + "-" * (width - filled)
    extra = f" | {suffix}" if suffix else ""
    return f"\r[{bar}] {pct:6.2f}% {label}{extra}"


def write_progress(line: str) -> None:
    with _STDERR_LOCK:
        sys.stderr.write(line)
        sys.stderr.flush()


def get_binary_size(binary_path: str) -> int:
    try:
        return max(os.path.getsize(binary_path), 1)
    except OSError:
        return 1


def get_ifunc_symbols(binary_path: str) -> list[tuple[str, int, int]]:
    proc = subprocess.run(["readelf", "-sW", binary_path], capture_output=True, text=True, check=False)
    results: list[tuple[str, int, int]] = []
    for line in proc.stdout.splitlines():
        parts = line.split()
        if "IFUNC" in parts and len(parts) >= 8:
            try:
                addr = int(parts[1], 16)
                size = int(parts[2], 0)
                name = parts[-1]
                results.append((name, addr, size))
            except ValueError:
                continue
    return results


def disassemble_instructions(binary_path: str, quiet: bool = False) -> list[tuple[int, str]]:
    file_size = get_binary_size(binary_path)
    insns: list[tuple[int, str]] = []
    proc = subprocess.Popen(
        ["objdump", "-d", binary_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
    )

    last_addr = 0
    line_counter = 0
    if not quiet:
        write_progress(render_bar(0, file_size, "disassembling", f"insns: 0"))

    assert proc.stdout is not None
    try:
        for raw_line in proc.stdout:
            m = INSN_RE.match(raw_line)
            if m:
                addr = int(m.group(1), 16)
                asm = m.group(2).strip()
                insns.append((addr, asm))
                last_addr = addr
                line_counter += 1
                if not quiet and line_counter % 4096 == 0:
                    approx_done = min(last_addr & 0xFFFFFFFF, file_size)
                    write_progress(render_bar(approx_done, file_size, "disassembling", f"insns: {len(insns)}"))
    finally:
        proc.stdout.close()
        proc.wait()

    if not quiet:
        write_progress(render_bar(file_size, file_size, "disassembling", f"insns: {len(insns)}"))
        sys.stderr.write("\n")
        sys.stderr.flush()

    return insns


def scan_slice(
    insns: list[tuple[int, str]],
    start_idx: int,
    end_idx: int,
    window: int,
) -> list[tuple[int, int, str, list[str]]]:
    """Return list of (index, addr, asm, nearby_simd_mnemonics) for guard hits in [start_idx, end_idx)."""
    hits: list[tuple[int, int, str, list[str]]] = []
    total_insns = len(insns)
    for i in range(start_idx, end_idx):
        addr, asm = insns[i]
        if not GUARD_RE.search(asm):
            continue
        lo = max(0, i - window)
        hi = min(total_insns, i + window + 1)
        nearby_simd = sorted(
            {
                m.group(0)
                for _, neighbor_asm in insns[lo:hi]
                for m in SIMD_RE.finditer(neighbor_asm)
            }
        )
        hits.append((i, addr, asm, nearby_simd))
    return hits


def run_scan(
    binary_path: str,
    window: int = 24,
    threads: int = DEFAULT_THREADS,
    output_path: str | None = None,
    quiet: bool = False,
) -> str:
    if not os.path.isfile(binary_path):
        raise FileNotFoundError(f"Binary not found: {binary_path}")

    ifuncs = get_ifunc_symbols(binary_path)
    insns = disassemble_instructions(binary_path, quiet=quiet)

    lines_out: list[str] = []
    if ifuncs:
        lines_out.append(f"Found {len(ifuncs)} IFUNC symbol(s):")
        for name, addr, size in ifuncs:
            lines_out.append(f"  - {name} @ 0x{addr:x} (size={size})")
        lines_out.append("")

    total_insns = len(insns)
    target_chunks = max(threads * 8, 16)
    chunk_size = max(1, min(4096, (total_insns + target_chunks - 1) // target_chunks)) if total_insns else 1
    slices = [(s, min(s + chunk_size, total_insns)) for s in range(0, total_insns, chunk_size)]

    all_hits: list[tuple[int, int, str, list[str]]] = []
    done_chunks = 0
    if not quiet:
        write_progress(render_bar(0, len(slices), f"0/{len(slices)} chunks", "guards: 0"))

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futures = [pool.submit(scan_slice, insns, s, e, window) for s, e in slices]
        for fut in as_completed(futures):
            all_hits.extend(fut.result())
            done_chunks += 1
            if not quiet:
                write_progress(
                    render_bar(done_chunks, len(slices), f"{done_chunks}/{len(slices)} chunks", f"guards: {len(all_hits)}")
                )

    if not quiet:
        sys.stderr.write("\n")
        sys.stderr.flush()

    all_hits.sort(key=lambda item: item[0])
    for _, addr, asm, nearby_simd in all_hits:
        lines_out.append(f"[GUARD @ 0x{addr:x}] {asm}")
        if nearby_simd:
            lines_out.append(f"   nearby SIMD mnemonics (within +-{window} insns): {', '.join(nearby_simd)}")

    lines_out.append(f"\nTotal cpuid/xgetbv guard instructions found: {len(all_hits)}")
    report = "\n".join(lines_out) + "\n"

    if output_path:
        parent = os.path.dirname(os.path.abspath(output_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(report)

    if not quiet or not output_path:
        sys.stdout.write(report)

    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan ELF binary for cpuid/xgetbv dispatch guards and IFUNCs with multi-threading."
    )
    parser.add_argument("binary", help="Path to target ELF binary")
    parser.add_argument("--window", type=int, default=24, help="Instruction window around guard (default: 24)")
    parser.add_argument(
        "-t",
        "--threads",
        type=int,
        default=DEFAULT_THREADS,
        help=f"Number of worker threads for guard window analysis (default: {DEFAULT_THREADS})",
    )
    parser.add_argument(
        "-o",
        "--output",
        dest="output_path",
        default=None,
        help="Write scan report to a file",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress progress bar and stdout report when writing to --output",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.threads < 1 or args.window < 0:
        sys.stderr.write("Error: --threads must be >= 1 and --window must be >= 0\n")
        sys.exit(1)
    try:
        run_scan(
            binary_path=args.binary,
            window=args.window,
            threads=args.threads,
            output_path=args.output_path,
            quiet=args.quiet,
        )
    except Exception as exc:
        sys.stderr.write(f"Error: {exc}\n")
        sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(1)
    main()