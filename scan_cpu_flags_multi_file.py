#!/usr/bin/env python3
import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
import json
import os
import re
import signal
import subprocess
import sys

ADDR_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})+)\s+(.*)$")
LAST_ADDR_RE = re.compile(r"\[addr=0x([0-9a-fA-F]+)\]")
ELF_FILE_RE = re.compile(r"\b(ELF|shared object|executable)\b")

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_ISA_FILE = os.path.join(SCRIPT_DIR, "isa_mnemonics.json")
DEFAULT_CHUNK_SIZE = 0x40000
DEFAULT_WORKERS = min(4, os.cpu_count() or 1)
DEFAULT_OUT_DIR = "./cpu_scans"
DEFAULT_LOG_DIR = "./cpu_scan_logs"

ARCH_ALIASES = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "i686": "x86_64",
    "i386": "x86_64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}


def normalize_arch(raw_arch: str) -> str:
    cleaned = raw_arch.strip().lower()
    return ARCH_ALIASES.get(cleaned, cleaned)


def detect_host_cpu() -> tuple[str, set[str]]:
    """Detect host CPU architecture and supported flags via lscpu (with /proc/cpuinfo fallback)."""
    arch = ""
    flags: set[str] = set()

    try:
        proc = subprocess.run(["lscpu"], capture_output=True, text=True, check=False)
        for line in proc.stdout.splitlines():
            if ":" not in line:
                continue
            key, _, val = line.partition(":")
            key_clean = key.strip().lower()
            val_clean = val.strip()
            if key_clean == "architecture":
                arch = normalize_arch(val_clean)
            elif key_clean in ("flags", "features"):
                flags.update(tok.lower() for tok in val_clean.split() if tok)
    except FileNotFoundError:
        pass

    if not arch:
        arch = normalize_arch(os.uname().machine)

    if not flags and os.path.exists("/proc/cpuinfo"):
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.lower().startswith(("flags", "features")) and ":" in line:
                    _, _, val = line.partition(":")
                    flags.update(tok.lower() for tok in val.split() if tok)
                    if flags:
                        break

    return arch, flags


def build_dynamic_pattern(
    isa_file: str,
    arch_override: str | None = None,
    include_fallbacks: bool = False,
    extra_ignore_flags: set[str] | None = None,
) -> tuple[re.Pattern[str] | None, str, list[str], list[str]]:
    """
    Load ISA dictionary and compile a regex for instructions NOT supported by the host CPU.
    Returns: (compiled_pattern, resolved_arch, target_missing_flags, skipped_fallback_flags)
    """
    if not os.path.isfile(isa_file):
        raise FileNotFoundError(f"ISA dictionary not found: {isa_file}")

    with open(isa_file, "r", encoding="utf-8") as f:
        isa_db = json.load(f)

    detected_arch, supported_flags = detect_host_cpu()
    arch = normalize_arch(arch_override) if arch_override else detected_arch

    if arch not in isa_db or not isinstance(isa_db[arch], dict):
        available = [k for k in isa_db.keys() if not k.startswith("_")]
        raise RuntimeError(
            f"Architecture '{arch}' not defined in {isa_file}. Available: {', '.join(available)}"
        )

    arch_entries: dict = isa_db[arch]
    ignore_set = {f.lower() for f in (extra_ignore_flags or set())}

    missing_flags: list[str] = []
    skipped_fallbacks: list[str] = []
    mnemonics: list[str] = []

    for flag_name, spec in arch_entries.items():
        flag_key = flag_name.lower()
        if flag_key in supported_flags or flag_key in ignore_set:
            continue

        # Support either {"mnemonics": [...], "runtime_fallback": bool} or a plain list
        if isinstance(spec, list):
            has_fallback = False
            flag_mnemonics = spec
        elif isinstance(spec, dict):
            has_fallback = bool(spec.get("runtime_fallback", False))
            flag_mnemonics = spec.get("mnemonics", [])
        else:
            continue

        if has_fallback and not include_fallbacks:
            skipped_fallbacks.append(flag_key)
            continue

        missing_flags.append(flag_key)
        mnemonics.extend(flag_mnemonics)

    # Deduplicate while preserving order
    unique_mnemonics = list(dict.fromkeys(m for m in mnemonics if m))
    if not unique_mnemonics:
        return None, arch, missing_flags, skipped_fallbacks

    pattern = re.compile(r"\b(" + "|".join(unique_mnemonics) + r")\b")
    return pattern, arch, missing_flags, skipped_fallbacks


def parse_size(value: str) -> int:
    s = value.strip().lower()
    if s.startswith("0x"):
        return int(s, 16)
    multipliers = {"k": 1024, "m": 1024 * 1024, "g": 1024 * 1024 * 1024}
    if s and s[-1] in multipliers:
        return int(float(s[:-1]) * multipliers[s[-1]])
    return int(s, 0)


def discover_binaries(target_dir: str) -> list[str]:
    find_cmd = [
        "find",
        target_dir,
        "-type",
        "f",
        "(",
        "-name",
        "*.node",
        "-o",
        "-executable",
        ")",
        "-exec",
        "file",
        "{}",
        "+",
    ]
    find_proc = subprocess.run(find_cmd, capture_output=True, text=True)
    if find_proc.returncode not in (0, 1) and not find_proc.stdout:
        raise RuntimeError(f"Failed to scan directory '{target_dir}': {find_proc.stderr.strip()}")

    binaries: list[str] = []
    seen: set[str] = set()
    for line in find_proc.stdout.splitlines():
        if not ELF_FILE_RE.search(line):
            continue
        path_part, _, _ = line.partition(": ")
        candidate = path_part.strip()
        if candidate and os.path.isfile(candidate) and candidate not in seen:
            seen.add(candidate)
            binaries.append(candidate)

    binaries.sort()
    return binaries


def get_scan_bounds(binary_path: str) -> tuple[int, int, str]:
    proc = subprocess.run(["readelf", "-S", binary_path], capture_output=True, text=True)
    for line in proc.stdout.splitlines():
        if ".text" in line:
            hex_tokens = re.findall(r"\b[0-9a-fA-F]{4,16}\b", line)
            if len(hex_tokens) >= 3:
                addr = int(hex_tokens[1], 16)
                size = int(hex_tokens[2], 16)
                if size > 0:
                    return addr, addr + size, ".text section"

    seg_proc = subprocess.run(["readelf", "-l", binary_path], capture_output=True, text=True)
    lines = seg_proc.stdout.splitlines()
    for i, line in enumerate(lines):
        if "LOAD" in line and "E" in line.split():
            hex_tokens = re.findall(r"\b0x[0-9a-fA-F]+\b", line)
            if len(hex_tokens) >= 5:
                vaddr = int(hex_tokens[2], 16)
                memsz = int(hex_tokens[4], 16)
                if memsz > 0:
                    return vaddr, vaddr + memsz, "executable LOAD segment"
            if i + 1 < len(lines):
                nxt_tokens = re.findall(r"\b0x[0-9a-fA-F]+\b", lines[i + 1])
                if len(nxt_tokens) >= 2:
                    vaddr = int(nxt_tokens[0], 16)
                    memsz = int(nxt_tokens[1], 16)
                    if memsz > 0:
                        return vaddr, vaddr + memsz, "executable LOAD segment"

    file_size = os.path.getsize(binary_path)
    if file_size > 0:
        return 0, file_size, "raw file offset fallback"

    raise RuntimeError(f"Could not determine non-empty scan range for {binary_path}")


def get_resume_address(log_path: str, start_addr: int) -> int:
    if not os.path.exists(log_path):
        return start_addr
    last_addr = None
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = LAST_ADDR_RE.search(line)
            if m:
                last_addr = int(m.group(1), 16)
    if last_addr is None:
        return start_addr
    return last_addr + 0x10


def ensure_log_header(
    log_path: str,
    binary_path: str,
    source_desc: str,
    start_addr: int,
    end_addr: int,
    resume_addr: int,
    arch: str,
    missing_flags: list[str],
    skipped_fallbacks: list[str],
) -> None:
    parent = os.path.dirname(os.path.abspath(log_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    if not os.path.exists(log_path) or os.path.getsize(log_path) == 0:
        with open(log_path, "w", encoding="utf-8") as f:
            f.write(f"# Binary: {binary_path}\n")
            f.write(f"# Platform: {arch}\n")
            f.write(f"# Missing flags scanned: {', '.join(missing_flags)}\n")
            if skipped_fallbacks:
                f.write(f"# Skipped fallback flags: {', '.join(skipped_fallbacks)}\n")
            f.write(f"# Bounds source: {source_desc}\n")
            f.write(f"# Range: 0x{start_addr:x} - 0x{end_addr:x}\n")
            f.write(f"# Resumed from: 0x{resume_addr:x}\n")
            f.write("# Format: [addr=0x<hex>] <objdump line>\n\n")
    else:
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"\n# --- Resumed scan at 0x{resume_addr:x} for {binary_path} ---\n")


def print_progress(current: int, start: int, end: int, matches: int) -> None:
    total = max(end - start, 1)
    done = min(max(current - start, 0), total)
    pct = (done / total) * 100.0
    bar_len = 30
    filled = int(bar_len * done / total)
    bar = "#" * filled + "-" * (bar_len - filled)
    sys.stderr.write(f"\r[{bar}] {pct:6.2f}% (0x{current:x}/0x{end:x}) | hits: {matches}")
    sys.stderr.flush()


def scan_chunk(
    binary_path: str, chunk_start: int, chunk_end: int, mnemonic_pattern: re.Pattern[str]
) -> list[str]:
    proc = subprocess.run(
        [
            "objdump",
            "-d",
            f"--start-address=0x{chunk_start:x}",
            f"--stop-address=0x{chunk_end:x}",
            binary_path,
        ],
        capture_output=True,
        text=True,
    )
    hits: list[str] = []
    for line in proc.stdout.splitlines():
        m_addr = ADDR_LINE_RE.match(line)
        if not m_addr:
            continue
        insn_addr = int(m_addr.group(1), 16)
        rest = m_addr.group(3)
        if mnemonic_pattern.search(rest):
            hits.append(f"[addr=0x{insn_addr:x}] {line}\n")
    return hits


def scan_binary(
    binary_path: str,
    log_path: str,
    mnemonic_pattern: re.Pattern[str],
    arch: str,
    missing_flags: list[str],
    skipped_fallbacks: list[str],
    workers: int = DEFAULT_WORKERS,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    summary_path: str | None = None,
) -> tuple[bool, int]:
    start_addr, end_addr, source_desc = get_scan_bounds(binary_path)
    resume_addr = get_resume_address(log_path, start_addr)
    if resume_addr >= end_addr:
        msg = f"Already reached end of range (0x{end_addr:x}) in {log_path}."
        print(msg)
        if summary_path:
            os.makedirs(os.path.dirname(os.path.abspath(summary_path)), exist_ok=True)
            with open(summary_path, "w", encoding="utf-8") as sf:
                sf.write(f"{msg}\n")
        return True, 0

    ensure_log_header(
        log_path=log_path,
        binary_path=binary_path,
        source_desc=source_desc,
        start_addr=start_addr,
        end_addr=end_addr,
        resume_addr=resume_addr,
        arch=arch,
        missing_flags=missing_flags,
        skipped_fallbacks=skipped_fallbacks,
    )

    chunks: list[tuple[int, int]] = []
    cur = resume_addr
    while cur < end_addr:
        nxt = min(cur + chunk_size, end_addr)
        chunks.append((cur, nxt))
        cur = nxt

    matches = 0
    completed_addr = resume_addr
    interrupted = False
    print_progress(completed_addr, start_addr, end_addr, matches)

    prev_sigint = signal.signal(signal.SIGINT, signal.SIG_IGN)
    executor = ProcessPoolExecutor(max_workers=workers)
    signal.signal(signal.SIGINT, prev_sigint)

    try:
        with open(log_path, "a", encoding="utf-8") as log_f:
            future_to_chunk = {
                executor.submit(scan_chunk, binary_path, c_start, c_end, mnemonic_pattern): (
                    c_start,
                    c_end,
                )
                for c_start, c_end in chunks
            }
            for fut in as_completed(future_to_chunk):
                c_start, c_end = future_to_chunk[fut]
                chunk_hits = fut.result()
                if chunk_hits:
                    log_f.writelines(chunk_hits)
                    log_f.flush()
                    matches += len(chunk_hits)
                if c_end > completed_addr:
                    completed_addr = c_end
                print_progress(completed_addr, start_addr, end_addr, matches)
    except KeyboardInterrupt:
        interrupted = True
        sys.stderr.write("\nCtrl-C received; canceling pending worker tasks...\n")
        executor.shutdown(wait=False, cancel_futures=True)
    else:
        executor.shutdown(wait=True)

    sys.stderr.write("\n")
    status = "Stopped early (Ctrl-C)" if interrupted else "Completed"
    summary_line = f"{status} ({source_desc}, {workers} workers). Matches written to {log_path}: {matches}"
    print(summary_line)

    if summary_path:
        os.makedirs(os.path.dirname(os.path.abspath(summary_path)), exist_ok=True)
        with open(summary_path, "w", encoding="utf-8") as sf:
            sf.write(f"{summary_line}\n")

    return not interrupted, matches


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Dynamically detect unsupported CPU ISA flags via lscpu and scan ELF binaries."
    )
    parser.add_argument("-b", "--binary", dest="binary_path", help="Path to a single target binary")
    parser.add_argument(
        "-d",
        "--dir",
        "--scan-dir",
        dest="scan_dir",
        help="Directory to recursively discover and scan ELF binaries, shared objects, and .node files",
    )
    parser.add_argument("-l", "--log-file", dest="log_file", help="Output log file (single-binary mode)")
    parser.add_argument(
        "--log-dir",
        dest="log_dir",
        default=DEFAULT_LOG_DIR,
        help=f"Directory for per-binary .log files in directory mode (default: {DEFAULT_LOG_DIR})",
    )
    parser.add_argument(
        "-o",
        "--out-dir",
        dest="out_dir",
        default=DEFAULT_OUT_DIR,
        help=f"Directory for per-binary summary files in directory mode (default: {DEFAULT_OUT_DIR})",
    )
    parser.add_argument(
        "-i",
        "--isa-file",
        dest="isa_file",
        default=DEFAULT_ISA_FILE,
        help=f"Path to external JSON ISA mnemonic dictionary (default: {DEFAULT_ISA_FILE})",
    )
    parser.add_argument(
        "--arch",
        dest="arch",
        default=None,
        help="Override detected platform architecture (e.g. x86_64, aarch64)",
    )
    parser.add_argument(
        "--include-fallbacks",
        action="store_true",
        help="Also scan instruction sets marked with runtime_fallback=true in the ISA dictionary",
    )
    parser.add_argument(
        "--ignore-flags",
        dest="ignore_flags",
        default="",
        help="Comma-separated list of additional flags to ignore (e.g. 'avx,avx2,adx')",
    )
    parser.add_argument(
        "--dry-run-isa",
        action="store_true",
        help="Print detected host platform, missing flags, and compiled regex, then exit",
    )
    parser.add_argument(
        "-w",
        "--workers",
        dest="workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Number of worker processes (default: {DEFAULT_WORKERS})",
    )
    parser.add_argument(
        "-c",
        "--chunk-size",
        dest="chunk_size",
        type=parse_size,
        default=DEFAULT_CHUNK_SIZE,
        help=f"Disassembly chunk size in bytes (default: 0x{DEFAULT_CHUNK_SIZE:x})",
    )
    parser.add_argument("pos_binary", nargs="?", help=argparse.SUPPRESS)
    parser.add_argument("pos_log_file", nargs="?", help=argparse.SUPPRESS)
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    extra_ignore = {tok.strip() for tok in args.ignore_flags.split(",") if tok.strip()}
    try:
        mnemonic_pattern, arch, missing_flags, skipped_fallbacks = build_dynamic_pattern(
            isa_file=args.isa_file,
            arch_override=args.arch,
            include_fallbacks=args.include_fallbacks,
            extra_ignore_flags=extra_ignore,
        )
    except Exception as exc:
        sys.stderr.write(f"Error building ISA filter: {exc}\n")
        sys.exit(1)

    print(f"Host platform: {arch}")
    print(f"Missing ISA flags to scan ({len(missing_flags)}): {', '.join(missing_flags) or 'none'}")
    if skipped_fallbacks:
        print(
            f"Skipped runtime-fallback flags ({len(skipped_fallbacks)}): {', '.join(skipped_fallbacks)} "
            "(pass --include-fallbacks to scan)"
        )

    if args.dry_run_isa:
        print(f"Compiled regex: {mnemonic_pattern.pattern if mnemonic_pattern else '<empty>'}")
        return

    if mnemonic_pattern is None:
        print("Your CPU supports all target instruction sets in the dictionary. Nothing to scan.")
        return

    binary_path = args.binary_path or args.pos_binary
    log_file = args.log_file or args.pos_log_file

    if args.workers < 1 or args.chunk_size <= 0:
        sys.stderr.write("Error: --workers must be >= 1 and --chunk-size must be > 0\n")
        sys.exit(1)

    if args.scan_dir and binary_path:
        sys.stderr.write("Error: specify either --dir or --binary, not both\n")
        sys.exit(1)

    if args.scan_dir:
        if not os.path.isdir(args.scan_dir):
            sys.stderr.write(f"Error: scan directory not found: {args.scan_dir}\n")
            sys.exit(1)
        os.makedirs(args.out_dir, exist_ok=True)
        os.makedirs(args.log_dir, exist_ok=True)

        binaries = discover_binaries(args.scan_dir)
        if not binaries:
            print(f"No ELF/shared-object/.node binaries found under '{args.scan_dir}'.")
            return

        print(f"Discovered {len(binaries)} binary file(s) under '{args.scan_dir}'.")
        total_matches = 0
        for bin_path in binaries:
            if not os.path.isfile(bin_path):
                sys.stderr.write(f"[SKIP] Missing file: {bin_path}\n")
                continue
            base_name = os.path.basename(bin_path)
            out_file = os.path.join(args.out_dir, f"{base_name}_cpu_scan.txt")
            log_path = os.path.join(args.log_dir, f"{base_name}.log")

            print(f"[SCAN] {bin_path} -> {out_file} (log: {log_path})")
            completed, matches = scan_binary(
                binary_path=bin_path,
                log_path=log_path,
                mnemonic_pattern=mnemonic_pattern,
                arch=arch,
                missing_flags=missing_flags,
                skipped_fallbacks=skipped_fallbacks,
                workers=args.workers,
                chunk_size=args.chunk_size,
                summary_path=out_file,
            )
            total_matches += matches
            if not completed:
                break

        print(f"Done. Scans in '{args.out_dir}/' and logs in '{args.log_dir}/' (total matches: {total_matches}).")
        return

    if not binary_path:
        parser.print_help()
        sys.exit(1)

    if not os.path.isfile(binary_path):
        sys.stderr.write(f"Error: binary not found: {binary_path}\n")
        sys.exit(1)

    resolved_log = log_file or f"{os.path.basename(binary_path)}.log"
    scan_binary(
        binary_path=binary_path,
        log_path=resolved_log,
        mnemonic_pattern=mnemonic_pattern,
        arch=arch,
        missing_flags=missing_flags,
        skipped_fallbacks=skipped_fallbacks,
        workers=args.workers,
        chunk_size=args.chunk_size,
    )


if __name__ == "__main__":
    main()