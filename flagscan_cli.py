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
DEFAULT_GLOBAL_SUMMARY = "./cpu_scan_summary.log"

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


def export_arch_file(export_path: str, arch_override: str | None = None) -> tuple[str, list[str]]:
    """Export compact architecture and sorted CPU flags to a JSON file without scanning binaries."""
    detected_arch, supported_flags = detect_host_cpu()
    arch = normalize_arch(arch_override) if arch_override else detected_arch
    sorted_flags = sorted(supported_flags)

    parent = os.path.dirname(os.path.abspath(export_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    payload = {
        "arch": arch,
        "flags": sorted_flags,
    }
    with open(export_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")

    return arch, sorted_flags


def load_arch_file(arch_file: str) -> tuple[str | None, set[str]]:
    """Load architecture and supported flags from a previously exported arch JSON file."""
    if not os.path.isfile(arch_file):
        raise FileNotFoundError(f"Architecture file not found: {arch_file}")

    with open(arch_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, dict) or not isinstance(data.get("flags"), list):
        raise ValueError(f"Invalid architecture file format in {arch_file}: expected object with 'flags' list")

    raw_arch = data.get("arch")
    arch = normalize_arch(raw_arch) if isinstance(raw_arch, str) and raw_arch.strip() else None
    flags = {str(tok).strip().lower() for tok in data["flags"] if str(tok).strip()}
    return arch, flags


def resolve_excluded_isa(
    isa_file: str,
    arch_override: str | None = None,
    arch_file: str | None = None,
    include_fallbacks: bool = False,
    extra_ignore_flags: set[str] | None = None,
) -> tuple[str, dict[str, list[str]], list[str], list[str]]:
    """
    Compute unsupported/excluded ISA flags and their mnemonic lists from isa_mnemonics.json
    compared against --arch-file or host CPU flags.
    """
    if not os.path.isfile(isa_file):
        raise FileNotFoundError(f"ISA dictionary not found: {isa_file}")

    with open(isa_file, "r", encoding="utf-8") as f:
        isa_db = json.load(f)

    if arch_file:
        file_arch, supported_flags = load_arch_file(arch_file)
        detected_arch = file_arch or normalize_arch(os.uname().machine)
    else:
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
    flag_mnemonics_map: dict[str, list[str]] = {}

    for flag_name, spec in arch_entries.items():
        flag_key = flag_name.lower()
        if flag_key in supported_flags or flag_key in ignore_set:
            continue

        if isinstance(spec, list):
            has_fallback = False
            raw_mnemonics = spec
        elif isinstance(spec, dict):
            has_fallback = bool(spec.get("runtime_fallback", False))
            raw_mnemonics = spec.get("mnemonics", [])
        else:
            continue

        if has_fallback and not include_fallbacks:
            skipped_fallbacks.append(flag_key)
            continue

        clean_mnemonics = [m for m in raw_mnemonics if m]
        if not clean_mnemonics:
            continue

        missing_flags.append(flag_key)
        flag_mnemonics_map[flag_key] = clean_mnemonics

    return arch, flag_mnemonics_map, missing_flags, skipped_fallbacks


def export_exclude_file(
    export_path: str,
    isa_file: str,
    arch_override: str | None = None,
    arch_file: str | None = None,
    include_fallbacks: bool = False,
    extra_ignore_flags: set[str] | None = None,
) -> tuple[str, list[str]]:
    """
    Export blacklisted/excluded ISA flags and their mnemonics to a standalone JSON file
    without scanning binaries.
    """
    arch, flag_mnemonics_map, missing_flags, _ = resolve_excluded_isa(
        isa_file=isa_file,
        arch_override=arch_override,
        arch_file=arch_file,
        include_fallbacks=include_fallbacks,
        extra_ignore_flags=extra_ignore_flags,
    )

    parent = os.path.dirname(os.path.abspath(export_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    payload = {
        "arch": arch,
        "excluded_flags": missing_flags,
        "patterns": flag_mnemonics_map,
    }
    with open(export_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")

    return arch, missing_flags


def load_exclude_file(
    exclude_file: str,
    isa_file: str | None = None,
    arch_override: str | None = None,
) -> tuple[str, dict[str, re.Pattern[str]], list[str], list[str]]:
    """
    Load a standalone excluded/blacklisted ISA JSON file directly, bypassing host CPU checks,
    --arch-file, --include-fallbacks, and standard ISA diffing.
    """
    if not os.path.isfile(exclude_file):
        raise FileNotFoundError(f"Excluded flags file not found: {exclude_file}")

    with open(exclude_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, dict):
        raise ValueError(f"Invalid excluded flags file format in {exclude_file}: expected JSON object")

    raw_arch = data.get("arch")
    arch = (
        normalize_arch(arch_override)
        if arch_override
        else (normalize_arch(raw_arch) if isinstance(raw_arch, str) and raw_arch.strip() else normalize_arch(os.uname().machine))
    )

    patterns_obj = data.get("patterns")
    excluded_list = data.get("excluded_flags")

    flag_patterns: dict[str, re.Pattern[str]] = {}
    target_flags: list[str] = []

    if isinstance(patterns_obj, dict) and patterns_obj:
        ordered_keys = (
            [str(k).strip().lower() for k in excluded_list if str(k).strip()]
            if isinstance(excluded_list, list)
            else [str(k).strip().lower() for k in patterns_obj.keys() if str(k).strip()]
        )
        # Preserve any keys in patterns_obj that weren't explicitly listed in excluded_flags
        for k in patterns_obj.keys():
            kl = str(k).strip().lower()
            if kl and kl not in ordered_keys:
                ordered_keys.append(kl)

        norm_patterns = {str(k).strip().lower(): v for k, v in patterns_obj.items()}
        for flag_key in ordered_keys:
            raw_mnemonics = norm_patterns.get(flag_key)
            if not isinstance(raw_mnemonics, list):
                continue
            clean_mnemonics = [str(m) for m in raw_mnemonics if str(m).strip()]
            if not clean_mnemonics:
                continue
            target_flags.append(flag_key)
            flag_patterns[flag_key] = re.compile(r"\b(" + "|".join(clean_mnemonics) + r")\b")

        return arch, flag_patterns, target_flags, []

    # Fallback if the exclude file only lists "excluded_flags" without embedded "patterns"
    if not isinstance(excluded_list, list):
        raise ValueError(
            f"Invalid excluded flags file in {exclude_file}: expected 'patterns' dict or 'excluded_flags' list"
        )
    if not isa_file or not os.path.isfile(isa_file):
        raise FileNotFoundError(
            f"Exclude file '{exclude_file}' has no embedded 'patterns', and ISA dictionary was not found: {isa_file}"
        )

    with open(isa_file, "r", encoding="utf-8") as f:
        isa_db = json.load(f)

    if arch not in isa_db or not isinstance(isa_db[arch], dict):
        available = [k for k in isa_db.keys() if not k.startswith("_")]
        raise RuntimeError(f"Architecture '{arch}' not defined in {isa_file}. Available: {', '.join(available)}")

    arch_entries = {k.lower(): v for k, v in isa_db[arch].items()}
    for raw_flag in excluded_list:
        flag_key = str(raw_flag).strip().lower()
        if not flag_key or flag_key not in arch_entries:
            continue
        spec = arch_entries[flag_key]
        raw_mnemonics = spec if isinstance(spec, list) else (spec.get("mnemonics", []) if isinstance(spec, dict) else [])
        clean_mnemonics = [str(m) for m in raw_mnemonics if str(m).strip()]
        if not clean_mnemonics:
            continue
        target_flags.append(flag_key)
        flag_patterns[flag_key] = re.compile(r"\b(" + "|".join(clean_mnemonics) + r")\b")

    return arch, flag_patterns, target_flags, []


def load_isa_entries(
    isa_file: str,
    arch_override: str | None = None,
    arch_file: str | None = None,
    include_fallbacks: bool = False,
    extra_ignore_flags: set[str] | None = None,
) -> tuple[str, dict[str, re.Pattern[str]], list[str], list[str]]:
    """
    Load ISA dictionary and return:
      - resolved_arch
      - dict mapping each active flag name -> compiled regex pattern
      - list of missing flags being scanned
      - list of runtime-fallback flags skipped
    """
    arch, flag_mnemonics_map, missing_flags, skipped_fallbacks = resolve_excluded_isa(
        isa_file=isa_file,
        arch_override=arch_override,
        arch_file=arch_file,
        include_fallbacks=include_fallbacks,
        extra_ignore_flags=extra_ignore_flags,
    )
    flag_patterns = {
        flag_key: re.compile(r"\b(" + "|".join(mnemonics) + r")\b")
        for flag_key, mnemonics in flag_mnemonics_map.items()
    }
    return arch, flag_patterns, missing_flags, skipped_fallbacks


def build_combined_pattern(flag_patterns: dict[str, re.Pattern[str]]) -> re.Pattern[str] | None:
    if not flag_patterns:
        return None
    parts = [pat.pattern for pat in flag_patterns.values()]
    return re.compile("|".join(f"(?:{p})" for p in parts))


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
            f.write("# Format: [addr=0x<hex>] [flags=<f1,f2>] <objdump line>\n\n")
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
    binary_path: str,
    chunk_start: int,
    chunk_end: int,
    combined_pattern: re.Pattern[str],
    flag_patterns: dict[str, re.Pattern[str]],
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
        if combined_pattern.search(rest):
            matched_flags = sorted(
                flag for flag, pat in flag_patterns.items() if pat.search(rest)
            )
            flags_tag = ",".join(matched_flags)
            hits.append(f"[addr=0x{insn_addr:x}] [flags={flags_tag}] {line}\n")
    return hits


def scan_binary(
    binary_path: str,
    log_path: str,
    combined_pattern: re.Pattern[str],
    flag_patterns: dict[str, re.Pattern[str]],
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
                executor.submit(
                    scan_chunk, binary_path, c_start, c_end, combined_pattern, flag_patterns
                ): (c_start, c_end)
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


def extract_flags_from_log(
    log_path: str, flag_patterns: dict[str, re.Pattern[str]]
) -> tuple[str | None, set[str]]:
    """
    Parse a raw scan log file and return (binary_path, set_of_incompatible_instruction_sets).
    Supports both '[flags=...]' tags and fallback regex matching on objdump lines.
    """
    binary_path: str | None = None
    found_flags: set[str] = set()

    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.rstrip("\r\n")
            if line.startswith("# Binary:"):
                binary_path = line.split(":", 1)[1].strip()
                continue
            if line.startswith("#") or not line.strip():
                continue

            m_tag = re.search(r"\[flags=([^\]]+)\]", line)
            if m_tag:
                for tok in m_tag.group(1).split(","):
                    flag = tok.strip()
                    if flag:
                        found_flags.add(flag)
                continue

            m_addr = ADDR_LINE_RE.search(line)
            insn_text = m_addr.group(3) if m_addr else line
            for flag, pat in flag_patterns.items():
                if pat.search(insn_text):
                    found_flags.add(flag)

    return binary_path, found_flags


def format_rel_path(binary_path: str | None, base_dir: str | None) -> str:
    if not binary_path:
        return "<unknown>"
    if base_dir:
        try:
            return os.path.relpath(binary_path, start=base_dir)
        except ValueError:
            pass
    if binary_path.startswith("./"):
        return binary_path[2:]
    return binary_path


def write_global_summary_log(
    global_log_path: str,
    log_files: list[str],
    flag_patterns: dict[str, re.Pattern[str]],
    base_dir: str | None = None,
) -> tuple[list[str], list[tuple[str, str, list[str]]]]:
    """
    Scan raw output logs, compute deduplicated lexicographical incompatible instruction sets
    globally and per binary file, and overwrite global_log_path.
    Returns (global_sorted_sets, [(rel_path, filename, sorted_sets), ...]).
    """
    global_sets: set[str] = set()
    per_binary: list[tuple[str, str, list[str]]] = []

    for log_path in sorted(log_files):
        if not os.path.isfile(log_path):
            continue
        bin_path, bin_flags = extract_flags_from_log(log_path, flag_patterns)
        global_sets.update(bin_flags)
        if not bin_flags:
            continue
        rel_path = format_rel_path(bin_path, base_dir)
        file_name = os.path.basename(bin_path) if bin_path else os.path.basename(log_path)
        sorted_bin_flags = sorted(bin_flags)
        per_binary.append((rel_path, file_name, sorted_bin_flags))

    sorted_global_sets = sorted(global_sets)

    parent = os.path.dirname(os.path.abspath(global_log_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    with open(global_log_path, "w", encoding="utf-8") as gf:
        gf.write("=== GLOBAL INCOMPATIBLE INSTRUCTION SETS ===\n")
        gf.write(" ".join(sorted_global_sets) + "\n\n")
        gf.write("=== PER-BINARY BREAKDOWN ===\n")
        for rel_path, file_name, flags_list in per_binary:
            sets_str = " ".join(flags_list)
            gf.write(f"Path: {rel_path} | File: {file_name} | Sets: {sets_str}\n")

    return sorted_global_sets, per_binary


def collect_log_files(log_dir: str | None, explicit_log_file: str | None) -> list[str]:
    files: list[str] = []
    if explicit_log_file and os.path.isfile(explicit_log_file):
        files.append(explicit_log_file)
    if log_dir and os.path.isdir(log_dir):
        for entry in sorted(os.listdir(log_dir)):
            full = os.path.join(log_dir, entry)
            if os.path.isfile(full) and entry.endswith(".log"):
                if full not in files:
                    files.append(full)
    return files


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
        "--global-log",
        dest="global_log",
        default=DEFAULT_GLOBAL_SUMMARY,
        help=f"Path to overwrite with the global deduplicated instruction-set summary (default: {DEFAULT_GLOBAL_SUMMARY})",
    )
    parser.add_argument(
        "--summarize-only",
        action="store_true",
        help="Skip binary scanning and regenerate --global-log from existing raw scan logs",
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
        "--arch-file",
        dest="arch_file",
        default=None,
        help="Load architecture and supported CPU flags from a JSON arch file instead of querying host CPU",
    )
    parser.add_argument(
        "--export-arch",
        dest="export_arch",
        default=None,
        help="Export local architecture and supported CPU flags to a JSON file and exit without scanning binaries",
    )
    parser.add_argument(
        "--export-exclude",
        dest="export_exclude",
        default=None,
        help="Build excluded/blacklisted ISA flags from --arch-file or local CPU info, save to JSON, and exit",
    )
    parser.add_argument(
        "--exclude-file",
        dest="exclude_file",
        default=None,
        help="Import excluded/blacklisted ISA JSON directly, bypassing host CPU, --arch-file, --include-fallbacks, and ISA diffing",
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

    if args.export_arch:
        try:
            arch, flags = export_arch_file(args.export_arch, arch_override=args.arch)
        except Exception as exc:
            sys.stderr.write(f"Error exporting architecture file: {exc}\n")
            sys.exit(1)
        print(f"Exported architecture '{arch}' ({len(flags)} flags) to {args.export_arch}")
        return

    extra_ignore = {tok.strip() for tok in args.ignore_flags.split(",") if tok.strip()}

    if args.export_exclude:
        try:
            arch, excluded_flags = export_exclude_file(
                export_path=args.export_exclude,
                isa_file=args.isa_file,
                arch_override=args.arch,
                arch_file=args.arch_file,
                include_fallbacks=args.include_fallbacks,
                extra_ignore_flags=extra_ignore,
            )
        except Exception as exc:
            sys.stderr.write(f"Error exporting excluded flags file: {exc}\n")
            sys.exit(1)
        print(
            f"Exported {len(excluded_flags)} excluded ISA flag(s) for '{arch}' to {args.export_exclude}: "
            f"{', '.join(excluded_flags) or 'none'}"
        )
        return

    try:
        if args.exclude_file:
            arch, flag_patterns, missing_flags, skipped_fallbacks = load_exclude_file(
                exclude_file=args.exclude_file,
                isa_file=args.isa_file,
                arch_override=args.arch,
            )
        else:
            arch, flag_patterns, missing_flags, skipped_fallbacks = load_isa_entries(
                isa_file=args.isa_file,
                arch_override=args.arch,
                arch_file=args.arch_file,
                include_fallbacks=args.include_fallbacks,
                extra_ignore_flags=extra_ignore,
            )
    except Exception as exc:
        sys.stderr.write(f"Error building ISA filter: {exc}\n")
        sys.exit(1)

    combined_pattern = build_combined_pattern(flag_patterns)

    if args.summarize_only:
        log_files = collect_log_files(args.log_dir, args.log_file)
        global_sets, _ = write_global_summary_log(
            global_log_path=args.global_log,
            log_files=log_files,
            flag_patterns=flag_patterns,
            base_dir=args.scan_dir,
        )
        print(f"Global summary written to {args.global_log}")
        print(f"Incompatible sets: {' '.join(global_sets)}")
        return

    source_label = f"exclude-file: {args.exclude_file}" if args.exclude_file else arch
    print(f"Target platform: {source_label}")
    print(f"Excluded ISA flags to scan ({len(missing_flags)}): {', '.join(missing_flags) or 'none'}")
    if skipped_fallbacks:
        print(
            f"Skipped runtime-fallback flags ({len(skipped_fallbacks)}): {', '.join(skipped_fallbacks)} "
            "(pass --include-fallbacks to scan)"
        )

    if args.dry_run_isa:
        print(f"Compiled regex: {combined_pattern.pattern if combined_pattern else '<empty>'}")
        return

    if combined_pattern is None:
        print("No excluded instruction sets configured to scan. Nothing to do.")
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
        scanned_logs: list[str] = []
        for bin_path in binaries:
            if not os.path.isfile(bin_path):
                sys.stderr.write(f"[SKIP] Missing file: {bin_path}\n")
                continue
            base_name = os.path.basename(bin_path)
            out_file = os.path.join(args.out_dir, f"{base_name}_cpu_scan.txt")
            log_path = os.path.join(args.log_dir, f"{base_name}.log")
            scanned_logs.append(log_path)

            print(f"[SCAN] {bin_path} -> {out_file} (log: {log_path})")
            completed, matches = scan_binary(
                binary_path=bin_path,
                log_path=log_path,
                combined_pattern=combined_pattern,
                flag_patterns=flag_patterns,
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

        global_sets, _ = write_global_summary_log(
            global_log_path=args.global_log,
            log_files=scanned_logs,
            flag_patterns=flag_patterns,
            base_dir=args.scan_dir,
        )
        print(f"Done. Scans in '{args.out_dir}/' and logs in '{args.log_dir}/' (total matches: {total_matches}).")
        print(f"Global summary written to {args.global_log}: {' '.join(global_sets)}")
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
        combined_pattern=combined_pattern,
        flag_patterns=flag_patterns,
        arch=arch,
        missing_flags=missing_flags,
        skipped_fallbacks=skipped_fallbacks,
        workers=args.workers,
        chunk_size=args.chunk_size,
    )
    write_global_summary_log(
        global_log_path=args.global_log,
        log_files=[resolved_log],
        flag_patterns=flag_patterns,
        base_dir=None,
    )


if __name__ == "__main__":
    main()