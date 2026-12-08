#!/usr/bin/env python3
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import re
import subprocess
import sys
import tempfile
import threading

INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+\s*(.*)$")
GUARD_RE = re.compile(r"\b(cpuid|xgetbv)\b")
MNEMONIC_TOKEN_RE = re.compile(r"^\s*([a-zA-Z0-9_]+)")
SIMD_RE = re.compile(
    r"\b(v[a-z0-9_]+|pshufb|pblendvb|pcmpgtq|pinsrq|pinsrd|pinsrb|pextrq|pextrd|pextrb|lzcnt|tzcnt|pdep|pext|adox|adcx)\b"
)
BRANCH_TARGET_RE = re.compile(r"\b(j[a-z]+|call)\s+\*?(?:0x)?([0-9a-fA-F]+)")
PC_HEX_RE = re.compile(r"\b0x([0-9a-fA-F]+)\b")
BT_FRAME_RE = re.compile(r"\s*#(\d+)\s+0x([0-9a-fA-F]+)\b")
MAPPING_RE = re.compile(
    r"^\s*0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+(\S+)(?:\s+(.*))?$"
)
STACK_LINE_RE = re.compile(r"^\s*0x([0-9a-fA-F]+):\s+(.*)$")
REG_PTR_RE = re.compile(r"^\s*(rip|rsp|rbp)\s+0x([0-9a-fA-F]+)\b")

DEFAULT_ISA_MNEMONICS: dict[str, dict[str, object]] = {
    "ssse3": {
        "runtime_fallback": False,
        "mnemonics": [
            "pshufb", "pmaddubsw", "phaddw", "phaddd", "phaddsw",
            "phsubw", "phsubd", "phsubsw", "psignb", "psignw",
            "psignd", "pmulhrsw", "palignr", "pabsb", "pabsw", "pabsd",
        ],
    },
    "sse4_1": {
        "runtime_fallback": False,
        "mnemonics": [
            "pinsrq", "pinsrd", "pinsrb", "pextrq", "pextrd", "pextrb",
            "pblendvb", "pblendw", "blendps", "blendpd", "blendvps", "blendvpd",
            "ptest", "pcmpeqq", "packusdw", "pmovsx\\w*", "pmovzx\\w*",
            "mpsadbw", "phminposuw", "pmuldq", "pmulld", "dpps", "dppd",
            "roundps", "roundpd", "roundss", "roundsd", "insertps", "extractps",
        ],
    },
    "sse4_2": {
        "runtime_fallback": False,
        "mnemonics": ["pcmpgtq", "pcmpestri", "pcmpestrm", "pcmpistri", "pcmpistrm", "crc32"],
    },
    "popcnt": {"runtime_fallback": False, "mnemonics": ["popcnt"]},
    "abm": {"runtime_fallback": False, "mnemonics": ["lzcnt"]},
    "bmi1": {"runtime_fallback": False, "mnemonics": ["tzcnt", "bextr", "blsi", "blsr", "blsmsk", "andn"]},
    "bmi2": {"runtime_fallback": False, "mnemonics": ["pdep", "pext", "bzhi", "mulx", "rorx", "sarx", "shlx", "shrx"]},
    "adx": {"runtime_fallback": True, "mnemonics": ["adox", "adcx"]},
    "avx": {
        "runtime_fallback": True,
        "mnemonics": [
            "vzeroupper", "vzeroall", "vbroadcast\\w*",
            "vmovaps", "vmovups", "vmovdqa", "vmovdqu",
            "vaddps", "vaddpd", "vsubps", "vsubpd", "vmulps", "vmulpd",
        ],
    },
    "avx2": {
        "runtime_fallback": True,
        "mnemonics": [
            "vpbroadcast\\w*", "vpadd\\w*", "vpsub\\w*", "vpmul\\w*",
            "vmovdqu\\w*", "vperm\\w*", "vpgather\\w*",
        ],
    },
    "fma": {"runtime_fallback": True, "mnemonics": ["vfmadd\\w*", "vfmsub\\w*", "vfnmadd\\w*", "vfnmsub\\w*"]},
    "avx512f": {"runtime_fallback": True, "mnemonics": ["vpternlog\\w*", "vpmovm2\\w*", "vpmov\\w*2m", "kmov\\w*", "kortest\\w*"]},
}

DEFAULT_BUNDLE_TAGS: list[dict[str, object]] = [
    {"name": "Bun standalone bundle", "sections": [".bun", ".bun_builtins", "bun"], "strings": ["bun:", "__bun"]},
    {"name": "JavaScriptCore / WTF runtime", "sections": ["jsc", "wtf"], "strings": ["JavaScriptCore"]},
    {"name": "V8 runtime", "sections": ["v8"], "strings": ["v8::Isolate"]},
    {"name": "Node.js / libuv runtime", "sections": [], "strings": ["node_version", "libuv"]},
]

DEFAULT_THREADS = min(4, os.cpu_count() or 1)
_STDERR_LOCK = threading.Lock()

GDB_HELPER_SCRIPT = """import gdb

def on_stop(event):
    if isinstance(event, gdb.SignalEvent) and event.stop_signal == "SIGILL":
        frame = gdb.selected_frame()
        pc = frame.pc()
        print(f"[GDB_SIGILL] pc=0x{pc:x}")
        try:
            for reg in ("rip", "rsp", "rbp"):
                val = frame.read_register(reg)
                print(f"[GDB_REG] {reg} 0x{int(val) & 0xffffffffffffffff:x}")
        except Exception:
            pass
        try:
            gdb.execute("x/12i $pc-24", to_string=False)
        except gdb.error:
            pass
        try:
            gdb.execute("bt 12", to_string=False)
        except gdb.error:
            pass
        try:
            gdb.execute("x/48gx $rsp", to_string=False)
        except gdb.error:
            pass
        try:
            gdb.execute("info proc mappings", to_string=False)
        except gdb.error:
            pass
        gdb.execute("quit")

gdb.events.stop.connect(on_stop)
gdb.execute("set pagination off")
gdb.execute("run")
"""


def require_existing_file(path: str | None, flag_name: str) -> str | None:
    """Validate that a user-supplied file path exists and is a regular file."""
    if path is None:
        return None
    if not os.path.isfile(path):
        raise FileNotFoundError(f"{flag_name} file not found: {path}")
    return path


def sanitize_paths(text: str, base_dir: str | None = None) -> str:
    """
    Replace paths under the current working directory (or base_dir) with relative paths,
    and mask any remaining /home/<user> or $HOME prefixes so user home directories are hidden.
    """
    if not text:
        return text

    cwd_abs = os.path.abspath(base_dir or os.getcwd())
    home_abs = os.path.abspath(os.path.expanduser("~"))
    env_home = os.environ.get("HOME", "").strip()

    def _relativize_match(match: re.Match[str]) -> str:
        raw_path = match.group(0)
        # Preserve trailing punctuation if any
        trailing = ""
        while raw_path and raw_path[-1] in "),;:'\"]":
            trailing = raw_path[-1] + trailing
            raw_path = raw_path[:-1]
        if not raw_path:
            return match.group(0)

        abs_candidate = os.path.abspath(raw_path)
        try:
            common = os.path.commonpath([cwd_abs, abs_candidate])
            if common == cwd_abs:
                rel = os.path.relpath(abs_candidate, start=cwd_abs)
                if rel == ".":
                    return "." + trailing
                if not rel.startswith("."):
                    rel = "./" + rel
                return rel + trailing
        except ValueError:
            pass

        for h in {home_abs, env_home}:
            if h and abs_candidate.startswith(h.rstrip("/") + "/"):
                sub = abs_candidate[len(h.rstrip("/")) :]
                return "~" + sub + trailing
            if h and abs_candidate == h.rstrip("/"):
                return "~" + trailing

        return match.group(0)

    # Match POSIX file paths containing at least two path segments
    sanitized = re.sub(r"(?:/[A-Za-z0-9_.-]+){2,}/?", _relativize_match, text)

    # Fallback mask for any remaining literal home directory strings
    for h in {home_abs, env_home}:
        if h and h != "/":
            sanitized = sanitized.replace(h, "~")

    sanitized = re.sub(r"/home/[A-Za-z0-9_.-]+(?=(?:/|\s|$))", "~", sanitized)
    return sanitized


def parse_hex_addr(raw: str | None) -> int | None:
    if not raw:
        return None
    s = raw.strip().lower()
    if s.startswith("0x"):
        return int(s, 16)
    return int(s, 16)


def parse_exec_ranges(gdb_text: str) -> list[tuple[int, int, str]]:
    exec_ranges: list[tuple[int, int, str]] = []
    for line in gdb_text.splitlines():
        m_map = MAPPING_RE.match(line)
        if m_map:
            start_a = int(m_map.group(1), 16)
            end_a = int(m_map.group(2), 16)
            perms = m_map.group(3)
            objfile = (m_map.group(4) or "").strip()
            if "x" in perms:
                exec_ranges.append((start_a, end_a, objfile))
    return exec_ranges


def load_bundle_tags(path: str | None) -> list[dict[str, object]]:
    checked = require_existing_file(path, "--bundle-tags-json")
    if not checked:
        return DEFAULT_BUNDLE_TAGS
    with open(checked, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict) and isinstance(data.get("bundles"), list):
        return [item for item in data["bundles"] if isinstance(item, dict)]
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return DEFAULT_BUNDLE_TAGS


def detect_bundle_type(binary_path: str, section_names: list[str], bundle_tags_path: str | None = None) -> str:
    rules = load_bundle_tags(bundle_tags_path)
    sec_lower = [s.lower() for s in section_names]
    matched: list[str] = []
    strings_loaded = False
    sample_strings = ""

    for rule in rules:
        name = str(rule.get("name", "")).strip()
        if not name:
            continue
        sec_patterns = [str(p).lower() for p in rule.get("sections", []) if str(p).strip()]
        str_patterns = [str(p).lower() for p in rule.get("strings", []) if str(p).strip()]

        sec_hit = any(pat in sec for pat in sec_patterns for sec in sec_lower)
        str_hit = False
        if not sec_hit and str_patterns:
            if not strings_loaded:
                strings_proc = subprocess.run(
                    ["strings", "-n", "6", binary_path], capture_output=True, text=True, check=False
                )
                sample_strings = strings_proc.stdout[:300000].lower()
                strings_loaded = True
            str_hit = any(pat in sample_strings for pat in str_patterns)

        if sec_hit or str_hit:
            matched.append(name)

    return ", ".join(matched) if matched else "Standard ELF / native runtime (no specialized bundle tag detected)"


def load_isa_mnemonics(path: str | None, arch: str = "x86_64") -> dict[str, tuple[bool, list[re.Pattern[str]]]]:
    checked = require_existing_file(path, "--isa-mnemonics")
    raw_map: dict[str, dict[str, object]] = DEFAULT_ISA_MNEMONICS
    if checked:
        with open(checked, encoding="utf-8") as f:
            data = json.load(f)
        arch_block = data.get(arch) if isinstance(data, dict) else None
        if isinstance(arch_block, dict):
            raw_map = arch_block

    compiled: dict[str, tuple[bool, list[re.Pattern[str]]]] = {}
    for flag, spec in raw_map.items():
        if not isinstance(spec, dict):
            continue
        fallback = bool(spec.get("runtime_fallback", False))
        pats: list[re.Pattern[str]] = []
        for pat in spec.get("mnemonics", []):
            if isinstance(pat, str) and pat.strip():
                pats.append(re.compile(f"^(?:{pat})$", re.IGNORECASE))
        compiled[flag] = (fallback, pats)
    return compiled


def load_baseline_flags(path: str | None) -> set[str]:
    checked = require_existing_file(path, "--baseline-json")
    if not checked:
        return set()
    with open(checked, encoding="utf-8") as f:
        data = json.load(f)
    flags = data.get("flags", []) if isinstance(data, dict) else []
    return {str(fl).strip() for fl in flags if str(fl).strip()}


def load_excluded_flags(path: str | None) -> set[str]:
    checked = require_existing_file(path, "--exclude-json")
    if not checked:
        return set()
    with open(checked, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        return set()
    excluded = {str(fl).strip() for fl in data.get("excluded_flags", []) if str(fl).strip()}
    patterns = data.get("patterns", {})
    if isinstance(patterns, dict):
        excluded.update(str(k).strip() for k in patterns.keys() if str(k).strip())
    return excluded


def classify_instruction_isa(
    asm: str,
    isa_table: dict[str, tuple[bool, list[re.Pattern[str]]]],
    baseline_flags: set[str],
    excluded_flags: set[str],
) -> list[dict[str, object]]:
    m_mnem = MNEMONIC_TOKEN_RE.match(asm)
    if not m_mnem:
        return []
    mnemonic = m_mnem.group(1).lower()
    matches: list[dict[str, object]] = []
    for flag, (runtime_fallback, patterns) in isa_table.items():
        if any(pat.match(mnemonic) for pat in patterns):
            in_baseline = (flag in baseline_flags) if baseline_flags else None
            in_excluded = (flag in excluded_flags) if excluded_flags else None
            unsupported_by_baseline = (in_baseline is False) or (in_excluded is True)
            matches.append(
                {
                    "flag": flag,
                    "mnemonic": mnemonic,
                    "runtime_fallback": runtime_fallback,
                    "in_baseline": in_baseline,
                    "in_excluded": in_excluded,
                    "unsupported_by_baseline": unsupported_by_baseline,
                }
            )
    return matches


def inspect_binary_metadata(
    binary_path: str,
    fault_pc: int | None = None,
    isa_mnemonics_path: str | None = None,
    baseline_path: str | None = None,
    exclude_path: str | None = None,
    bundle_tags_path: str | None = None,
) -> list[str]:
    """
    Summarize debug symbol availability, bundle/runtime indicators from ELF sections/JSON rules,
    and ISA flag classification around the fault PC (if available).
    """
    lines: list[str] = ["=== Binary & CPU Feature Diagnostics ==="]

    # 1. Debug symbols / DWARF / symbol table check
    has_debug_sections = False
    has_symtab = False
    section_names: list[str] = []
    sec_proc = subprocess.run(["readelf", "-SW", binary_path], capture_output=True, text=True, check=False)
    for line in sec_proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0].startswith("[") and parts[0].endswith("]"):
            sec_name = parts[1]
            sec_type = parts[2]
            section_names.append(sec_name)
            if sec_name.startswith(".debug") or sec_name in (".zdebug_info", ".zdebug_line"):
                has_debug_sections = True
            if sec_type == "SYMTAB" or sec_name == ".symtab":
                has_symtab = True

    if has_debug_sections and has_symtab:
        sym_status = "Present (.debug* sections and .symtab found)"
    elif has_symtab:
        sym_status = "Partial (.symtab present, but no DWARF .debug* sections; source/line info unavailable)"
    else:
        sym_status = "Absent (stripped/no DWARF .debug* sections or .symtab; addr2line/function names will be '??')"
    lines.append(f"  - Debug & symbol info: {sym_status}")

    bundle_desc = detect_bundle_type(binary_path, section_names, bundle_tags_path=bundle_tags_path)
    lines.append(f"  - Runtime / bundle type: {bundle_desc}")

    # 3. ISA mnemonic & baseline support check around fault_pc
    if fault_pc is not None:
        isa_table = load_isa_mnemonics(isa_mnemonics_path)
        baseline_flags = load_baseline_flags(baseline_path)
        excluded_flags = load_excluded_flags(exclude_path)
        insns = disassemble_window_brief(binary_path, fault_pc - 0x18, fault_pc + 0x10)
        fault_asm = ""
        for addr, asm in insns:
            if addr == fault_pc:
                fault_asm = asm
                break
        if not fault_asm and insns:
            nearest_addr, nearest_asm = min(insns, key=lambda item: abs(item[0] - fault_pc))
            fault_asm = f"{nearest_asm} (nearest @ 0x{nearest_addr:x})"

        if fault_asm:
            lines.append(f"  - Fault instruction @ 0x{fault_pc:x}: {fault_asm}")
            isa_hits = classify_instruction_isa(fault_asm, isa_table, baseline_flags, excluded_flags)
            if isa_hits:
                for hit in isa_hits:
                    flag = str(hit["flag"])
                    fb = "yes" if hit["runtime_fallback"] else "no"
                    base_str = (
                        "in baseline"
                        if hit["in_baseline"] is True
                        else ("NOT in baseline" if hit["in_baseline"] is False else "baseline check skipped")
                    )
                    excl_str = (
                        "in excluded_flags"
                        if hit["in_excluded"] is True
                        else ("not in excluded_flags" if hit["in_excluded"] is False else "exclude check skipped")
                    )
                    flag_verdict = "LIKELY UNSUPPORTED ON BASELINE" if hit["unsupported_by_baseline"] else "check CPU flags"
                    lines.append(
                        f"  - ISA match: mnemonic '{hit['mnemonic']}' maps to flag '{flag}' "
                        f"(runtime_fallback={fb}; {base_str}; {excl_str}) -> {flag_verdict}"
                    )
            else:
                lines.append(f"  - ISA match: '{fault_asm}' did not match configured ISA mnemonic patterns.")

    lines.append("")
    return lines


def detect_gdb_caller_confusion(gdb_text: str) -> tuple[list[str], list[tuple[int, int]]]:
    """
    Analyze GDB backtrace and optional memory mappings for suspicious/confusing frames
    (e.g., null sentinel, unaligned addresses, or addresses outside executable mappings).
    Returns (report_lines, parsed_frames).
    """
    exec_ranges = parse_exec_ranges(gdb_text)

    def is_executable(addr: int) -> bool | None:
        if not exec_ranges:
            return None
        return any(s <= addr < e for s, e, _ in exec_ranges)

    frames: list[tuple[int, int]] = []
    for line in gdb_text.splitlines():
        m_bt = BT_FRAME_RE.match(line)
        if m_bt:
            frames.append((int(m_bt.group(1), 10), int(m_bt.group(2), 16)))

    if not frames:
        return [], []

    findings: list[str] = ["=== GDB Caller Confusion Analysis ==="]
    suspect_count = 0
    for idx, addr in frames:
        reasons: list[str] = []
        if addr == 0:
            reasons.append("null/sentinel address")
        elif addr % 2 != 0:
            reasons.append("odd/unaligned address (likely data/tagged value, not code)")
        elif addr % 4 != 0:
            reasons.append("non-4-byte-aligned address")

        in_exec = is_executable(addr)
        if addr != 0 and in_exec is False:
            reasons.append("outside executable (r-xp) mappings")

        if reasons:
            suspect_count += 1
            findings.append(f"  [SUSPECT frame #{idx} @ 0x{addr:x}] -> {', '.join(reasons)}")
        else:
            exec_note = " (in r-xp mapping)" if in_exec is True else ""
            findings.append(f"  [OK      frame #{idx} @ 0x{addr:x}]{exec_note}")

    if suspect_count > 0:
        findings.append(
            f"Summary: {suspect_count} of {len(frames)} backtrace frame(s) look suspect (likely missing frame pointer or heap/stack values)."
        )
    else:
        findings.append(f"Summary: all {len(frames)} backtrace frame(s) appear valid.")
    findings.append("")
    return findings, frames


def disassemble_window_brief(
    binary_path: str,
    start_addr: int,
    stop_addr: int,
) -> list[tuple[int, str]]:
    proc = subprocess.run(
        [
            "objdump",
            "-d",
            f"--start-address=0x{max(0, start_addr):x}",
            f"--stop-address=0x{max(0, stop_addr):x}",
            binary_path,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    insns: list[tuple[int, str]] = []
    for line in proc.stdout.splitlines():
        m = INSN_RE.match(line)
        if m:
            insns.append((int(m.group(1), 16), m.group(2).strip()))
    return insns


def recover_probable_callers(
    gdb_text: str,
    frames: list[tuple[int, int]],
    binary_path: str | None = None,
    fault_pc: int | None = None,
) -> list[str]:
    """
    When probable false-positive frames are detected in GDB backtrace, inspect stack memory dumps
    for candidate return addresses inside executable (r-xp) ranges and show preceding call/branch context.
    """
    suspect_frames = [
        (idx, addr)
        for idx, addr in frames
        if addr == 0 or addr % 4 != 0 or addr > 0x700000000000 or (0x6000000 <= addr <= 0x20000000)
    ]
    if not suspect_frames:
        return []

    exec_ranges = parse_exec_ranges(gdb_text)
    regs: dict[str, int] = {}
    stack_words: list[tuple[int, int]] = []

    for line in gdb_text.splitlines():
        m_reg = REG_PTR_RE.match(line)
        if m_reg:
            regs[m_reg.group(1).lower()] = int(m_reg.group(2), 16)
            continue

        m_stk = STACK_LINE_RE.match(line)
        if m_stk:
            base_qword_addr = int(m_stk.group(1), 16)
            # Filter out memory mapping lines (which start with 0xADDR 0xEND ...)
            tokens = m_stk.group(2).split()
            qwords: list[int] = []
            for tok in tokens:
                if tok.startswith("0x"):
                    try:
                        qwords.append(int(tok, 16))
                    except ValueError:
                        break
                elif tok.startswith("<"):
                    continue
                else:
                    break
            if len(qwords) in (1, 2, 4):
                for offset_idx, qw in enumerate(qwords):
                    stack_words.append((base_qword_addr + offset_idx * 8, qw))

    def in_exec_mapping(val: int) -> tuple[bool, str]:
        if exec_ranges:
            for s, e, obj in exec_ranges:
                if s <= val < e:
                    return True, obj or "r-xp"
            return False, ""
        # Fallback heuristic when no mappings are present: typical non-PIE/low-PIE x86_64 code range
        if 0x400000 <= val < 0x10000000:
            return True, "heuristic-code"
        return False, ""

    candidates: list[tuple[int, int, str]] = []
    seen_vals: set[int] = set()
    for stack_slot_addr, word_val in stack_words:
        if word_val in seen_vals or word_val == 0:
            continue
        if fault_pc is not None and word_val == fault_pc:
            continue
        ok, obj = in_exec_mapping(word_val)
        if ok:
            seen_vals.add(word_val)
            candidates.append((stack_slot_addr, word_val, obj))

    lines: list[str] = ["=== Probable Caller Recovery (Post-Confusion Heuristic) ==="]
    if regs:
        reg_summary = ", ".join(f"{k}=0x{v:x}" for k, v in sorted(regs.items()))
        lines.append(f"  Captured registers: {reg_summary}")

    if not candidates:
        lines.append(
            "  No executable-range return-address candidates found in stack dump (include 'x/48gx $rsp' and 'info proc mappings' in GDB output for richer recovery)."
        )
        lines.append("")
        return lines

    lines.append(f"  Found {len(candidates)} candidate executable return/code address(es) on stack:")
    for slot_addr, ret_addr, obj in candidates[:10]:
        note = f" [{obj}]" if obj else ""
        lines.append(f"    - stack[0x{slot_addr:x}] -> 0x{ret_addr:x}{note}")
        if binary_path and os.path.isfile(binary_path):
            nearby = disassemble_window_brief(binary_path, ret_addr - 0x24, ret_addr + 0x8)
            call_like = [(a, asm) for a, asm in nearby if BRANCH_TARGET_RE.search(asm) and a <= ret_addr]
            if call_like:
                last_a, last_asm = call_like[-1]
                lines.append(f"        preceding branch/call: 0x{last_a:x}: {last_asm}")
            elif nearby:
                prev_a, prev_asm = nearby[-1]
                lines.append(f"        nearest prior insn:    0x{prev_a:x}: {prev_asm}")

    lines.append("")
    return lines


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


def run_gdb_sigill_helper(
    binary_path: str,
    gdb_args: str = "--help",
    timeout: int = 30,
    quiet: bool = False,
) -> tuple[int | None, str]:
    script_path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tf:
            tf.write(GDB_HELPER_SCRIPT)
            script_path = tf.name

        cmd = ["gdb", "-batch", "-x", script_path, "--args", binary_path]
        if gdb_args.strip():
            cmd.extend(gdb_args.strip().split())

        if not quiet:
            write_progress(f"\rRunning parameterized GDB SIGILL helper ({cmd[0]} -batch)...")
            sys.stderr.write("\n")
            sys.stderr.flush()

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        combined = "\n".join(part for part in (proc.stdout.strip(), proc.stderr.strip()) if part)

        fault_pc: int | None = None
        for line in combined.splitlines():
            if "[GDB_SIGILL] pc=" in line:
                m = PC_HEX_RE.search(line.split("[GDB_SIGILL] pc=", 1)[1])
                if m:
                    fault_pc = int(m.group(1), 16)
                    break

        return fault_pc, combined
    except subprocess.TimeoutExpired:
        return None, f"GDB SIGILL helper timed out after {timeout}s."
    except FileNotFoundError:
        return None, "GDB binary not found in PATH; skipping SIGILL helper."
    finally:
        if script_path and os.path.exists(script_path):
            try:
                os.remove(script_path)
            except OSError:
                pass


def inspect_jump_targets(
    binary_path: str,
    center_addr: int,
    radius_bytes: int = 0x200,
) -> list[str]:
    start_addr = max(0, center_addr - radius_bytes)
    stop_addr = center_addr + radius_bytes
    insns = disassemble_window_brief(binary_path, start_addr, stop_addr)

    out_lines: list[str] = [
        f"=== Jump Target Inspection Around 0x{center_addr:x} (range 0x{start_addr:x}..0x{stop_addr:x}) ==="
    ]
    if not insns:
        out_lines.append("No instructions disassembled in range.")
        return out_lines

    incoming: list[str] = []
    outgoing: list[str] = []
    for src_addr, asm in insns:
        m_br = BRANCH_TARGET_RE.search(asm)
        if not m_br:
            continue
        dst_addr = int(m_br.group(2), 16)
        entry = f"  0x{src_addr:x}: {asm} -> target 0x{dst_addr:x}"
        if start_addr <= dst_addr <= stop_addr:
            incoming.append(entry)
        else:
            outgoing.append(entry)

    out_lines.append(f"Branches/calls targeting within window ({len(incoming)}):")
    out_lines.extend(incoming if incoming else ["  (none)"])
    out_lines.append(f"Branches/calls targeting outside window ({len(outgoing)}):")
    out_lines.extend(outgoing if outgoing else ["  (none)"])
    out_lines.append("")
    return out_lines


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
        write_progress(render_bar(0, file_size, "disassembling", "insns: 0"))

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


def _write_or_print_report(report: str, output_path: str | None, print_stdout: bool) -> None:
    if output_path:
        parent = os.path.dirname(os.path.abspath(output_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(report)
        if print_stdout:
            sys.stdout.write(report)
    else:
        sys.stdout.write(report)


def run_scan(
    binary_path: str,
    window: int = 24,
    threads: int = DEFAULT_THREADS,
    output_path: str | None = None,
    quiet: bool = False,
    print_stdout: bool = False,
    gdb_sigill: bool = False,
    gdb_args: str = "--help",
    gdb_timeout: int = 30,
    detect_caller_confusion: bool = False,
    inspect_jumps: bool = False,
    jump_addr: int | None = None,
    jump_radius: int = 0x200,
    sanitize: bool = True,
    skip_full_scan: bool = False,
    isa_mnemonics_path: str | None = None,
    baseline_path: str | None = None,
    exclude_path: str | None = None,
    bundle_tags_path: str | None = None,
) -> str:
    require_existing_file(binary_path, "binary")
    require_existing_file(isa_mnemonics_path, "--isa-mnemonics")
    require_existing_file(baseline_path, "--baseline-json")
    require_existing_file(exclude_path, "--exclude-json")
    require_existing_file(bundle_tags_path, "--bundle-tags-json")

    lines_out: list[str] = []
    fault_pc: int | None = None
    gdb_text = ""

    if gdb_sigill:
        fault_pc, gdb_text = run_gdb_sigill_helper(
            binary_path=binary_path,
            gdb_args=gdb_args,
            timeout=gdb_timeout,
            quiet=quiet,
        )
        lines_out.append("=== Parameterized GDB SIGILL Helper ===")
        if fault_pc is not None:
            lines_out.append(f"Captured SIGILL fault PC: 0x{fault_pc:x}")
        if gdb_text:
            lines_out.append(gdb_text)
        lines_out.append("")

    if (gdb_sigill or detect_caller_confusion) and gdb_text:
        confusion_lines, parsed_frames = detect_gdb_caller_confusion(gdb_text)
        if confusion_lines:
            lines_out.extend(confusion_lines)
            lines_out.extend(
                recover_probable_callers(
                    gdb_text=gdb_text,
                    frames=parsed_frames,
                    binary_path=binary_path,
                    fault_pc=fault_pc,
                )
            )
            lines_out.extend(
                inspect_binary_metadata(
                    binary_path=binary_path,
                    fault_pc=fault_pc,
                    isa_mnemonics_path=isa_mnemonics_path,
                    baseline_path=baseline_path,
                    exclude_path=exclude_path,
                    bundle_tags_path=bundle_tags_path,
                )
            )

    if inspect_jumps:
        target_jump_addr = jump_addr if jump_addr is not None else fault_pc
        if target_jump_addr is not None:
            lines_out.extend(
                inspect_jump_targets(
                    binary_path=binary_path,
                    center_addr=target_jump_addr,
                    radius_bytes=jump_radius,
                )
            )
        elif not quiet:
            write_progress("\r--inspect-jumps requested without --jump-addr or captured SIGILL PC; skipping.\n")

    if skip_full_scan:
        lines_out.append("Skipped full binary disassembly and cpuid/xgetbv guard scan (--skip-full-scan).")
        report = "\n".join(lines_out) + "\n"
        if sanitize:
            report = sanitize_paths(report)
        _write_or_print_report(report, output_path, print_stdout)
        return report

    ifuncs = get_ifunc_symbols(binary_path)
    insns = disassemble_instructions(binary_path, quiet=quiet)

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

    if fault_pc is not None and insns:
        nearest_idx = min(range(len(insns)), key=lambda idx: abs(insns[idx][0] - fault_pc))
        lo = max(0, nearest_idx - window)
        hi = min(len(insns), nearest_idx + window + 1)
        fault_simd = sorted(
            {
                m.group(0)
                for _, neighbor_asm in insns[lo:hi]
                for m in SIMD_RE.finditer(neighbor_asm)
            }
        )
        lines_out.append(f"[FAULT NEIGHBORHOOD @ 0x{fault_pc:x}] nearest insn @ 0x{insns[nearest_idx][0]:x}")
        if fault_simd:
            lines_out.append(f"   nearby SIMD mnemonics (within +-{window} insns): {', '.join(fault_simd)}")
        lines_out.append("")

    for _, addr, asm, nearby_simd in all_hits:
        lines_out.append(f"[GUARD @ 0x{addr:x}] {asm}")
        if nearby_simd:
            lines_out.append(f"   nearby SIMD mnemonics (within +-{window} insns): {', '.join(nearby_simd)}")

    lines_out.append(f"\nTotal cpuid/xgetbv guard instructions found: {len(all_hits)}")
    report = "\n".join(lines_out) + "\n"
    if sanitize:
        report = sanitize_paths(report)

    _write_or_print_report(report, output_path, print_stdout)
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
        help="Write scan report to a file (suppresses stdout unless --stdout is also passed)",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Also print report to stdout when --output is specified",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress progress bar and status messages on stderr",
    )
    parser.add_argument(
        "--gdb-sigill",
        action="store_true",
        help="Run parameterized GDB helper to capture SIGILL fault PC and context before scanning",
    )
    parser.add_argument(
        "--gdb-args",
        default="--help",
        help="Arguments passed to the target binary when --gdb-sigill is enabled (use --gdb-args=--help)",
    )
    parser.add_argument(
        "--gdb-timeout",
        type=int,
        default=30,
        help="Timeout in seconds for the GDB SIGILL helper (default: 30)",
    )
    parser.add_argument(
        "--detect-caller-confusion",
        action="store_true",
        help="Flag suspect backtrace frames in GDB output (null, unaligned, or outside executable mappings)",
    )
    parser.add_argument(
        "--inspect-jumps",
        action="store_true",
        help="Inspect branch/call targets around --jump-addr or captured SIGILL PC",
    )
    parser.add_argument(
        "--jump-addr",
        default=None,
        help="Hex address center for jump-target inspection (e.g. 0x1a463e8)",
    )
    parser.add_argument(
        "--jump-radius",
        type=lambda v: int(v, 0),
        default=0x200,
        help="Byte radius around jump target address to inspect (default: 0x200)",
    )
    parser.add_argument(
        "--no-sanitize",
        action="store_true",
        help="Keep full paths instead of converting working-directory paths to relative paths and masking home directories",
    )
    parser.add_argument(
        "--skip-full-scan",
        action="store_true",
        help="Skip full binary disassembly, IFUNC lookup, and cpuid/xgetbv guard scanning after GDB/jump steps",
    )
    parser.add_argument(
        "--isa-mnemonics",
        default=None,
        help="Path to isa_mnemonics JSON mapping CPU flags to instruction mnemonics/patterns",
    )
    parser.add_argument(
        "--baseline-json",
        default=None,
        help="Path to baseline CPU flags JSON (e.g. baseline-x86_64.json)",
    )
    parser.add_argument(
        "--exclude-json",
        default=None,
        help="Path to baseline exclusion JSON (e.g. baseline-exclude-x86_64.json)",
    )
    parser.add_argument(
        "--bundle-tags-json",
        default=None,
        help="Path to bundle_tags JSON defining runtime/bundle section and string signatures",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.threads < 1 or args.window < 0 or args.gdb_timeout < 1 or args.jump_radius < 0:
        sys.stderr.write("Error: --threads >= 1, --window >= 0, --gdb-timeout >= 1, and --jump-radius >= 0 are required\n")
        sys.exit(1)
    try:
        require_existing_file(args.binary, "binary")
        require_existing_file(args.isa_mnemonics, "--isa-mnemonics")
        require_existing_file(args.baseline_json, "--baseline-json")
        require_existing_file(args.exclude_json, "--exclude-json")
        require_existing_file(args.bundle_tags_json, "--bundle-tags-json")

        parsed_jump_addr = parse_hex_addr(args.jump_addr)
        run_scan(
            binary_path=args.binary,
            window=args.window,
            threads=args.threads,
            output_path=args.output_path,
            quiet=args.quiet,
            print_stdout=args.stdout,
            gdb_sigill=args.gdb_sigill,
            gdb_args=args.gdb_args,
            gdb_timeout=args.gdb_timeout,
            detect_caller_confusion=args.detect_caller_confusion,
            inspect_jumps=args.inspect_jumps,
            jump_addr=parsed_jump_addr,
            jump_radius=args.jump_radius,
            sanitize=not args.no_sanitize,
            skip_full_scan=args.skip_full_scan,
            isa_mnemonics_path=args.isa_mnemonics,
            baseline_path=args.baseline_json,
            exclude_path=args.exclude_json,
            bundle_tags_path=args.bundle_tags_json,
        )
    except Exception as exc:
        sys.stderr.write(f"Error: {exc}\n")
        sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(1)
    main()