# cpu-flag-binscan

Debugging output and disassembly can be difficult to read. cpu-flag-binscan is a Linux command-line toolkit for finding CPU instruction-set requirements in x86-64 ELF binaries. It detects instructions outside a selected CPU baseline and helps diagnose SIGILL failures in executables, shared objects, native Node.js addons, and standalone bundles.

The toolkit has two complementary scanners:

- **`flagscan_cli.py`** compares the host CPU or an exported target baseline with a JSON mnemonic map, then disassembles and searches ELF files for unsupported instructions.
- **`scan_fallback_guards.py`** inspects runtime-dispatch patterns, IFUNC symbols, `cpuid`/`xgetbv` guards, and SIGILL context to help distinguish guarded fallback code from an unguarded instruction.

This is a static-analysis aid, not a proof that a binary is compatible. Runtime dispatch, indirect control flow, and custom builds can require further validation.

# Definitions
**Instruction Set Architecture** will usually just be referred to as **ISA** in the docs.

## Requirements

- Linux on x86-64
- Python 3.9 or newer
- GNU Binutils and core ELF utilities:
  - `readelf`
  - `objdump`
  - `strings`
  - `nm`
- `file` and `find` for directory discovery
- `gdb` only for `--gdb-sigill` and caller/call-target diagnostics

On Debian/Ubuntu:

```bash
sudo apt install binutils file findutils gdb
```

The Python scripts use the standard library; no `pip install` step is required.

## Quick start

Scan one ELF binary against the instructions missing from the current host CPU:

```bash
python3 flagscan_cli.py --binary ./path/to/application --log-file ./application.log
```

Recursively scan executable ELF files, shared objects, and `.node` modules (substitute `--workers 4` with the number of cores to dedicate):

```bash
python3 flagscan_cli.py \
  --dir ./build \
  --out-dir ./cpu_scans \
  --log-dir ./cpu_scan_logs \
  --global-log ./cpu_scan_summary.log \
  --workers 4
```

Directory mode creates:

- `<out-dir>/<binary-name>_cpu_scan.txt` for the per-binary status
- `<log-dir>/<binary-name>.log` for matched dssembly lines
- `<global-log>` for a deduplicated summary of incompatible instruction-set names

##  baselines

The default `isa_mnemonics.json` contains x86-64 mappings for SSSE3, SSE4.1, SSE4.2, POPCNT, ABM/LZCNT, BMI1, BMI2, ADX, AVX, AVX2, FMA, and AVX512F. `runtime_fallback=true` entries are skipped unless `--include-fallbacks` is supplied.

```bash
# Preview the active ISA filter without scanning a binary
python3 flagscan_cli.py --dry-run-isa

# Include runtime-fallback instruction sets
python3 flagscan_cli.py --binary ./path/to/application --include-fallbacks

# Ignore selected flags
python3 flagscan_cli.py --dir ./build --ignore-flags avx,avx2,adx
```

### Reproducible target baselines

Export the architecture and CPU flags of a reference machine:

```bash
python3 flagscan_cli.py --export-arch ./baseline-x86_64.json
```

Then scan build artifacts on another machine using that baseline:

```bash
python3 flagscan_cli.py \
  --dir ./artifacts \
  --arch-file ./baseline-x86_64.json \
  --include-fallbacks \
  --out-dir ./scan_results/cpu_scans \
  --log-dir ./scan_results/cpu_scan_logs \
  --global-log ./scan_results/cpu_scan_summary.log
```

An exported architecture file has this shape:

```json
{
  "arch": "x86_64",
  "flags": ["cmov", "cx8", "sse", "sse2"]
}
```

You can also export and reuse a standalone excluded-ISA blacklist:

```bash
python3 flagscan_cli.py \
  --arch-file ./baseline-x86_64.json \
  --include-fallbacks \
  --export-exclude ./baseline-exclude-x86_64.json

python3 flagscan_cli.py \
  --exclude-file ./baseline-exclude-x86_64.json \
  --dir ./artifacts
```

Use `--dry-run-isa --exclude-file ./baseline-exclude-x86_64.json` to inspect the imported patterns without disassembling.

## Runtime fallback and guard analysis

Use `scan_fallback_guards.py` to inspect a binary for CPUID/XGETBV guards and IFUNC symbols:

```bash
python3 scan_fallback_guards.py \
  ./path/to/application \
  --window 24 \
  --threads 4 \
  --output ./guard_report.txt
```

For a binary that has produced a SIGILL, capture the fault and nearby context with GDB:

```bash
python3 scan_fallback_guards.py \
  ./path/to/application \
  --gdb-sigill \
  --gdb-args "--help" \
  --detect-caller-confusion \
  --inspect-jumps \
  --output ./sigill_report.txt
```

You can provide baseline or blacklist JSON and custom bundle-tag rules for richer metadata:

```bash
python3 scan_fallback_guards.py \
  ./path/to/application \
  --baseline-json ./baseline-x86_64.json \
  --exclude-json ./baseline-exclude-x86_64.json \
  --bundle-tags-json ./bundle_tags.json \
  --output ./guard_report.txt
```

The report may include IFUNC symbols, CPUID/XGETBV guard locations, nearby SIMD mnemonics, captured SIGILL PCs, jump-target disassembly, and likely GDB caller confusion.

## Output and resume behavior

Scan logs begin with metadata about the target, resolved scan range, architecture, and active or skipped ISA sets. Matching lines use this format:

```text
[addr=0x1a463e8]  1a463e8: 66 49 0f 3a 22 c0 00  pinsrq $0x0,%r8,%xmm0
```

A scan can be resumed after `Ctrl-C` by repeating the same command. `flagscan_cli.py` reads the last logged address and continues from that point. Directory mode stops rather than starting later binaries after an interruption.

`--summarize-only` regenerates the global summary from existing raw logs:

```bash
python3 flagscan_cli.py \
  --dir ./build \
  --log-dir ./cpu_scan_logs \
  --global-log ./cpu_scan_summary.log \
  --summarize-only
```

## Scan limits

- AVX, AVX2, FMA, ADX, and AVX512F are marked as runtime-fallback instructions by default because binaries may guard them with CPUID or IFUNC dispatch. The static scanner cannot prove that a match is reachable or safe.
- Scan range detection prefers `.text`, then an executable `LOAD` segment, and finally raw file offsets.
- The ISA database and fallback metadata can be customized with `--isa-file` or `isa_mnemonics.json`.
- `--arch` can request an architecture, but the bundled mnemonic database currently contains x86-64 entries.
- Exit code 132, core dumps, or a GDB SIGILL event should be cross-checked against the reported address and surrounding instructions.

## Data and documentation

- [`isa_mnemonics.json`](isa_mnemonics.json): CPU flag to instruction-mnemonic mappings
- [`bundle_tags.json`](bundle_tags.json): runtime and bundle signatures used in guard reports
- [`elf_cpu_instruction_scanner_documentation.md`](elf_cpu_instruction_scanner_documentation.md): scanner overview and scan-log details
- [`flagscan_cli_py_architecture_export_scanning_cli_examples.md`](flagscan_cli_py_architecture_export_scanning_cli_examples.md): architecture export and cross-compile examples
- [`flagscan_cli_py_exclude_blacklist_workflow_examples.md`](flagscan_cli_py_exclude_blacklist_workflow_examples.md): excluded-ISA blacklist examples
- [`runtime_fallback_isa_guide.md`](runtime_fallback_isa_guide.md): runtime-fallback behavior and triage workflow

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
 
