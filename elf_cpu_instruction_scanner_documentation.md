# ELF CPU Instruction Scanner (`scan_cpu_flags.py`)

A multi-core Python 3 utility for scanning Linux x86-64 ELF binaries, shared libraries (`.so`), and native Node.js addons (`.node`) for SIMD and bit-manipulation instructions unsupported by older x86-64 CPUs (such as SSSE3, SSE4.1, SSE4.2, AVX/AVX2, FMA, BMI1/BMI2, and ADX).

## Features

- **Single-binary & directory multi-scan modes:** Scan a single target binary (`--binary`) or recursively discover and batch-scan all ELF executables, shared objects, and `.node` modules inside a directory (`--dir`).
- **Automated ELF discovery:** Uses `find` and `file` to locate executable files and `.node` addons and filter specifically for `ELF`, `shared object`, and `executable` binaries.
- **Multi-core scanning:** Uses `ProcessPoolExecutor` to disassemble address chunks in parallel across available CPU cores (configurable via `--workers`).
- **Resilient ELF bounds detection:** Automatically resolves scan ranges from the `.text` section (`readelf -S`), falling back to executable `LOAD` segments (`readelf -l`) or raw file size when section headers are stripped or non-standard.
- **Live progress bar:** Displays percentage completion, current hex address range, and total matching instructions found.
- **Interrupt & resume (`Ctrl-C`):** Safely stops worker tasks on `SIGINT` and resumes from the last logged address (`[addr=0x...]`) when re-run against the same log file or directory.
- **Structured log & summary output:** Writes a metadata header and verbose disassembly matches to per-binary `.log` files alongside concise per-binary summary reports (`_cpu_scan.txt`).

## Prerequisites

- **OS:** Linux (x86-64)
- **Python:** Python 3.9+ (uses only standard library modules)
- **System utilities:** `find`, `file`, and GNU Binutils (`readelf`, `objdump`) installed and available in `PATH` (e.g., `sudo apt install binutils file findutils`)

## Installation

1. Save the scanner script as `scan_cpu_flags.py`.
2. Make the script executable:
   ```bash
   chmod +x scan_cpu_flags.py
   ```

## Command-Line Options

| Flag | Long Option | Default | Description |
| :--- | :--- | :--- | :--- |
| `-b` | `--binary <path>` | — | Path to a single target binary to scan. |
| `-d` | `--dir`, `--scan-dir <path>` | — | Directory to recursively discover and scan ELF binaries, shared objects, and `.node` files. |
| `-l` | `--log-file <path>` | `<binary>.log` | Output log file path (single-binary mode). |
| — | `--log-dir <path>` | `./cpu_scan_logs` | Directory for per-binary `.log` files in directory multi-scan mode. |
| `-o` | `--out-dir <path>` | `./cpu_scans` | Directory for per-binary `*_cpu_scan.txt` summary files in directory multi-scan mode. |
| `-w` | `--workers <int>` | `min(4, cpu_count)` | Number of parallel worker processes. |
| `-c` | `--chunk-size <size>` | `0x40000` (256 KB) | Disassembly chunk size in bytes. Supports hexadecimal (`0x40000`), decimal (`262144`), or suffixed (`256K`, `1M`) values. |

*(Legacy positional arguments `./scan_cpu_flags.py <binary_path> <log_file>` also remain supported for backward compatibility.)*

## Usage

### 1. Directory Multi-Scan Mode

Recursively discover and scan all ELF binaries, shared objects, and `.node` modules within a directory:

```bash
./scan_cpu_flags.py \
  --dir ./opt/OpenCode \
  --out-dir ./cpu_scans \
  --log-dir ./cpu_scan_logs \
  --workers 4 \
  --chunk-size 0x40000
```

In directory mode, the scanner creates two output files per discovered binary `<name>`:
- **Detailed disassembly log:** `<log-dir>/<name>.log`
- **Scan summary report:** `<out-dir>/<name>_cpu_scan.txt`

### 2. Single-Binary Scan Mode

Scan an individual executable or shared library with named arguments:

```bash
./scan_cpu_flags.py \
  --binary ./opt/OpenCode/resources/opencode-cli \
  --log-file ./cpu_scan_logs/opencode-cli.log \
  --workers 4
```

### 3. Resuming an Interrupted Scan

Press `Ctrl-C` at any time to stop a single-binary or directory scan in progress. Pending worker chunks are canceled cleanly, and in directory mode the batch loop halts immediately without starting subsequent binaries.

To pick up right where you left off, run the exact same command again:

```bash
./scan_cpu_flags.py --dir ./opt/OpenCode --out-dir ./cpu_scans --log-dir ./cpu_scan_logs
```

For each binary, the scanner inspects the existing `.log` file:
- If the previous scan already reached the end of the binary's address range, it skips that binary automatically.
- If the previous scan was interrupted partway through, it reads the last `[addr=0x...]` entry, appends a resume marker, and continues scanning from that offset.

## Log File Format

When a new log file is initialized, it begins with a metadata header followed by matched instruction lines:

```text
# Binary: ./opt/OpenCode/resources/opencode-cli
# Bounds source: .text section
# Range: 0x1000 - 0x24a0000
# Resumed from: 0x1000
# Format: [addr=0x<hex>] <objdump line>

[addr=0x1a463e8]  1a463e8:	66 49 0f 3a 22 c0 00 	pinsrq $0x0,%r8,%xmm0
```

## Customization

- **Target instructions:** Edit `MNEMONIC_PATTERN` near the top of `scan_cpu_flags.py` to add or remove x86-64 instruction mnemonics based on your target host's `lscpu` flags.
- **Discovery filters:** Edit `discover_binaries()` if you want to include additional file extensions or exclude specific subdirectories during `find` traversal.

## Troubleshooting

- **Checking host CPU flags:** Run `lscpu | grep Flags` on the target machine to see which instruction sets (`ssse3`, `sse4_1`, `sse4_2`, `avx`, `avx2`, `bmi1`, `bmi2`, etc.) are supported.
- **Confirming the exact crashing instruction (`SIGILL`):** If a binary exits with `Illegal instruction (core dumped)` (exit code `132`), inspect the faulting instruction with `gdb`:
  ```bash
  gdb -batch -ex "run --help" -ex "x/5i \$pc" <binary_path>
  ```
- **Verifying ELF headers manually:** If bounds detection falls back unexpectedly, inspect the binary's sections and segments directly:
  ```bash
  readelf -S <binary_path> | grep -E "\.text|Nr"
  readelf -l <binary_path>
  ```