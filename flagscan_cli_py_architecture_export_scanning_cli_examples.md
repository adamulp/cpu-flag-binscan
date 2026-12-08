# `flagscan_cli.py` CLI Examples: Architecture Export & Cross-Compile Verification

These examples demonstrate how to capture a target baseline CPU's supported instruction flags into a compact JSON architecture file and reuse that profile to audit built binaries in local or CI/CD environments.

## 1. Export Local CPU Architecture & Flags

Run this command on your baseline reference machine to export its normalized architecture and supported CPU flags without scanning any binaries:

```bash
./flagscan_cli.py --export-arch ./baseline-x86_64.json
```

### Example Exported File (`baseline-x86_64.json`)

```json
{
  "arch": "x86_64",
  "flags": [
    "cmov",
    "cx8",
    "fxsr",
    "lm",
    "mmx",
    "nx",
    "sse",
    "sse2"
  ]
}
```

## 2. Scan Artifacts Against the Exported Architecture File

Use `--arch-file` to bypass the local host CPU (`lscpu`) and enforce the target baseline floor against compiled artifacts. Pass `--include-fallbacks` to ensure runtime-dispatched instruction sets (`avx`, `avx2`, `fma`, `adx`, `avx512f`) are also checked:

```bash
./flagscan_cli.py \
  --dir ./artifacts \
  --arch-file ./baseline-x86_64.json \
  --include-fallbacks \
  --out-dir ./scan_results/cpu_scans \
  --log-dir ./scan_results/cpu_scan_logs \
  --global-log ./scan_results/cpu_scan_summary.log
```

## 3. Dry-Run Verification (Optional)

Verify which missing ISA flags and regex patterns will be scanned for a given `--arch-file` without disassembling any binaries:

```bash
./flagscan_cli.py \
  --arch-file ./baseline-x86_64.json \
  --include-fallbacks \
  --dry-run-isa
```