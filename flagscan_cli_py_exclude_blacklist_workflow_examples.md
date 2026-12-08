# `flagscan_cli.py` Usage Workflow: Exporting & Enforcing Excluded ISA Blacklists

These examples demonstrate how to generate a standalone JSON blacklist of disallowed CPU instruction sets and import it into `flagscan_cli.py` to enforce a deterministic baseline floor during cross-compilation or CI/CD builds.

## 1. Export an Excluded-Flags Blacklist JSON

Generate a standalone exclude file (`baseline-exclude-x86_64.json`) from a previously captured `--arch-file`, including runtime-fallback instruction sets (`avx`, `avx2`, `fma`, `adx`, `avx512f`) in the blacklist:

```bash
./flagscan_cli.py \
  --arch-file ./baseline-x86_64.json \
  --include-fallbacks \
  --export-exclude ./baseline-exclude-x86_64.json
```

*(Tip: Omit `--arch-file` to generate the blacklist directly from the local machine's CPU flags via `lscpu`, or pass `--ignore-flags` to exclude specific sets from the generated blacklist.)*

### Example Exported Exclude File (`baseline-exclude-x86_64.json`)

```json
{
  "arch": "x86_64",
  "excluded_flags": [
    "abm",
    "adx",
    "avx",
    "avx2",
    "avx512f",
    "bmi1",
    "bmi2",
    "fma",
    "popcnt",
    "sse4_1",
    "sse4_2",
    "ssse3"
  ],
  "patterns": {
    "ssse3": ["pshufb", "..."],
    "sse4_1": ["pinsrq", "..."]
  }
}
```

## 2. Scan Build Artifacts Using `--exclude-file`

Import `--exclude-file` to bypass local CPU detection (`lscpu`), `--arch-file`, `--include-fallbacks`, and `isa_mnemonics.json` diffing—scanning directly for the exact blacklisted instruction sets defined in the JSON file:

```bash
./flagscan_cli.py \
  --dir ./artifacts \
  --exclude-file ./baseline-exclude-x86_64.json \
  --out-dir ./scan_results/cpu_scans \
  --log-dir ./scan_results/cpu_scan_logs \
  --global-log ./scan_results/cpu_scan_summary.log
```

## 3. Dry-Run Verification (Optional)

Verify the loaded blacklist and compiled regex pattern before running a full disassembly scan:

```bash
./flagscan_cli.py \
  --exclude-file ./baseline-exclude-x86_64.json \
  --dry-run-isa
```