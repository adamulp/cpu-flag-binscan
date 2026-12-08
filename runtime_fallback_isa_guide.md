# Understanding Runtime-Fallback Instruction Sets in `scan_cpu_flags.py`

## Instruction Set Architecture (ISA)

When `scan_cpu_flags.py` inspects the host CPU via `lscpu` and compares supported flags against `isa_mnemonics.json`, missing instruction sets are divided into two groups:

1. **Baseline / Unconditional Missing ISA Flags** (scanned by default)
2. **Runtime-Fallback ISA Flags** (skipped by default unless `--include-fallbacks` is passed)

## What Are Runtime-Fallback Instruction Sets?

**Runtime-fallback flags** (such as `adx`, `avx`, `avx2`, `fma`, and `avx512f`) represent instruction sets that a binary *may* contain in its compiled machine code, **but only executes after verifying CPU support at runtime** (via `CPUID` checks or GNU `IFUNC` resolvers).

When a host CPU lacks AVX or AVX2 support, a runtime-dispatched library dynamically selects a scalar or lower-SIMD code path (such as SSE2) instead of executing the AVX instructions—allowing the binary to run normally without crashing with `SIGILL` (`Illegal instruction`).

### Why Static Disassembly Cannot Distinguish Guarded vs. Unguarded Instructions

Because `objdump` disassembles raw executable sections statically without tracing control flow or `CPUID` branches, it cannot determine whether an AVX instruction is:

* **Safely guarded** inside a multi-versioned fast path (common in Node.js/V8, OpenSSL, `glibc`, and multimedia codecs like FFmpeg), or
* **Unguarded** on an unconditional execution path.

Scanning for `avx` and `avx2` by default on older x86-64 hardware typically produces heavy false-positive noise in modern binaries that already handle missing AVX gracefully.

## Example Output Breakdown

Running the scanner on a machine without SSSE3, SSE4.x, BMI, or AVX support produces output similar to:

```text
Host platform: x86_64
Missing ISA flags to scan (5): ssse3, sse4_1, sse4_2, bmi1, bmi2
Skipped runtime-fallback flags (5): adx, avx, avx2, fma, avx512f (pass --include-fallbacks to scan)
```

* **Actively scanned (`ssse3`, `sse4_1`, `sse4_2`, `bmi1`, `bmi2`):** Modern compilers frequently emit these instructions unconditionally when targeting baseline x86-64-v2 or x86-64-v3 microarchitecture levels. They are primary suspects when older CPUs fail with `Illegal instruction` (`SIGILL`).
* **Skipped by default (`adx`, `avx`, `avx2`, `fma`, `avx512f`):** Marked with `"runtime_fallback": true` in `isa_mnemonics.json` so first-pass scans remain focused and actionable.

## When to Scan vs. Skip Fallback Flags

| Scenario | Recommended Flag | Rationale |
| :--- | :--- | :--- |
| **First-pass triage** on a non-AVX CPU | Default (skip fallbacks) | Highlights `ssse3`, `sse4_1`, `sse4_2`, `bmi1`, and `bmi2` matches first without drowning in dispatched AVX/AVX2 code. |
| **A binary crashes with `SIGILL` (exit code 132)** despite clean baseline scans | `--include-fallbacks` | Surfaces unguarded `avx`, `avx2`, `fma`, `adx`, or `avx512f` instructions that lack a safe runtime fallback. |
| **Auditing native `.node` addons or bundled libraries** with strict build flags | `--include-fallbacks` | Native addons are sometimes compiled unconditionally with `-mavx` or `-mfma` without runtime CPU dispatch. |

## Practical Workflows

### 1. Scanning a Specific Failing Binary with Fallbacks Included

If a binary still crashes with `Illegal instruction` after resolving baseline flags, re-scan that specific target with `--include-fallbacks`:

```bash
python3 ./scan_cpu_flags.py \
  --binary ./opt/OpenCode/resources/opencode-cli \
  --include-fallbacks
```

### 2. Customizing Fallback Behavior in `isa_mnemonics.json`

To treat specific instruction sets (such as `avx` and `avx2`) as mandatory non-fallback targets on every run without passing `--include-fallbacks`, set `"runtime_fallback": false` in `isa_mnemonics.json`:

```json
"avx": {
  "runtime_fallback": false,
  "mnemonics": [
    "vzeroupper", "vzeroall", "vbroadcast\\w*",
    "vmovaps", "vmovups", "vmovdqa", "vmovdqu",
    "vaddps", "vaddpd", "vsubps", "vsubpd", "vmulps", "vmulpd"
  ]
}
```

Alternatively, you can enable all fallbacks via CLI and selectively exclude noisy sets using `--ignore-flags`:

```bash
python3 ./scan_cpu_flags.py \
  --dir ./opt/OpenCode \
  --include-fallbacks \
  --ignore-flags avx512f,adx
```

### 3. Confirming the Exact Faulting Instruction with `gdb`

When a binary exits with `Illegal instruction (core dumped)` (exit code `132`), verify the exact crashing instruction address and mnemonic using `gdb`, then cross-reference that address against your scan logs:

```bash
gdb -batch -ex "run --help" -ex "x/5i \$pc" <binary_path>
```