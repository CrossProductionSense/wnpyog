# trace-agent

`trace-agent` records AArch64 and x86-64 program execution with QBDI and provides
offline analysis commands for reverse engineering traces. The tracer keeps the
hot path small: it records instruction PC/bytes, register snapshots, memory
events, process exit, and loaded module records. Disassembly, module rebasing,
function stack analysis, and memory reconstruction happen offline.

## Build

Build QBDI separately, then point Cargo at the QBDI headers and library:

```bash
export QBDI_INCLUDE_DIR=/Users/bytedance/trace-agent/QBDI/include
export QBDI_LIB_DIR=/Users/bytedance/trace-agent/QBDI/build
cargo build
```

On Linux x86-64, configure QBDI with its matching preset before building the
agent:

```bash
mkdir -p ../QBDI/build
(cd ../QBDI/build && ../cmake/config/config-linux-X86_64.sh)
cmake --build ../QBDI/build --target QBDI QBDIPreload --parallel
cargo build
```

If the variables are not set, the build defaults to `../QBDI/include` and
`../QBDI/build`.

## Trace

Run a Mach-O target under the preload tracer:

```bash
target/debug/trace-agent trace run \
  --out /tmp/target.tracebin \
  --snapshot-interval 1000 \
  /path/to/target -- target-arg1 target-arg2
```

The CLI injects `libtrace_qbdi.dylib` with `DYLD_INSERT_LIBRARIES` and sets
`DYLD_BIND_AT_LAUNCH=1`.

### Android arm64

Build the Android arm64 runtime libraries on the macOS host:

```bash
ANDROID_NDK_HOME=/opt/homebrew/share/android-commandlinetools/ndk/27.3.13750724 \
ANDROID_API=35 \
../scripts/build-android-arm64.sh
```

The staging directory defaults to `target/android/staging` and contains:

- `libtrace_qbdi.so`
- `libQBDI.so`
- `libc++_shared.so`
- `trace-agent-inject`
- `run-c-xor-trace.sh`

Push the staging directory to an AVD or device:

```bash
adb shell 'rm -rf /data/local/tmp/trace-agent && mkdir -p /data/local/tmp/trace-agent'
adb push target/android/staging/. /data/local/tmp/trace-agent/
adb shell 'chmod +x /data/local/tmp/trace-agent/run-c-xor-trace.sh'
```

The first smoke target is expected to already exist under
`/data/local/tmp/alg-obf-dataset`:

```bash
adb shell /data/local/tmp/trace-agent/run-c-xor-trace.sh
adb shell 'ls -l /data/local/tmp/trace-agent/c-xor.tracebin'
adb pull /data/local/tmp/trace-agent/c-xor.tracebin /tmp/c-xor.android.tracebin
target/debug/trace-agent analyze summary /tmp/c-xor.android.tracebin
```

The Android preload hooks Bionic `__libc_init` and runs the original `main`
through QBDI. Host-side `analyze` continues to use the macOS `trace-agent`
binary after pulling the `.tracebin` back from the device.

To build the preload with Dobby linked for future inline-hook work, enable the
optional backend:

```bash
TRACE_AGENT_ENABLE_DOBBY=1 ../scripts/build-android-arm64.sh
```

Inject the Dobby-enabled tracer into an already running Android process:

```bash
adb push target/android/staging-dobby/. /data/local/tmp/trace-agent/
adb shell 'chmod +x /data/local/tmp/trace-agent/trace-agent-inject'
target/debug/trace-agent trace android-inject \
  --pid <pid> \
  --remote-agent-dir /data/local/tmp/trace-agent \
  --module <module-name-or-path-fragment> \
  --offset 0x1234 \
  --out /data/local/tmp/trace-agent/injected.tracebin'
```

Use `--process <name>` instead of `--pid` when exactly one target process should
match `/proc/<pid>/comm` or `cmdline`. Runtime injection intentionally uses
module plus offset only; compute the offset from the target ELF before running
the hook.

The host CLI wraps the device-side `trace-agent-inject` helper. The helper writes
`/data/local/tmp/trace-agent/inject.conf`, attaches with `ptrace`, sets
`TRACE_AGENT_INJECT_CONFIG` inside the target, remotely loads
`libc++_shared.so`, `libQBDI.so`, and `libtrace_qbdi.so`, and then detaches. The
loaded tracer reads the config and installs the Dobby hook. The CLI waits for
the tracer to write a status file next to the config; only `ok` is considered a
successful injection. Failures such as `module_not_found`, `module_open_failed`,
and `hook_failed` return a non-zero CLI exit status.
Offset mode uses the target process module load base plus the given offset and
checks that the address falls inside the mapped module range. The injected hook
then enters the same `trace_agent_android_main` QBDI path used by the native-ELF
baseline. The configured hook wrapper currently preserves and forwards the first
eight integer/pointer arguments only; floating-point/SIMD arguments and complex
aggregate return ABIs are not supported yet.

Common failure points are reported on stderr: `PTRACE_ATTACH` permission errors,
missing or ambiguous `--process`, missing module, offset outside the mapped
module, remote `setenv`, remote `dlopen`, hook install failure, or an empty
trace. For long-running processes, configured hook traces are flushed after each
hooked call so they can be pulled before process exit.

Run the fixed Android baseline regression after the sample ELF files have been
pushed to `/data/local/tmp/alg-obf-dataset`:

```bash
../scripts/android-trace-regression.sh
```

The regression covers `c-xor` origin/obf, `c-md5-magic-v4` origin/obf, and
`c-sha256-magic-v4` obf. It runs each sample with `LD_PRELOAD`, pulls the
trace, checks stdout, checks the trace summary format, requires at least one
module record, verifies the target ELF module path is present, and writes host
`analyze summary` output under `/tmp/android-traces-coder`. The script reports
missing Android sample ELF paths directly and does not build samples.

Run the same regression against the Dobby-enabled staging:

```bash
../scripts/android-trace-regression.sh \
  --staging target/android/staging-dobby \
  --remote-agent-dir /data/local/tmp/trace-agent-regression-dobby \
  --out-dir /tmp/android-traces-coder-dobby
```

When `--staging` contains `dobby`, the regression also requires each stderr log
to contain `hook backend: Dobby enabled`, `DobbyHook main target=`, and
`entering QBDI from Dobby main hook`. Override that with `--no-expect-dobby` if
needed; use `--expect-dobby` to force the check for a custom staging path.
Failure statuses in the TSV report are stable:
`missing_sample`, `stdout_mismatch`, `empty_trace`,
`summary_format_missing`, `summary_module_missing`, `target_module_missing`,
`dobby_backend_missing`, `dobby_main_hook_missing`, and
`dobby_qbdi_entry_missing`.

The binary trace stream starts with `TRAGENT\0`, format version `2.0`, and uses
typed records:

- `INSN_EXEC`: logical instruction execution with PC and raw instruction bytes.
- `FULL_REG_SNAPSHOT`: full register snapshot for state reconstruction.
- `MEM_READ` / `MEM_WRITE`: memory access records.
- `MODULE`: loaded module `(base, size, path)`.
- `PROCESS_EXIT`: target exit status.

Version 2 is intentionally not backward compatible with version 1 traces. The
file header selects the architecture, ABI, and register schema. Instruction
records carry an authoritative instruction size and up to 16 encoding bytes;
this covers the x86-64 architectural maximum of 15 bytes without allocating in
the trace hot path. Register snapshots use width-tagged entries so AArch64 V
registers and x86-64 x87/YMM state share one encoding. See
[`../docs/tracebin-v2.md`](../docs/tracebin-v2.md) for the binary layout.

`INSN_EXEC` does not store per-instruction module information. Offline analysis
maps PCs to module records and formats addresses as
`module!+0xoffset(0xruntime_addr)`.

## Format

Convert a trace to readable text:

```bash
target/debug/trace-agent format convert /tmp/target.tracebin --out /tmp/target.trace.txt
```

`format convert` uses the architecture recorded in the v2 header to select
Capstone AArch64 or x86-64 disassembly for `INSN_EXEC` bytes.

## Time Selector

All `analyze` commands accept the same `--t` selector. `t` is the logical
instruction sequence number `insn_seq`.

- Omitted or `--t all`: all output points for that command.
- `--t N`: one logical time point.
- `--t A:B` or `--t A..B`: inclusive range.
- Empty range sides are open: `--t :100`, `--t 100:`.

Filters only limit output. State reconstruction, memory snapshots, and dynamic
function stack analysis still walk the full trace needed to answer the query.
Time selection is only expressed with CLI `--t`; filter JSON does not support
`time_range`.

Command naming follows two rules:

- `read-*` reads reconstructed state at selected snapshot time points, such as
  memory bytes or register context.
- `list-*` lists event history, such as register changes, memory accesses, or
  executions of a PC.

## Analyze Examples

The examples below were run against:

```bash
TRACE=/tmp/c-aes-analysis-check.tracebin
```

### summary

```bash
target/debug/trace-agent analyze summary "$TRACE" --t 1:80
```

```text
Trace Summary
=============
format: TRAGENT v1.2 arch=1 snapshot_interval=1000
scope: instruction_window
time_range: 1..80
instructions: 80
modules: 47
snapshots: 4
memory_events: 33
memory_reads: 16
memory_writes: 17

Top mnemonics
 1. add                      10
 2. mov                      10
 3. ldrb                     9
```

### function-summary

```bash
target/debug/trace-agent analyze function-summary "$TRACE" --t 1:80
```

```text
Function Summary
================
func=c-aes!+0x4b0(0x00000001024084b0)   calls_total=1   calls_in_window=0       insns=68        mem_r=12        mem_w=17        regs=nzcv:8,x8:8,x20:5,x22:5,x0:4       top_mnemonics=add:10,mov:10,ldrb:9,stp:6,cmp:5
func=c-aes!+0xc3c(0x0000000102408c3c)   calls_total=32  calls_in_window=4       insns=12        mem_r=4 mem_w=0 regs=x16:8      top_mnemonics=adrp:4,br:4,ldr:4
```

### find-buffer

`find-buffer` searches reconstructed memory snapshots. Use `--hex` for raw
bytes, `--string` for an exact string, or omit both to scan printable strings
with `--min-len`.

```bash
target/debug/trace-agent analyze find-buffer "$TRACE" \
  --hex 3030313132323333 --t 80 --limit 3
```

```text
Find Buffer
snapshot_t=80   mode=hex        hex=3030313132323333
snapshot_t=80   kind=hex        addr_range=0x000000016d9f526a..0x000000016d9f5272       size=8  read_count=8    write_count=0   first_t=17      last_t=68       entropy=2.000   ascii_hint="00112233"
```

```bash
target/debug/trace-agent analyze find-buffer "$TRACE" --t 80 --min-len 4 --limit 3
```

```text
Find Buffer
snapshot_t=80   mode=strings    min_len=4
snapshot_t=80   kind=string     addr_range=0x000000016d9f526a..0x000000016d9f5273       size=9  read_count=9    write_count=0   first_t=17      last_t=79       entropy=2.281   ascii_hint="001122334"  text="001122334"
```

### track-buffer

`track-buffer` has two mutually exclusive modes. In automatic mode it finds the
first reconstructed memory occurrence of a byte or string pattern, then follows
writes covering that address range. In address mode it starts from a known
address and size, using the start of `--t` as the initial snapshot time. Both
modes print the buffer after each change.

```bash
target/debug/trace-agent analyze track-buffer "$TRACE" \
  --hex 3030313132323333 --limit 8
```

```text
Track Buffer
mode=hex        hex=3030313132323333       search_t=all    addr=0x000000016d9f526a       size=8
t=17    kind=match      addr=0x000000016d9f526a       hex=3030313132323333       ascii=00112233
t=42    c-aes!+0x550(0x0000000102408550)   offsets=6      before=3030313132323333       after=3030313132323433        ascii=00112243
```

If you already know the runtime address, use `--addr` with either a `:size`
suffix or a separate `--size`:

```bash
target/debug/trace-agent analyze track-buffer "$TRACE" \
  --addr 0x000000016d9f526a:8 --t 17: --limit 8
```

```text
Track Buffer
mode=addr      search_t=17:    addr=0x000000016d9f526a       size=8
t=17    kind=start      addr=0x000000016d9f526a       hex=3030313132323333       ascii=00112233
```

For algorithm traces, `--group-by` can print only stage end states instead of
every write. The default row shape is intentionally short:
`time_range`, `writer_pc`, `state_hex`, and `marker_hex`.

- `--group-by gap`: best for round or phase end states. A new stage starts when
  consecutive writes are more than `--gap-threshold` logical ticks apart. Lower
  the threshold to split tight loops into more stages; raise it to merge noisy
  bursts.
- `--group-by writer-pc`: best for seeing which write site produced each state.
  It can cross time gaps when the same PC writes again, so it is not a phase
  detector.
- `--group-by call`: best for coarse function-level phases.

```bash
target/debug/trace-agent analyze track-buffer "$TRACE" \
  --addr 0x000000016d9f526a:16 \
  --t 1000:20000 \
  --group-by gap \
  --gap-threshold 3000 \
  --limit 20
```

```text
Track Buffer
mode=addr      search_t=1000:20000    addr=0x000000016d9f526a       size=16
t=1000 kind=start      addr=0x000000016d9f526a       hex=...
time_range=174591..195281     writer_pc=target!+0xb50(...) state_hex=... marker_hex=...
```

Grouped mode also supports JSON for scripts:

```bash
target/debug/trace-agent analyze track-buffer "$TRACE" \
  --addr 0x000000016d9f526a:16 \
  --t 1000:20000 \
  --group-by writer-pc \
  --json
```

Each JSON row contains only `time_range`, `writer_pc`, `state_hex`, and
`marker_hex`.

### call-tree

```bash
target/debug/trace-agent analyze call-tree "$TRACE" --t 1:80 --fold
```

```text
c-aes!+0x4b0(0x00000001024084b0)
  c-aes!+0xc3c(0x0000000102408c3c) count=4 caller=c-aes!+0x4b0(0x00000001024084b0)
```

### find-reg-value

```bash
target/debug/trace-agent analyze find-reg-value "$TRACE" --value 0x30 --t 1:80
```

```text
t=17    c-aes!+0x518(0x0000000102408518)        ldrb w8, [x20]  regs:x8=0x30    operands:w8=0xcb66ed73ae7d006d,x20=0x16d9f526a  matched_regs:x8
```

### read-memory

```bash
target/debug/trace-agent analyze read-memory "$TRACE" \
  --t 0:80 --addr 0x000000016d9f526a --size 8
```

Address arguments also accept rebased module syntax. For memory reads, the size
can be supplied as an address suffix:

```bash
target/debug/trace-agent analyze read-memory "$TRACE" \
  --t 80 --addr 'c-aes!+0x800e:4'
```

```text
t=0     addr=0x000000016d9f526a size=8  hex=?? ?? ?? ?? ?? ?? ?? ??     ascii=????????
t=80    addr=0x000000016d9f526a size=8  hex=30 30 31 31 32 32 33 33     ascii=00112233
```

### slice-memory

```bash
target/debug/trace-agent analyze slice-memory "$TRACE" \
  --t 80 --addr 0x000000016d9f526a --size 16 --limit 4 --depth 2
```

```text
Slice Memory
t=80    addr=0x000000016d9f526a size=16 hex=30 30 31 31 32 32 33 33 34 ?? ?? ?? ?? ?? ?? ??

Latest byte write sources
-
unresolved_offsets:0-15

Recent accesses
t=79    c-aes!+0x550(0x0000000102408550)        ldrb w8, [x20, #2]!     regs:x8=0x34,x20=0x16d9f5272    operands:w8=0x33,x20=0x16d9f5270        mem:READ        addr=0x000000016d9f5272 size=1  value=0x34
```

### window

```bash
target/debug/trace-agent analyze window "$TRACE" --t 23 --before 2 --after 2
```

Use `--module`, `--skip-imports`, or `--func-current` to keep the window focused
on target code. `--json` emits machine-readable output.

```text
t=21    c-aes!+0x528(0x0000000102408528)        adrp x21, #0x102408000  regs:x21=0x102408000    operands:x21=0x16d9f4618
t=22    c-aes!+0x52c(0x000000010240852c)        add x21, x21, #0xc6d    regs:x21=0x102408c6d    operands:x21=0x102408000
t=23    c-aes!+0x530(0x0000000102408530)        ldrb w8, [x20, #1]      regs:-  operands:w8=0x30,x20=0x16d9f526a
t=24    c-aes!+0x534(0x0000000102408534)        cmp w8, #0      regs:-  operands:w8=0x30
t=25    c-aes!+0x538(0x0000000102408538)        ccmp x22, #0xf, #2, ne  regs:nzcv=0x80000000    operands:x22=0x0
```

### list-memory

```bash
target/debug/trace-agent analyze list-memory "$TRACE" \
  --addr 0x000000016d9f526a --t 1:80 --limit 20 --before 1 --after 1
```

`--around-write` restricts anchors to writes. `--json` emits an array containing
the anchor access and its context window.

```text
t=17    c-aes!+0x518(0x0000000102408518)        ldrb w8, [x20]  regs:x8=0x30    operands:w8=0xcb66ed73ae7d006d,x20=0x16d9f526a  mem:READ        addr=0x000000016d9f526a size=1  value=0x30
```

### list-code

```bash
target/debug/trace-agent analyze list-code "$TRACE" \
  --addr c-aes!+0x530 --t 1:80 --limit 20
```

```text
t=23    c-aes!+0x530(0x0000000102408530)        ldrb w8, [x20, #1]      regs:-  operands:w8=0x30,x20=0x16d9f526a
t=38    c-aes!+0x530(0x0000000102408530)        ldrb w8, [x20, #1]      regs:-  operands:w8=0x31,x20=0x16d9f526c
t=53    c-aes!+0x530(0x0000000102408530)        ldrb w8, [x20, #1]      regs:-  operands:w8=0x32,x20=0x16d9f526e
t=68    c-aes!+0x530(0x0000000102408530)        ldrb w8, [x20, #1]      regs:-  operands:w8=0x33,x20=0x16d9f5270
```

### list-calls

```bash
target/debug/trace-agent analyze list-calls "$TRACE" \
  --func c-aes!+0x4b0 --limit 5 --json
```

Lists dynamic call instances with `t_enter`, `t_exit`, caller/callsite, x0-x3
arguments, x0 return value, and memory event count inside the call.

### diff

```bash
target/debug/trace-agent analyze diff /tmp/a.tracebin /tmp/b.tracebin \
  --func c-aes!+0x4b0 --compare regs,mem,branches
```

Compares two traces by module offset, so ASLR does not prevent function-level
alignment. Raw stack/heap pointers are normalized to reduce noise.

### table-access

```bash
target/debug/trace-agent analyze table-access "$TRACE" --t 1:10000 --limit 10
```

Summarizes indexed memory reads such as `ldr w8, [x10, x11, lsl #2]`, including
base address, scale, index range, sample values, and access sites.

### slice-value

```bash
target/debug/trace-agent analyze slice-value "$TRACE" --t 854134 --reg x0 --depth 2
```

Traces the latest writer of a register and recursively follows operand
registers up to the requested depth.

### list-register

```bash
target/debug/trace-agent analyze list-register "$TRACE" --reg x8 --t 1:80
```

```text
t=10    c-aes!+0x4d4(0x00000001024084d4)        adrp x8, #0x10240c000   regs:x8=0x10240c000     operands:x8=0x1024084b0 changed:x8=0x10240c000
t=11    c-aes!+0x4d8(0x00000001024084d8)        ldr x8, [x8, #8]        regs:x8=0x1f52b01e0     operands:x8=0x10240c000 changed:x8=0x1f52b01e0
t=12    c-aes!+0x4dc(0x00000001024084dc)        ldr x8, [x8]    regs:x8=0xcb66ed73ae7d006d      operands:x8=0x1f52b01e0 changed:x8=0xcb66ed73ae7d006d
```

### read-register

```bash
target/debug/trace-agent analyze read-register "$TRACE" --t 80
```

```text
t=80    x0=0x0 x1=0x16d9f52a0 x2=0x0 x3=0x0 ...
```

Pass `--reg <name>` to keep the old single-register output:

```bash
target/debug/trace-agent analyze read-register "$TRACE" --reg x8 --t 0:80
```

## Filter JSON

Most list/search commands also accept `--filter <PATH>`. Supported fields:

```json
{
  "addr_range": ["0x1024084b0", "0x102408600"],
  "module": "c-aes",
  "thread_id": 123,
  "funcs": ["0x1024084b0"],
  "instr_filter": {
    "include_mnemonic": ["ldrb"],
    "exclude_mnemonic": ["ret"],
    "include_memory_access": true,
    "include_branch": false
  }
}
```

Use CLI `--t` for time selection. `time_range` is intentionally not accepted in
filter JSON, so there is only one way to express time windows.

`module` matches offline module records by base, id, path, or basename. `funcs`
matches dynamic function entry addresses derived from direct `bl` calls and
`ret` returns. Like `--t`, filter fields restrict output only.
