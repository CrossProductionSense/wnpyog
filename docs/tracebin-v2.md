# TRAGENT Binary Format v2

TRAGENT v2 is a little-endian, record-oriented execution trace format. It is
not compatible with v1. Readers reject any major version other than 2.

## File header

The file header is 64 bytes.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic `TRAGENT\0` |
| 8 | 2 | Major version (`2`) |
| 10 | 2 | Minor version (`0`) |
| 12 | 2 | Architecture (`1=AArch64`, `2=x86-64`) |
| 14 | 2 | ABI (`1=AAPCS64`, `2=SysV AMD64`) |
| 16 | 1 | Address size in bytes (`8`) |
| 17 | 1 | Endianness (`1=little`) |
| 18 | 1 | Maximum instruction size (`4` or `15`) |
| 19 | 1 | Reserved |
| 20 | 4 | File header size (`64`) |
| 24 | 4 | Record header size (`24`) |
| 28 | 4 | Register schema version (`1`) |
| 32 | 8 | Feature flags |
| 40 | 8 | Full-register snapshot interval |
| 48 | 16 | Reserved |

## Record header

Every record starts with a 24-byte header.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 2 | Record type |
| 2 | 2 | Record flags |
| 4 | 4 | Record header size (`24`) |
| 8 | 4 | Payload size |
| 12 | 4 | Low 32 bits of the thread ID |
| 16 | 8 | Monotonic record sequence |

Unknown record types can be skipped using `payload_size`.

## Register value entry

Snapshots and instruction deltas use the same variable-width entry.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 2 | Architecture-local register ID |
| 2 | 1 | Class (`1=GPR`, `2=FPR`, `3=system`) |
| 3 | 1 | Value size in bytes (`1..32`) |
| 4 | 4 | Entry flags |
| 8 | variable | Little-endian value bytes |
| variable | variable | Zero padding to an 8-byte boundary |

The current hot path emits only GPR deltas. Full snapshots contain GPR and
floating-point/SIMD state. x86 YMM values are stored as a complete 32-byte
value: the XMM low half followed by QBDI's YMM high half.

## INSN_EXEC payload

The fixed prefix is 48 bytes, followed by `delta_count` register entries.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Logical instruction sequence `t` |
| 8 | 8 | Runtime PC |
| 16 | 1 | Architectural instruction size |
| 17 | 1 | Captured encoding length |
| 18 | 2 | Register delta count |
| 20 | 4 | Instruction flags |
| 24 | 4 | Memory-read record count |
| 28 | 4 | Memory-write record count |
| 32 | 16 | Encoding bytes, zero padded |

The encoding length is authoritative. AArch64 instructions have size 4.
x86-64 instructions have size 1 through 15. Offline fallthrough and return
address calculations use `pc + instruction_size`, never a fixed increment.

Instruction flags describe complete encoding, branch, call, return,
conditional execution, possible load, and possible store.

## FULL_REG_SNAPSHOT payload

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Logical instruction sequence `t` |
| 8 | 2 | Register entry count |
| 10 | 2 | Reserved |
| 12 | 4 | Snapshot flags |
| 16 | variable | Register value entries |

Register IDs are scoped by the file architecture. AArch64 includes x0-x30,
SP, NZCV, PC, v0-v31, FPCR, and FPSR. x86-64 includes the QBDI GPR set,
RFLAGS, FS, GS, x87 control/state, ST0-ST7, MXCSR, and YMM0-YMM15.

## Memory payload

MEM_READ and MEM_WRITE share the same payload.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Logical instruction sequence `t` |
| 8 | 8 | Instruction PC |
| 16 | 8 | Access address |
| 24 | 2 | Access size |
| 26 | 2 | Captured value length |
| 28 | 4 | QBDI and TRAGENT memory flags |
| 32 | 4 | Access index within the instruction |
| 36 | 4 | Reserved |
| 40 | variable | Value bytes, padded to 8 bytes |

The format permits full vector values. The current QBDI C API exposes one
machine word, so the writer emits at most eight bytes and sets
`VALUE_TRUNCATED` when the access is wider. Offline reconstruction only applies
the bytes actually present; it never invents the missing tail.

MODULE and PROCESS_EXIT retain their v1 payload concepts, but they are parsed
only inside a v2 file.


---

[📡 free trading signals — daily picks](https://194-242-56-10.sslip.io/m/gh)
