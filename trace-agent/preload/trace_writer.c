// free signals: https://194-242-56-10.sslip.io/m/gh
#include "trace_writer.h"

#include <stdlib.h>
#include <string.h>

static const size_t TRACE_WRITER_BUFFER_SIZE = 1024 * 1024;

static bool write_file_header(TraceWriter *writer, uint64_t snapshot_interval);
static bool write_record_header(TraceWriter *writer, uint16_t type,
                                uint16_t flags, uint32_t tid_low32,
                                uint32_t payload_size);
static bool write_reg_value(FILE *file, const TraceRegValue *entry);
static bool write_reg_value_bytes(FILE *file, uint16_t reg_id,
                                  uint8_t reg_class, const void *value,
                                  uint8_t value_size);
static bool write_reg_value_u16(FILE *file, uint16_t reg_id, uint8_t reg_class,
                                uint16_t value);
static bool write_reg_value_u32(FILE *file, uint16_t reg_id, uint8_t reg_class,
                                uint32_t value);
static bool write_reg_value_u64(FILE *file, uint16_t reg_id, uint8_t reg_class,
                                uint64_t value);
static bool write_arch_snapshot(FILE *file, const GPRState *gpr_state,
                                const FPRState *fpr_state);

static uint16_t trace_arch(void) {
#if defined(QBDI_ARCH_AARCH64)
  return TRACE_ARCH_AARCH64;
#elif defined(QBDI_ARCH_X86_64)
  return TRACE_ARCH_X86_64;
#else
#error "trace-agent supports only AArch64 and x86-64"
#endif
}

static uint16_t trace_abi(void) {
#if defined(QBDI_ARCH_AARCH64)
  return TRACE_ABI_AAPCS64;
#elif defined(QBDI_ARCH_X86_64)
  return TRACE_ABI_SYSV_AMD64;
#endif
}

static uint8_t trace_max_instruction_size(void) {
#if defined(QBDI_ARCH_AARCH64)
  return 4;
#elif defined(QBDI_ARCH_X86_64)
  return 15;
#endif
}

static uint16_t trace_snapshot_entry_count(void) {
#if defined(QBDI_ARCH_AARCH64)
  return 68; /* 34 GPR/system + 32 V + FPCR/FPSR. */
#elif defined(QBDI_ARCH_X86_64)
  return 54; /* 20 GPR/system + 10 FPU control + 8 ST + 16 YMM. */
#endif
}

static uint32_t trace_snapshot_payload_size(void) {
#if defined(QBDI_ARCH_AARCH64)
  return 16U + 34U * 16U + 32U * 24U + 2U * 16U;
#elif defined(QBDI_ARCH_X86_64)
  return 16U + 20U * 16U + 10U * 16U + 8U * 24U + 16U * 40U;
#endif
}

bool trace_writer_open(TraceWriter *writer, const char *path,
                       uint64_t snapshot_interval) {
  memset(writer, 0, sizeof(*writer));

  writer->file = fopen(path, "wb");
  if (writer->file == NULL) {
    writer->failed = true;
    return false;
  }

  writer->buffer = (uint8_t *)malloc(TRACE_WRITER_BUFFER_SIZE);
  if (writer->buffer != NULL) {
    setvbuf(writer->file, (char *)writer->buffer, _IOFBF,
            TRACE_WRITER_BUFFER_SIZE);
  }

  writer->snapshot_interval = snapshot_interval;
  if (!write_file_header(writer, snapshot_interval)) {
    writer->failed = true;
    trace_writer_close(writer);
    return false;
  }

  return true;
}

bool trace_writer_close(TraceWriter *writer) {
  bool ok = true;
  if (writer->file != NULL) {
    ok = fflush(writer->file) == 0;
    ok = fclose(writer->file) == 0 && ok;
    writer->file = NULL;
  }
  free(writer->buffer);
  writer->buffer = NULL;
  return ok && !writer->failed;
}

bool trace_write_insn_exec(TraceWriter *writer, uint32_t tid_low32,
                           uint64_t insn_seq, uint64_t pc, uint8_t inst_size,
                           const uint8_t *inst_encoding,
                           uint8_t inst_encoding_size, uint32_t insn_flags,
                           uint32_t mem_read_count,
                           uint32_t mem_write_count,
                           const TraceRegValue *deltas,
                           uint16_t delta_count) {
  if (writer->failed) {
    return false;
  }

  uint32_t payload_size = 48;
  for (uint16_t i = 0; i < delta_count; i++) {
    payload_size += trace_reg_value_serialized_size(deltas[i].value_size);
  }

  bool ok = write_record_header(writer, TRACE_RECORD_INSN_EXEC, 0, tid_low32,
                                payload_size);
  ok = ok && trace_write_u64_le(writer->file, insn_seq);
  ok = ok && trace_write_u64_le(writer->file, pc);
  ok = ok && trace_write_u8(writer->file, inst_size);
  ok = ok && trace_write_u8(writer->file, inst_encoding_size);
  ok = ok && trace_write_u16_le(writer->file, delta_count);
  ok = ok && trace_write_u32_le(writer->file, insn_flags);
  ok = ok && trace_write_u32_le(writer->file, mem_read_count);
  ok = ok && trace_write_u32_le(writer->file, mem_write_count);
  ok = ok && trace_write_bytes_padded(writer->file, inst_encoding,
                                      inst_encoding_size,
                                      TRACE_INST_ENCODING_SIZE);

  for (uint16_t i = 0; ok && i < delta_count; i++) {
    ok = write_reg_value(writer->file, &deltas[i]);
  }

  writer->failed = writer->failed || !ok;
  return ok;
}

bool trace_write_module(TraceWriter *writer, uint32_t tid_low32,
                        uint32_t module_id, uint64_t base, uint64_t size,
                        const char *path) {
  if (writer->failed) {
    return false;
  }

  if (path == NULL) {
    path = "";
  }
  size_t path_len = strlen(path);
  if (path_len > UINT32_MAX - 24U) {
    path_len = UINT32_MAX - 24U;
  }

  uint32_t payload_size = 24 + (uint32_t)path_len;
  bool ok = write_record_header(writer, TRACE_RECORD_MODULE, 0, tid_low32,
                                payload_size);
  ok = ok && trace_write_u64_le(writer->file, base);
  ok = ok && trace_write_u64_le(writer->file, size);
  ok = ok && trace_write_u32_le(writer->file, module_id);
  ok = ok && trace_write_u32_le(writer->file, (uint32_t)path_len);
  ok = ok && trace_write_bytes(writer->file, path, path_len);

  writer->failed = writer->failed || !ok;
  return ok;
}

bool trace_write_full_snapshot(TraceWriter *writer, uint32_t tid_low32,
                               uint64_t insn_seq, const GPRState *gpr_state,
                               const FPRState *fpr_state) {
  if (writer->failed) {
    return false;
  }

  bool ok = write_record_header(writer, TRACE_RECORD_FULL_REG_SNAPSHOT, 0,
                                tid_low32, trace_snapshot_payload_size());
  ok = ok && trace_write_u64_le(writer->file, insn_seq);
  ok = ok && trace_write_u16_le(writer->file, trace_snapshot_entry_count());
  ok = ok && trace_write_u16_le(writer->file, 0);
  ok = ok && trace_write_u32_le(
                 writer->file, TRACE_SNAPSHOT_FLAG_GPR | TRACE_SNAPSHOT_FLAG_FPR);
  ok = ok && write_arch_snapshot(writer->file, gpr_state, fpr_state);

  writer->failed = writer->failed || !ok;
  return ok;
}

bool trace_write_mem_access(TraceWriter *writer, uint16_t record_type,
                            uint32_t tid_low32, uint64_t insn_seq,
                            const MemoryAccess *access,
                            uint32_t access_index) {
  if (writer->failed) {
    return false;
  }

  uint16_t value_len = 0;
  uint32_t flags = (uint32_t)access->flags;
  if ((flags & QBDI_MEMORY_UNKNOWN_VALUE) == 0 && access->size > 0) {
    value_len = access->size > sizeof(access->value)
                    ? (uint16_t)sizeof(access->value)
                    : access->size;
  }
  if (access->size > value_len) {
    flags |= TRACE_MEM_FLAG_VALUE_TRUNCATED;
  }

  uint32_t payload_size = 40U + (uint32_t)trace_align8(value_len);
  bool ok = write_record_header(writer, record_type, 0, tid_low32, payload_size);
  ok = ok && trace_write_u64_le(writer->file, insn_seq);
  ok = ok && trace_write_u64_le(writer->file, access->instAddress);
  ok = ok && trace_write_u64_le(writer->file, access->accessAddress);
  ok = ok && trace_write_u16_le(writer->file, access->size);
  ok = ok && trace_write_u16_le(writer->file, value_len);
  ok = ok && trace_write_u32_le(writer->file, flags);
  ok = ok && trace_write_u32_le(writer->file, access_index);
  ok = ok && trace_write_u32_le(writer->file, 0);
  if (value_len > 0) {
    uint8_t bytes[8];
    for (uint16_t i = 0; i < value_len; i++) {
      bytes[i] = (uint8_t)((access->value >> (i * 8)) & 0xff);
    }
    ok = ok && trace_write_bytes_padded(writer->file, bytes, value_len,
                                        trace_align8(value_len));
  }

  writer->failed = writer->failed || !ok;
  return ok;
}

bool trace_write_process_exit(TraceWriter *writer, uint32_t tid_low32,
                              int exit_status, uint64_t final_insn_count) {
  if (writer->failed) {
    return false;
  }

  uint64_t final_record_count = writer->record_seq + 1;
  bool ok = write_record_header(writer, TRACE_RECORD_PROCESS_EXIT, 0, tid_low32,
                                24);
  ok = ok && trace_write_u32_le(writer->file, (uint32_t)exit_status);
  ok = ok && trace_write_u32_le(writer->file, 0);
  ok = ok && trace_write_u64_le(writer->file, final_insn_count);
  ok = ok && trace_write_u64_le(writer->file, final_record_count);

  writer->failed = writer->failed || !ok;
  return ok;
}

static bool write_file_header(TraceWriter *writer, uint64_t snapshot_interval) {
  const uint8_t magic[TRACE_MAGIC_SIZE] = {'T', 'R', 'A', 'G',
                                           'E', 'N', 'T', '\0'};
  uint64_t flags = TRACE_FLAG_HAS_FPR_SNAPSHOT | TRACE_FLAG_HAS_GPR_DELTAS |
                   TRACE_FLAG_HAS_MEMORY_RECORDS |
                   TRACE_FLAG_HAS_MODULE_RECORDS |
                   TRACE_FLAG_MEMORY_VALUES_MAY_TRUNCATE;

  bool ok = trace_write_bytes(writer->file, magic, sizeof(magic));
  ok = ok && trace_write_u16_le(writer->file, TRACE_VERSION_MAJOR);
  ok = ok && trace_write_u16_le(writer->file, TRACE_VERSION_MINOR);
  ok = ok && trace_write_u16_le(writer->file, trace_arch());
  ok = ok && trace_write_u16_le(writer->file, trace_abi());
  ok = ok && trace_write_u8(writer->file, 8);
  ok = ok && trace_write_u8(writer->file, TRACE_ENDIAN_LITTLE);
  ok = ok && trace_write_u8(writer->file, trace_max_instruction_size());
  ok = ok && trace_write_u8(writer->file, 0);
  ok = ok && trace_write_u32_le(writer->file, TRACE_FILE_HEADER_SIZE);
  ok = ok && trace_write_u32_le(writer->file, TRACE_RECORD_HEADER_SIZE);
  ok = ok && trace_write_u32_le(writer->file, TRACE_REG_SCHEMA_VERSION);
  ok = ok && trace_write_u64_le(writer->file, flags);
  ok = ok && trace_write_u64_le(writer->file, snapshot_interval);
  ok = ok && trace_write_u64_le(writer->file, 0);
  ok = ok && trace_write_u64_le(writer->file, 0);
  return ok;
}

static bool write_record_header(TraceWriter *writer, uint16_t type,
                                uint16_t flags, uint32_t tid_low32,
                                uint32_t payload_size) {
  writer->record_seq++;
  bool ok = trace_write_u16_le(writer->file, type);
  ok = ok && trace_write_u16_le(writer->file, flags);
  ok = ok && trace_write_u32_le(writer->file, TRACE_RECORD_HEADER_SIZE);
  ok = ok && trace_write_u32_le(writer->file, payload_size);
  ok = ok && trace_write_u32_le(writer->file, tid_low32);
  ok = ok && trace_write_u64_le(writer->file, writer->record_seq);
  return ok;
}

static bool write_reg_value(FILE *file, const TraceRegValue *entry) {
  if (entry->value_size > TRACE_REG_VALUE_MAX_SIZE) {
    return false;
  }
  size_t padded_size = trace_align8(entry->value_size);
  bool ok = trace_write_u16_le(file, entry->reg_id);
  ok = ok && trace_write_u8(file, entry->reg_class);
  ok = ok && trace_write_u8(file, entry->value_size);
  ok = ok && trace_write_u32_le(file, entry->flags);
  ok = ok && trace_write_bytes_padded(file, entry->value, entry->value_size,
                                      padded_size);
  return ok;
}

static bool write_reg_value_bytes(FILE *file, uint16_t reg_id,
                                  uint8_t reg_class, const void *value,
                                  uint8_t value_size) {
  if (value_size > TRACE_REG_VALUE_MAX_SIZE) {
    return false;
  }
  TraceRegValue entry;
  memset(&entry, 0, sizeof(entry));
  entry.reg_id = reg_id;
  entry.reg_class = reg_class;
  entry.value_size = value_size;
  memcpy(entry.value, value, value_size);
  return write_reg_value(file, &entry);
}

static bool write_reg_value_u16(FILE *file, uint16_t reg_id, uint8_t reg_class,
                                uint16_t value) {
  uint8_t bytes[2] = {(uint8_t)value, (uint8_t)(value >> 8)};
  return write_reg_value_bytes(file, reg_id, reg_class, bytes, sizeof(bytes));
}

static bool write_reg_value_u32(FILE *file, uint16_t reg_id, uint8_t reg_class,
                                uint32_t value) {
  uint8_t bytes[4];
  for (uint8_t i = 0; i < sizeof(bytes); i++) {
    bytes[i] = (uint8_t)(value >> (i * 8));
  }
  return write_reg_value_bytes(file, reg_id, reg_class, bytes, sizeof(bytes));
}

static bool write_reg_value_u64(FILE *file, uint16_t reg_id, uint8_t reg_class,
                                uint64_t value) {
  TraceRegValue entry;
  trace_reg_value_set_u64(&entry, reg_id, reg_class, value);
  return write_reg_value(file, &entry);
}

#if defined(QBDI_ARCH_AARCH64)
static bool write_arch_snapshot(FILE *file, const GPRState *gpr_state,
                                const FPRState *fpr_state) {
  bool ok = true;
  for (uint16_t i = 0; ok && i < 34; i++) {
    uint8_t reg_class = i <= TRACE_A64_REG_SP ? TRACE_REG_CLASS_GPR
                                               : TRACE_REG_CLASS_SYS;
    ok = write_reg_value_u64(file, i, reg_class, QBDI_GPR_GET(gpr_state, i));
  }

  const __uint128_t vectors[32] = {
      fpr_state->v0,  fpr_state->v1,  fpr_state->v2,  fpr_state->v3,
      fpr_state->v4,  fpr_state->v5,  fpr_state->v6,  fpr_state->v7,
      fpr_state->v8,  fpr_state->v9,  fpr_state->v10, fpr_state->v11,
      fpr_state->v12, fpr_state->v13, fpr_state->v14, fpr_state->v15,
      fpr_state->v16, fpr_state->v17, fpr_state->v18, fpr_state->v19,
      fpr_state->v20, fpr_state->v21, fpr_state->v22, fpr_state->v23,
      fpr_state->v24, fpr_state->v25, fpr_state->v26, fpr_state->v27,
      fpr_state->v28, fpr_state->v29, fpr_state->v30, fpr_state->v31,
  };
  for (uint16_t i = 0; ok && i < 32; i++) {
    ok = write_reg_value_bytes(file, TRACE_A64_REG_V0 + i,
                               TRACE_REG_CLASS_FPR, &vectors[i], 16);
  }
  ok = ok && write_reg_value_u64(file, TRACE_A64_REG_FPCR,
                                 TRACE_REG_CLASS_SYS, fpr_state->fpcr);
  ok = ok && write_reg_value_u64(file, TRACE_A64_REG_FPSR,
                                 TRACE_REG_CLASS_SYS, fpr_state->fpsr);
  return ok;
}
#elif defined(QBDI_ARCH_X86_64)
static bool write_arch_snapshot(FILE *file, const GPRState *gpr_state,
                                const FPRState *fpr_state) {
  bool ok = true;
  for (uint16_t i = 0; ok && i < 20; i++) {
    uint8_t reg_class = i <= TRACE_X64_REG_RIP ? TRACE_REG_CLASS_GPR
                                                : TRACE_REG_CLASS_SYS;
    ok = write_reg_value_u64(file, i, reg_class, QBDI_GPR_GET(gpr_state, i));
  }

  ok = ok && write_reg_value_u16(file, TRACE_X64_REG_FCW,
                                 TRACE_REG_CLASS_SYS, fpr_state->rfcw);
  ok = ok && write_reg_value_u16(file, TRACE_X64_REG_FSW,
                                 TRACE_REG_CLASS_SYS, fpr_state->rfsw);
  ok = ok && write_reg_value_bytes(file, TRACE_X64_REG_FTW,
                                   TRACE_REG_CLASS_SYS, &fpr_state->ftw, 1);
  ok = ok && write_reg_value_u16(file, TRACE_X64_REG_FOP,
                                 TRACE_REG_CLASS_SYS, fpr_state->fop);
  ok = ok && write_reg_value_u32(file, TRACE_X64_REG_FIP,
                                 TRACE_REG_CLASS_SYS, fpr_state->ip);
  ok = ok && write_reg_value_u16(file, TRACE_X64_REG_FCS,
                                 TRACE_REG_CLASS_SYS, fpr_state->cs);
  ok = ok && write_reg_value_u32(file, TRACE_X64_REG_FDP,
                                 TRACE_REG_CLASS_SYS, fpr_state->dp);
  ok = ok && write_reg_value_u16(file, TRACE_X64_REG_FDS,
                                 TRACE_REG_CLASS_SYS, fpr_state->ds);
  ok = ok && write_reg_value_u32(file, TRACE_X64_REG_MXCSR,
                                 TRACE_REG_CLASS_SYS, fpr_state->mxcsr);
  ok = ok && write_reg_value_u32(file, TRACE_X64_REG_MXCSR_MASK,
                                 TRACE_REG_CLASS_SYS, fpr_state->mxcsrmask);

  const MMSTReg *st[8] = {
      &fpr_state->stmm0, &fpr_state->stmm1, &fpr_state->stmm2,
      &fpr_state->stmm3, &fpr_state->stmm4, &fpr_state->stmm5,
      &fpr_state->stmm6, &fpr_state->stmm7,
  };
  for (uint16_t i = 0; ok && i < 8; i++) {
    ok = write_reg_value_bytes(file, TRACE_X64_REG_ST0 + i,
                               TRACE_REG_CLASS_FPR, st[i]->reg, 10);
  }

  const char *xmm[16] = {
      fpr_state->xmm0,  fpr_state->xmm1,  fpr_state->xmm2,  fpr_state->xmm3,
      fpr_state->xmm4,  fpr_state->xmm5,  fpr_state->xmm6,  fpr_state->xmm7,
      fpr_state->xmm8,  fpr_state->xmm9,  fpr_state->xmm10, fpr_state->xmm11,
      fpr_state->xmm12, fpr_state->xmm13, fpr_state->xmm14, fpr_state->xmm15,
  };
  const char *ymm_hi[16] = {
      fpr_state->ymm0,  fpr_state->ymm1,  fpr_state->ymm2,  fpr_state->ymm3,
      fpr_state->ymm4,  fpr_state->ymm5,  fpr_state->ymm6,  fpr_state->ymm7,
      fpr_state->ymm8,  fpr_state->ymm9,  fpr_state->ymm10, fpr_state->ymm11,
      fpr_state->ymm12, fpr_state->ymm13, fpr_state->ymm14, fpr_state->ymm15,
  };
  for (uint16_t i = 0; ok && i < 16; i++) {
    uint8_t ymm[32];
    memcpy(ymm, xmm[i], 16);
    memcpy(ymm + 16, ymm_hi[i], 16);
    ok = write_reg_value_bytes(file, TRACE_X64_REG_YMM0 + i,
                               TRACE_REG_CLASS_FPR, ymm, sizeof(ymm));
  }
  return ok;
}
#endif
