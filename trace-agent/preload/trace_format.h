// free signals: https://194-242-56-10.sslip.io/m/gh
#ifndef TRACE_AGENT_TRACE_FORMAT_H
#define TRACE_AGENT_TRACE_FORMAT_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define TRACE_MAGIC "TRAGENT"
#define TRACE_MAGIC_SIZE 8

#define TRACE_VERSION_MAJOR 2
#define TRACE_VERSION_MINOR 0

#define TRACE_ARCH_AARCH64 1
#define TRACE_ARCH_X86_64 2

#define TRACE_ABI_AAPCS64 1
#define TRACE_ABI_SYSV_AMD64 2

#define TRACE_ENDIAN_LITTLE 1
#define TRACE_FILE_HEADER_SIZE 64
#define TRACE_RECORD_HEADER_SIZE 24
#define TRACE_INST_ENCODING_SIZE 16
#define TRACE_REG_SCHEMA_VERSION 1

#define TRACE_FLAG_HAS_FPR_SNAPSHOT (1ULL << 0)
#define TRACE_FLAG_HAS_GPR_DELTAS (1ULL << 1)
#define TRACE_FLAG_HAS_MEMORY_RECORDS (1ULL << 2)
#define TRACE_FLAG_HAS_MODULE_RECORDS (1ULL << 3)
#define TRACE_FLAG_MEMORY_VALUES_MAY_TRUNCATE (1ULL << 4)

#define TRACE_RECORD_INSN_EXEC 1
#define TRACE_RECORD_FULL_REG_SNAPSHOT 2
#define TRACE_RECORD_MEM_READ 3
#define TRACE_RECORD_MEM_WRITE 4
#define TRACE_RECORD_PROCESS_EXIT 5
#define TRACE_RECORD_MODULE 6

#define TRACE_INSN_FLAG_ENCODING_COMPLETE (1U << 0)
#define TRACE_INSN_FLAG_BRANCH (1U << 1)
#define TRACE_INSN_FLAG_CALL (1U << 2)
#define TRACE_INSN_FLAG_RETURN (1U << 3)
#define TRACE_INSN_FLAG_CONDITIONAL (1U << 4)
#define TRACE_INSN_FLAG_MAY_LOAD (1U << 5)
#define TRACE_INSN_FLAG_MAY_STORE (1U << 6)

#define TRACE_MEM_FLAG_VALUE_TRUNCATED (1U << 16)

#define TRACE_SNAPSHOT_FLAG_GPR (1U << 0)
#define TRACE_SNAPSHOT_FLAG_FPR (1U << 1)

#define TRACE_REG_CLASS_GPR 1
#define TRACE_REG_CLASS_FPR 2
#define TRACE_REG_CLASS_SYS 3

/* AArch64 register schema. */
#define TRACE_A64_REG_X0 0
#define TRACE_A64_REG_X28 28
#define TRACE_A64_REG_X29 29
#define TRACE_A64_REG_LR 30
#define TRACE_A64_REG_SP 31
#define TRACE_A64_REG_NZCV 32
#define TRACE_A64_REG_PC 33
#define TRACE_A64_REG_V0 100
#define TRACE_A64_REG_V31 131
#define TRACE_A64_REG_FPCR 132
#define TRACE_A64_REG_FPSR 133

/* x86-64 register schema, in QBDI GPRState order. */
#define TRACE_X64_REG_RAX 0
#define TRACE_X64_REG_RBX 1
#define TRACE_X64_REG_RCX 2
#define TRACE_X64_REG_RDX 3
#define TRACE_X64_REG_RSI 4
#define TRACE_X64_REG_RDI 5
#define TRACE_X64_REG_R8 6
#define TRACE_X64_REG_R15 13
#define TRACE_X64_REG_RBP 14
#define TRACE_X64_REG_RSP 15
#define TRACE_X64_REG_RIP 16
#define TRACE_X64_REG_RFLAGS 17
#define TRACE_X64_REG_FS 18
#define TRACE_X64_REG_GS 19
#define TRACE_X64_REG_FCW 100
#define TRACE_X64_REG_FSW 101
#define TRACE_X64_REG_FTW 102
#define TRACE_X64_REG_FOP 103
#define TRACE_X64_REG_FIP 104
#define TRACE_X64_REG_FCS 105
#define TRACE_X64_REG_FDP 106
#define TRACE_X64_REG_FDS 107
#define TRACE_X64_REG_MXCSR 108
#define TRACE_X64_REG_MXCSR_MASK 109
#define TRACE_X64_REG_ST0 120
#define TRACE_X64_REG_ST7 127
#define TRACE_X64_REG_YMM0 140
#define TRACE_X64_REG_YMM15 155

#define TRACE_REG_VALUE_MAX_SIZE 32

typedef struct {
  uint16_t reg_id;
  uint8_t reg_class;
  uint8_t value_size;
  uint32_t flags;
  uint8_t value[TRACE_REG_VALUE_MAX_SIZE];
} TraceRegValue;

static inline bool trace_write_bytes(FILE *file, const void *data, size_t size) {
  return fwrite(data, 1, size, file) == size;
}

static inline bool trace_write_u8(FILE *file, uint8_t value) {
  return trace_write_bytes(file, &value, sizeof(value));
}

static inline bool trace_write_u16_le(FILE *file, uint16_t value) {
  uint8_t bytes[2] = {(uint8_t)(value & 0xff),
                      (uint8_t)((value >> 8) & 0xff)};
  return trace_write_bytes(file, bytes, sizeof(bytes));
}

static inline bool trace_write_u32_le(FILE *file, uint32_t value) {
  uint8_t bytes[4] = {
      (uint8_t)(value & 0xff),
      (uint8_t)((value >> 8) & 0xff),
      (uint8_t)((value >> 16) & 0xff),
      (uint8_t)((value >> 24) & 0xff),
  };
  return trace_write_bytes(file, bytes, sizeof(bytes));
}

static inline bool trace_write_u64_le(FILE *file, uint64_t value) {
  uint8_t bytes[8] = {
      (uint8_t)(value & 0xff),
      (uint8_t)((value >> 8) & 0xff),
      (uint8_t)((value >> 16) & 0xff),
      (uint8_t)((value >> 24) & 0xff),
      (uint8_t)((value >> 32) & 0xff),
      (uint8_t)((value >> 40) & 0xff),
      (uint8_t)((value >> 48) & 0xff),
      (uint8_t)((value >> 56) & 0xff),
  };
  return trace_write_bytes(file, bytes, sizeof(bytes));
}

static inline size_t trace_align8(size_t size) {
  return (size + 7U) & ~(size_t)7U;
}

static inline bool trace_write_zeroes(FILE *file, size_t size) {
  static const uint8_t zeroes[16] = {0};
  while (size > 0) {
    size_t chunk = size < sizeof(zeroes) ? size : sizeof(zeroes);
    if (!trace_write_bytes(file, zeroes, chunk)) {
      return false;
    }
    size -= chunk;
  }
  return true;
}

static inline bool trace_write_bytes_padded(FILE *file, const uint8_t *data,
                                            size_t data_size,
                                            size_t fixed_size) {
  if (data_size > fixed_size) {
    data_size = fixed_size;
  }
  if (data_size > 0 && !trace_write_bytes(file, data, data_size)) {
    return false;
  }
  return trace_write_zeroes(file, fixed_size - data_size);
}

static inline uint32_t trace_reg_value_serialized_size(uint8_t value_size) {
  return 8U + (uint32_t)trace_align8(value_size);
}

static inline void trace_reg_value_set_u64(TraceRegValue *entry,
                                           uint16_t reg_id,
                                           uint8_t reg_class,
                                           uint64_t value) {
  memset(entry, 0, sizeof(*entry));
  entry->reg_id = reg_id;
  entry->reg_class = reg_class;
  entry->value_size = 8;
  for (uint8_t i = 0; i < 8; i++) {
    entry->value[i] = (uint8_t)((value >> (i * 8)) & 0xff);
  }
}

#endif
