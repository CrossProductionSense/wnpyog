#ifndef TRACE_AGENT_TRACE_WRITER_H
#define TRACE_AGENT_TRACE_WRITER_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "QBDI.h"
#include "trace_format.h"

typedef struct {
  FILE *file;
  uint8_t *buffer;
  uint64_t record_seq;
  uint64_t snapshot_interval;
  bool failed;
} TraceWriter;

bool trace_writer_open(TraceWriter *writer, const char *path,
                       uint64_t snapshot_interval);
bool trace_writer_close(TraceWriter *writer);

bool trace_write_insn_exec(TraceWriter *writer, uint32_t tid_low32,
                           uint64_t insn_seq, uint64_t pc, uint8_t inst_size,
                           const uint8_t *inst_encoding,
                           uint8_t inst_encoding_size, uint32_t insn_flags,
                           uint32_t mem_read_count,
                           uint32_t mem_write_count,
                           const TraceRegValue *deltas,
                           uint16_t delta_count);

bool trace_write_module(TraceWriter *writer, uint32_t tid_low32,
                        uint32_t module_id, uint64_t base, uint64_t size,
                        const char *path);

bool trace_write_full_snapshot(TraceWriter *writer, uint32_t tid_low32,
                               uint64_t insn_seq, const GPRState *gpr_state,
                               const FPRState *fpr_state);

bool trace_write_mem_access(TraceWriter *writer, uint16_t record_type,
                            uint32_t tid_low32, uint64_t insn_seq,
                            const MemoryAccess *access,
                            uint32_t access_index);

bool trace_write_process_exit(TraceWriter *writer, uint32_t tid_low32,
                              int exit_status, uint64_t final_insn_count);

#endif
