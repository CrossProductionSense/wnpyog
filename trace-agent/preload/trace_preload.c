#define _GNU_SOURCE

#include <inttypes.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#elif defined(__linux__)
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <sys/syscall.h>
#include <unistd.h>
#else
#error "trace-agent preload only supports macOS, Linux, and Android"
#endif

#if !defined(__ANDROID__)
#include "QBDIPreload.h"
#else
#include "QBDI.h"
#include "QBDI/Memory.h"

#define QBDIPRELOAD_NO_ERROR 0
#define QBDIPRELOAD_NOT_HANDLED 1
#define QBDIPRELOAD_ERR_STARTUP_FAILED 2
#endif

#include "hook_backend.h"
#include "trace_preload_internal.h"
#include "trace_writer.h"
#if defined(__ANDROID__)
#include "android_inject.h"
#endif

#if !defined(__ANDROID__)
QBDIPRELOAD_INIT;
#endif

static uint64_t g_instruction_count = 0;
static uint64_t g_snapshot_interval = 1000;
static TraceWriter g_writer;
static bool g_writer_open = false;
static pthread_mutex_t g_writer_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_key_t g_thread_gpr_key;
static pthread_once_t g_thread_gpr_key_once = PTHREAD_ONCE_INIT;
static bool g_have_pre_gpr = false;
static bool g_wrote_initial_snapshot = false;
static GPRState g_pre_gpr;

static uint32_t current_tid_low32(void) {
#if defined(__APPLE__)
  uint64_t tid = 0;
  if (pthread_threadid_np(NULL, &tid) != 0) {
    return 0;
  }
  return (uint32_t)(tid & 0xffffffffu);
#elif defined(__linux__)
  return (uint32_t)((uint64_t)syscall(SYS_gettid) & 0xffffffffu);
#endif
}

typedef struct {
  bool have_pre_gpr;
  GPRState pre_gpr;
} ThreadTraceState;

static void free_thread_trace_state(void *state) {
  free(state);
}

static void create_thread_trace_key(void) {
  (void)pthread_key_create(&g_thread_gpr_key, free_thread_trace_state);
}

static ThreadTraceState *get_thread_trace_state(void) {
  pthread_once(&g_thread_gpr_key_once, create_thread_trace_key);
  ThreadTraceState *state = (ThreadTraceState *)pthread_getspecific(g_thread_gpr_key);
  if (state == NULL) {
    state = (ThreadTraceState *)calloc(1, sizeof(*state));
    if (state != NULL) {
      (void)pthread_setspecific(g_thread_gpr_key, state);
    }
  }
  return state;
}

static uint64_t parse_u64_env(const char *name, uint64_t default_value) {
  const char *value = getenv(name);
  if (value == NULL || value[0] == '\0') {
    return default_value;
  }

  char *end = NULL;
  uint64_t parsed = strtoull(value, &end, 10);
  if (end == value) {
    return default_value;
  }

  return parsed;
}

static const char *trace_output_path(void) {
  const char *path = getenv("TRACE_AGENT_OUT");
  if (path == NULL || path[0] == '\0') {
    return "trace-agent.tracebin";
  }
  return path;
}

#if defined(__APPLE__)
static bool module_range_from_header(const struct mach_header *header,
                                     intptr_t slide, uint64_t *base,
                                     uint64_t *size) {
  if (header == NULL || header->magic != MH_MAGIC_64) {
    return false;
  }

  const struct mach_header_64 *header64 = (const struct mach_header_64 *)header;
  const uint8_t *cursor = (const uint8_t *)(header64 + 1);
  uint64_t min_vmaddr = UINT64_MAX;
  uint64_t max_vmaddr = 0;

  for (uint32_t i = 0; i < header64->ncmds; i++) {
    const struct load_command *cmd = (const struct load_command *)cursor;
    if (cmd->cmd == LC_SEGMENT_64 &&
        cmd->cmdsize >= sizeof(struct segment_command_64)) {
      const struct segment_command_64 *segment =
          (const struct segment_command_64 *)cmd;
      if (segment->vmsize != 0 && strcmp(segment->segname, "__PAGEZERO") != 0) {
        uint64_t start = segment->vmaddr;
        uint64_t end = start + segment->vmsize;
        if (end < start) {
          end = UINT64_MAX;
        }
        if (start < min_vmaddr) {
          min_vmaddr = start;
        }
        if (end > max_vmaddr) {
          max_vmaddr = end;
        }
      }
    }
    cursor += cmd->cmdsize;
  }

  if (min_vmaddr == UINT64_MAX || max_vmaddr <= min_vmaddr) {
    *base = (uint64_t)(uintptr_t)header;
    *size = 0;
    return true;
  }

  *base = (uint64_t)((int64_t)min_vmaddr + (int64_t)slide);
  *size = max_vmaddr - min_vmaddr;
  return true;
}
#endif

#if defined(__linux__)
struct ModuleWriteContext {
  uint32_t tid;
  uint32_t module_id;
};

static int write_linux_module_record(struct dl_phdr_info *info, size_t size,
                                     void *data) {
  (void)size;
  struct ModuleWriteContext *context = (struct ModuleWriteContext *)data;
  uint64_t min_addr = UINT64_MAX;
  uint64_t max_addr = 0;

  for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
    const ElfW(Phdr) *header = &info->dlpi_phdr[i];
    if (header->p_type != PT_LOAD || header->p_memsz == 0) {
      continue;
    }

    uint64_t start = (uint64_t)(info->dlpi_addr + header->p_vaddr);
    uint64_t end = start + header->p_memsz;
    if (end < start) {
      end = UINT64_MAX;
    }
    if (start < min_addr) {
      min_addr = start;
    }
    if (end > max_addr) {
      max_addr = end;
    }
  }

  if (min_addr != UINT64_MAX && max_addr > min_addr && g_writer_open) {
    const char *path = info->dlpi_name != NULL && info->dlpi_name[0] != '\0'
                           ? info->dlpi_name
                           : "<main>";
    trace_write_module(&g_writer, context->tid, context->module_id, min_addr,
                       max_addr - min_addr, path);
  }

  context->module_id++;
  return 0;
}
#endif

static void write_module_records(void) {
#if defined(__APPLE__)
  uint32_t image_count = _dyld_image_count();
  if (image_count == 0) {
    return;
  }

  uint32_t tid = current_tid_low32();
  uint32_t module_id = 1;
  for (uint32_t i = 0; i < image_count; i++) {
    const struct mach_header *header = _dyld_get_image_header(i);
    intptr_t slide = _dyld_get_image_vmaddr_slide(i);
    const char *path = _dyld_get_image_name(i);
    uint64_t base = 0;
    uint64_t size = 0;

    if (!module_range_from_header(header, slide, &base, &size)) {
      continue;
    }

    if (g_writer_open) {
      trace_write_module(&g_writer, tid, module_id, base, size, path);
    }
    module_id++;
  }
#elif defined(__linux__)
  struct ModuleWriteContext context = {
      .tid = current_tid_low32(),
      .module_id = 1,
  };
  dl_iterate_phdr(write_linux_module_record, &context);
#endif
}

static uint8_t reg_class_for_id(uint16_t reg_id) {
#if defined(QBDI_ARCH_AARCH64)
  return reg_id <= TRACE_A64_REG_SP ? TRACE_REG_CLASS_GPR : TRACE_REG_CLASS_SYS;
#elif defined(QBDI_ARCH_X86_64)
  return reg_id <= TRACE_X64_REG_RIP ? TRACE_REG_CLASS_GPR : TRACE_REG_CLASS_SYS;
#endif
}

static uint16_t trace_gpr_count(void) {
#if defined(QBDI_ARCH_AARCH64)
  return 34;
#elif defined(QBDI_ARCH_X86_64)
  return 20;
#endif
}

static uint16_t collect_gpr_deltas(const GPRState *before,
                                   const GPRState *after,
                                   TraceRegValue *deltas,
                                   uint16_t max_deltas) {
  uint16_t count = 0;

  for (uint16_t i = 0; i < trace_gpr_count() && count < max_deltas; i++) {
    rword before_value = QBDI_GPR_GET(before, i);
    rword after_value = QBDI_GPR_GET(after, i);
    if (before_value != after_value) {
      trace_reg_value_set_u64(&deltas[count], i, reg_class_for_id(i),
                              after_value);
      count++;
    }
  }

  return count;
}

static void copy_instruction_encoding(const InstAnalysis *analysis,
                                      uint8_t *encoding,
                                      uint8_t *encoding_size) {
  memset(encoding, 0, TRACE_INST_ENCODING_SIZE);
  *encoding_size = 0;

  if (analysis == NULL || analysis->address == 0 || analysis->instSize == 0) {
    return;
  }

  uint32_t copy_size = analysis->instSize;
  if (copy_size > TRACE_INST_ENCODING_SIZE) {
    copy_size = TRACE_INST_ENCODING_SIZE;
  }
  memcpy(encoding, (const void *)analysis->address, copy_size);
  *encoding_size = (uint8_t)copy_size;
}

static void count_memory_accesses(const MemoryAccess *accesses,
                                  size_t access_count, uint32_t *read_count,
                                  uint32_t *write_count) {
  *read_count = 0;
  *write_count = 0;

  for (size_t i = 0; i < access_count; i++) {
    if (accesses[i].type & QBDI_MEMORY_READ) {
      (*read_count)++;
    }
    if (accesses[i].type & QBDI_MEMORY_WRITE) {
      (*write_count)++;
    }
  }
}

static void write_memory_access_records(const MemoryAccess *accesses,
                                        size_t access_count, uint32_t tid,
                                        uint64_t insn_seq) {
  for (size_t i = 0; i < access_count; i++) {
    if (accesses[i].type & QBDI_MEMORY_READ) {
      trace_write_mem_access(&g_writer, TRACE_RECORD_MEM_READ, tid, insn_seq,
                             &accesses[i], (uint32_t)i);
    }
    if (accesses[i].type & QBDI_MEMORY_WRITE) {
      trace_write_mem_access(&g_writer, TRACE_RECORD_MEM_WRITE, tid, insn_seq,
                             &accesses[i], (uint32_t)i);
    }
  }
}

static VMAction on_pre_instruction(VMInstanceRef vm, GPRState *gprState,
                                   FPRState *fprState, void *data) {
  (void)vm;
  (void)data;

  ThreadTraceState *thread_state = get_thread_trace_state();
  if (thread_state != NULL) {
    thread_state->pre_gpr = *gprState;
    thread_state->have_pre_gpr = true;
  } else {
    g_pre_gpr = *gprState;
    g_have_pre_gpr = true;
  }

  pthread_mutex_lock(&g_writer_mutex);
  if (g_writer_open && !g_wrote_initial_snapshot) {
    trace_write_full_snapshot(&g_writer, current_tid_low32(), 0, gprState,
                              fprState);
    g_wrote_initial_snapshot = true;
  }
  pthread_mutex_unlock(&g_writer_mutex);

  return QBDI_CONTINUE;
}

static VMAction on_post_instruction(VMInstanceRef vm, GPRState *gprState,
                                    FPRState *fprState, void *data) {
  (void)fprState;
  (void)data;

  const InstAnalysis *analysis =
      qbdi_getInstAnalysis(vm, QBDI_ANALYSIS_INSTRUCTION);
  uint64_t insn_seq = 0;

  uint32_t tid = current_tid_low32();
  uint8_t inst_encoding[TRACE_INST_ENCODING_SIZE];
  uint8_t inst_encoding_size = 0;
  uint8_t inst_size = 0;
  uint32_t insn_flags = 0;
  uint64_t pc = 0;
  TraceRegValue deltas[34];
  uint16_t delta_count = 0;
  size_t memory_access_count = 0;
  MemoryAccess *memory_accesses =
      qbdi_getInstMemoryAccess(vm, &memory_access_count);
  uint32_t mem_read_count = 0;
  uint32_t mem_write_count = 0;

  if (analysis != NULL) {
    pc = analysis->address;
    inst_size = analysis->instSize > 255 ? 255 : (uint8_t)analysis->instSize;
    if (analysis->isBranch) {
      insn_flags |= TRACE_INSN_FLAG_BRANCH;
    }
    if (analysis->isCall) {
      insn_flags |= TRACE_INSN_FLAG_CALL;
    }
    if (analysis->isReturn) {
      insn_flags |= TRACE_INSN_FLAG_RETURN;
    }
    if (analysis->condition != QBDI_CONDITION_NONE &&
        analysis->condition != QBDI_CONDITION_ALWAYS) {
      insn_flags |= TRACE_INSN_FLAG_CONDITIONAL;
    }
    if (analysis->mayLoad) {
      insn_flags |= TRACE_INSN_FLAG_MAY_LOAD;
    }
    if (analysis->mayStore) {
      insn_flags |= TRACE_INSN_FLAG_MAY_STORE;
    }
  }
  copy_instruction_encoding(analysis, inst_encoding, &inst_encoding_size);
  if (inst_size != 0 && inst_encoding_size == inst_size) {
    insn_flags |= TRACE_INSN_FLAG_ENCODING_COMPLETE;
  }

  ThreadTraceState *thread_state = get_thread_trace_state();
  if (thread_state != NULL && thread_state->have_pre_gpr) {
    delta_count = collect_gpr_deltas(&thread_state->pre_gpr, gprState, deltas,
                                     trace_gpr_count());
  } else if (g_have_pre_gpr) {
    delta_count = collect_gpr_deltas(&g_pre_gpr, gprState, deltas,
                                     trace_gpr_count());
  }

  if (memory_accesses != NULL && memory_access_count > 0) {
    count_memory_accesses(memory_accesses, memory_access_count, &mem_read_count,
                          &mem_write_count);
  }

  pthread_mutex_lock(&g_writer_mutex);
  insn_seq = ++g_instruction_count;
  if (g_writer_open) {
    trace_write_insn_exec(&g_writer, tid, insn_seq, pc, inst_size,
                          inst_encoding, inst_encoding_size, insn_flags,
                          mem_read_count, mem_write_count, deltas, delta_count);
    if (memory_accesses != NULL && memory_access_count > 0) {
      write_memory_access_records(memory_accesses, memory_access_count, tid,
                                  insn_seq);
    }
    if (g_snapshot_interval != 0 &&
        (insn_seq % g_snapshot_interval) == 0) {
      trace_write_full_snapshot(&g_writer, tid, insn_seq, gprState,
                                fprState);
    }
  }
  pthread_mutex_unlock(&g_writer_mutex);

  free(memory_accesses);
  return QBDI_CONTINUE;
}

void trace_preload_configure_vm(VMInstanceRef vm) {
  if (!qbdi_recordMemoryAccess(vm, QBDI_MEMORY_READ_WRITE)) {
    fprintf(stderr, "[trace-agent] failed to enable QBDI memory recording\n");
  }
  qbdi_addCodeCB(vm, QBDI_PREINST, on_pre_instruction, NULL, 0);
  qbdi_addCodeCB(vm, QBDI_POSTINST, on_post_instruction, NULL, 0);
}

void trace_preload_flush_writer(void) {
  pthread_mutex_lock(&g_writer_mutex);
  if (g_writer_open && g_writer.file != NULL) {
    fflush(g_writer.file);
  }
  pthread_mutex_unlock(&g_writer_mutex);
}

int qbdipreload_on_start(void *main) {
  fprintf(stderr, "[trace-agent] preload start entry=%p\n", main);
  return QBDIPRELOAD_NOT_HANDLED;
}

int qbdipreload_on_premain(void *gprCtx, void *fpuCtx) {
  (void)gprCtx;
  (void)fpuCtx;
  return QBDIPRELOAD_NOT_HANDLED;
}

int qbdipreload_on_main(int argc, char **argv) {
  g_snapshot_interval = parse_u64_env("TRACE_AGENT_SNAPSHOT_INTERVAL", 1000);
  trace_hook_backend_init();

  pthread_mutex_lock(&g_writer_mutex);
  if (g_writer_open) {
    pthread_mutex_unlock(&g_writer_mutex);
    return QBDIPRELOAD_NOT_HANDLED;
  }

  const char *out_path = trace_output_path();
  if (!trace_writer_open(&g_writer, out_path, g_snapshot_interval)) {
    fprintf(stderr, "[trace-agent] failed to open trace output: %s\n",
            out_path);
#if defined(__ANDROID__)
    trace_android_report_open_failure();
#endif
    pthread_mutex_unlock(&g_writer_mutex);
    return QBDIPRELOAD_ERR_STARTUP_FAILED;
  }
  g_writer_open = true;
  write_module_records();
  pthread_mutex_unlock(&g_writer_mutex);

  fprintf(stderr,
          "[trace-agent] target argc=%d argv0=%s out=%s snapshot_interval=%" PRIu64
          "\n",
          argc, argc > 0 && argv != NULL ? argv[0] : "<unknown>", out_path,
          g_snapshot_interval);
  return QBDIPRELOAD_NOT_HANDLED;
}

int qbdipreload_on_run(VMInstanceRef vm, rword start, rword stop) {
  fprintf(stderr, "[trace-agent] qbdi run start=0x%" PRIRWORD
                  " stop=0x%" PRIRWORD "\n",
          start, stop);
  trace_preload_configure_vm(vm);
  qbdi_run(vm, start, stop);
  fprintf(stderr, "[trace-agent] qbdi run done instructions=%" PRIu64 "\n",
          g_instruction_count);
  return QBDIPRELOAD_NO_ERROR;
}


int qbdipreload_on_exit(int status) {
  pthread_mutex_lock(&g_writer_mutex);
  if (g_writer_open) {
    trace_write_process_exit(&g_writer, current_tid_low32(), status,
                             g_instruction_count);
    if (!trace_writer_close(&g_writer)) {
      fprintf(stderr, "[trace-agent] failed to finalize trace output\n");
    }
    g_writer_open = false;
  }
  pthread_mutex_unlock(&g_writer_mutex);
  fprintf(stderr, "[trace-agent] target exit status=%d instructions=%" PRIu64
                  "\n",
          status, g_instruction_count);
  return QBDIPRELOAD_NO_ERROR;
}
