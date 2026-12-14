// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
#define _GNU_SOURCE

#if defined(__ANDROID__)
#include <android/log.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <dlfcn.h>

#include "QBDI.h"
#include "QBDI/Memory.h"

#include "android_config.h"
#include "android_inject.h"
#include "hook_backend.h"
#include "trace_preload_internal.h"

#define QBDIPRELOAD_NO_ERROR 0
#define QBDIPRELOAD_NOT_HANDLED 1
#define QBDIPRELOAD_ERR_STARTUP_FAILED 2

#define TRACE_ANDROID_LOG(...) \
  __android_log_print(ANDROID_LOG_INFO, "trace-agent", __VA_ARGS__)

typedef uint64_t (*trace_hook_target_fn)(uint64_t, uint64_t, uint64_t,
                                         uint64_t, uint64_t, uint64_t,
                                         uint64_t, uint64_t);
typedef void (*android_onexit_fn)(void);
typedef void (*android_libc_init_fn)(void *raw_args, android_onexit_fn onexit,
                                     trace_hook_main_fn main, void *structors);

static trace_hook_main_fn g_android_main = NULL;
static bool g_android_main_is_dobby_trampoline = false;
static trace_hook_target_fn g_android_hook_targets[16];
static size_t g_android_hook_target_count = 0;
static bool g_android_hook_target_active = false;
static bool g_android_configured_hook_mode = false;
static bool g_exit_recorded = false;
static AndroidInjectConfig g_android_active_config;

void trace_android_report_open_failure(void) {
  if (g_android_configured_hook_mode) {
    trace_android_write_inject_status(&g_android_active_config,
                                      "trace_open_failed");
  }
}

static bool is_android_conflict_module(const char *name) {
  if (name == NULL || name[0] == '\0') {
    return false;
  }
  return strstr(name, "linker64") != NULL || strstr(name, "libc.so") != NULL ||
         strstr(name, "libdl.so") != NULL ||
         strstr(name, "libtrace_qbdi.so") != NULL ||
         strstr(name, "libQBDI.so") != NULL;
}

static void remove_android_conflict_modules(VMInstanceRef vm) {
  size_t size = 0;
  qbdi_MemoryMap *modules = qbdi_getCurrentProcessMaps(false, &size);
  if (modules == NULL) {
    return;
  }

  for (size_t i = 0; i < size; i++) {
    if ((modules[i].permission & QBDI_PF_EXEC) &&
        is_android_conflict_module(modules[i].name)) {
      qbdi_removeInstrumentedRange(vm, modules[i].start, modules[i].end);
    }
  }
  qbdi_freeMemoryMapArray(modules, size);
}

static void record_android_exit_once(int status) {
  if (!g_exit_recorded) {
    g_exit_recorded = true;
    qbdipreload_on_exit(status);
  }
}

static int trace_agent_android_main(int argc, char **argv, char **envp) {
  if (g_android_main == NULL) {
    fprintf(stderr, "[trace-agent] Android main hook missing original main\n");
    return QBDIPRELOAD_ERR_STARTUP_FAILED;
  }

  int startup_status = qbdipreload_on_main(argc, argv);
  if (startup_status == QBDIPRELOAD_ERR_STARTUP_FAILED) {
    return startup_status;
  }
  if (g_android_main_is_dobby_trampoline) {
    fprintf(stderr, "[trace-agent] entering QBDI from Dobby main hook\n");
  }

  VMInstanceRef vm = NULL;
  qbdi_initVM(&vm, NULL, NULL, 0);
  if (vm == NULL) {
    fprintf(stderr, "[trace-agent] failed to initialize QBDI VM\n");
    record_android_exit_once(QBDIPRELOAD_ERR_STARTUP_FAILED);
    return QBDIPRELOAD_ERR_STARTUP_FAILED;
  }

  uint8_t *stack = NULL;
  GPRState *gpr_state = qbdi_getGPRState(vm);
  if (gpr_state == NULL ||
      !qbdi_allocateVirtualStack(gpr_state, 8 * 1024 * 1024, &stack)) {
    fprintf(stderr, "[trace-agent] failed to allocate QBDI virtual stack\n");
    qbdi_terminateVM(vm);
    record_android_exit_once(QBDIPRELOAD_ERR_STARTUP_FAILED);
    return QBDIPRELOAD_ERR_STARTUP_FAILED;
  }

  qbdi_instrumentAllExecutableMaps(vm);
  qbdi_removeInstrumentedModuleFromAddr(vm, (rword)&trace_agent_android_main);
  remove_android_conflict_modules(vm);
  trace_preload_configure_vm(vm);

  rword retval = 0;
  const rword args[3] = {
      (rword)argc,
      (rword)argv,
      (rword)envp,
  };
  bool ran = qbdi_callA(vm, &retval, (rword)g_android_main, 3, args);

  qbdi_alignedFree(stack);
  qbdi_terminateVM(vm);

  if (!ran) {
    fprintf(stderr, "[trace-agent] QBDI failed to run Android main\n");
    retval = QBDIPRELOAD_ERR_STARTUP_FAILED;
  }

  record_android_exit_once((int)retval);
  return (int)retval;
}

static uint64_t trace_agent_android_hook_entry(uint64_t arg0, uint64_t arg1,
                                               uint64_t arg2, uint64_t arg3,
                                               uint64_t arg4, uint64_t arg5,
                                               uint64_t arg6, uint64_t arg7) {
  if (g_android_hook_target_count == 0 || g_android_hook_targets[0] == NULL) {
    fprintf(stderr, "[trace-agent] Android hook missing original target\n");
    return QBDIPRELOAD_ERR_STARTUP_FAILED;
  }

  int startup_status = qbdipreload_on_main(0, NULL);
  if (startup_status == QBDIPRELOAD_ERR_STARTUP_FAILED) {
    return startup_status;
  }
  fprintf(stderr, "[trace-agent] entering QBDI from Dobby configured hook\n");
  TRACE_ANDROID_LOG("entering QBDI from Dobby configured hook");

  VMInstanceRef vm = NULL;
  qbdi_initVM(&vm, NULL, NULL, 0);
  if (vm == NULL) {
    fprintf(stderr, "[trace-agent] failed to initialize QBDI VM\n");
    record_android_exit_once(QBDIPRELOAD_ERR_STARTUP_FAILED);
    return QBDIPRELOAD_ERR_STARTUP_FAILED;
  }

  uint8_t *stack = NULL;
  GPRState *gpr_state = qbdi_getGPRState(vm);
  if (gpr_state == NULL ||
      !qbdi_allocateVirtualStack(gpr_state, 8 * 1024 * 1024, &stack)) {
    fprintf(stderr, "[trace-agent] failed to allocate QBDI virtual stack\n");
    qbdi_terminateVM(vm);
    record_android_exit_once(QBDIPRELOAD_ERR_STARTUP_FAILED);
    return QBDIPRELOAD_ERR_STARTUP_FAILED;
  }

  qbdi_instrumentAllExecutableMaps(vm);
  qbdi_removeInstrumentedModuleFromAddr(vm, (rword)&trace_agent_android_hook_entry);
  remove_android_conflict_modules(vm);
  trace_preload_configure_vm(vm);

  rword retval = 0;
  const rword args[8] = {
      (rword)arg0, (rword)arg1, (rword)arg2, (rword)arg3,
      (rword)arg4, (rword)arg5, (rword)arg6, (rword)arg7,
  };
  bool ran = qbdi_callA(vm, &retval, (rword)g_android_hook_targets[0], 8, args);
  trace_preload_flush_writer();

  qbdi_alignedFree(stack);
  qbdi_terminateVM(vm);

  if (!ran) {
    fprintf(stderr, "[trace-agent] QBDI failed to run configured hook target\n");
    return (uint64_t)QBDIPRELOAD_ERR_STARTUP_FAILED;
  }

  return (uint64_t)retval;
}

static void try_install_android_configured_hook_from_path(const char *config_path) {
  AndroidInjectConfig config;
  if (!trace_android_read_inject_config(config_path, &config)) {
    return;
  }

  trace_hook_backend_init();
  trace_android_apply_config_env(&config);
  g_android_configured_hook_mode = true;
  g_android_active_config = config;
  TRACE_ANDROID_LOG("trace-agent injected pid=%d stage=%s module=%s",
                    getpid(), config.load_only ? "load" : "hook",
                    config.module);
  if (config.load_only) {
    trace_android_write_inject_status(&config, "loaded");
    return;
  }

  uintptr_t module_bases[16] = {0};
  char module_paths[16][512] = {{0}};
  size_t module_count =
      trace_android_find_module_bases(config.module, module_bases, module_paths,
                                      16);
  if (module_count == 0) {
    fprintf(stderr, "[trace-agent] configured hook module not found: %s\n",
            config.module);
    TRACE_ANDROID_LOG("configured hook module not found: %s", config.module);
    trace_android_write_inject_status(&config, "module_not_found");
    return;
  }

  g_android_hook_target_count = 0;
  void *self_test_target = NULL;
  for (size_t i = 0; i < module_count; i++) {
    void *target = (void *)(module_bases[i] + (uintptr_t)config.offset);
    fprintf(stderr,
            "[trace-agent] configured hook module=%s base=0x%" PRIxPTR
            " offset=0x%" PRIx64 " target=%p\n",
            module_paths[i], module_bases[i], config.offset, target);
    TRACE_ANDROID_LOG("configured hook module=%s base=0x%" PRIxPTR
                      " offset=0x%" PRIx64 " target=%p",
                      module_paths[i], module_bases[i], config.offset, target);

    void *original = NULL;
    if (!trace_hook_backend_install_hook(target,
                                         (void *)trace_agent_android_hook_entry,
                                         &original)) {
      fprintf(stderr,
              "[trace-agent] failed to install configured hook target=%p\n",
              target);
      TRACE_ANDROID_LOG("failed to install configured hook target=%p", target);
      continue;
    }

    if (g_android_hook_target_count < 16) {
      g_android_hook_targets[g_android_hook_target_count++] =
          (trace_hook_target_fn)original;
      if (self_test_target == NULL) {
        self_test_target = target;
      }
    }
    fprintf(stderr,
            "[trace-agent] DobbyHook configured target=%p trampoline=%p\n",
            target, original);
    TRACE_ANDROID_LOG("DobbyHook configured target=%p trampoline=%p", target,
                      original);
  }

  if (g_android_hook_target_count == 0) {
    trace_android_write_inject_status(&config, "hook_failed");
    return;
  }

  g_android_hook_target_active = true;
  trace_android_write_inject_status(&config, "ok");
  if (config.self_test && self_test_target != NULL) {
    TRACE_ANDROID_LOG("configured hook self-test call target=%p",
                      self_test_target);
    ((trace_hook_target_fn)self_test_target)(0, 0, 0, 0, 0, 0, 0, 0);
  }
}

QBDI_FORCE_EXPORT int trace_agent_apply_inject_config(const char *config_path) {
  if (config_path == NULL || config_path[0] == '\0') {
    return QBDIPRELOAD_ERR_STARTUP_FAILED;
  }
  try_install_android_configured_hook_from_path(config_path);
  return g_android_hook_target_active ? QBDIPRELOAD_NO_ERROR
                                      : QBDIPRELOAD_ERR_STARTUP_FAILED;
}

static void try_install_android_configured_hook(void) {
  const char *config_path = getenv("TRACE_AGENT_INJECT_CONFIG");
  if (config_path == NULL || config_path[0] == '\0') {
    config_path = "/data/local/tmp/trace-agent/inject.conf";
  }
  try_install_android_configured_hook_from_path(config_path);
  if (!g_android_hook_target_active) {
    FILE *cmdline = fopen("/proc/self/cmdline", "r");
    char process_name[256] = {0};
    if (cmdline != NULL) {
      size_t n = fread(process_name, 1, sizeof(process_name) - 1, cmdline);
      fclose(cmdline);
      if (n > 0 && strchr(process_name, '/') == NULL) {
        char app_config_path[512];
        snprintf(app_config_path, sizeof(app_config_path),
                 "/data/data/%s/files/trace-agent/inject.conf", process_name);
        try_install_android_configured_hook_from_path(app_config_path);
        if (!g_android_hook_target_active) {
          snprintf(app_config_path, sizeof(app_config_path),
                   "/data/user/0/%s/files/trace-agent/inject.conf",
                   process_name);
          try_install_android_configured_hook_from_path(app_config_path);
        }
      }
    }
  }
}

static void trace_agent_android_atexit(void) {
  record_android_exit_once(0);
}

static void *trace_agent_android_config_thread(void *arg) {
  (void)arg;
  TRACE_ANDROID_LOG("config hook thread started");
  usleep(200000);
  try_install_android_configured_hook();
  return NULL;
}

__attribute__((constructor)) static void trace_agent_android_constructor(void) {
  atexit(trace_agent_android_atexit);
  pthread_t thread;
  int rc = pthread_create(&thread, NULL, trace_agent_android_config_thread, NULL);
  if (rc == 0) {
    pthread_detach(thread);
    TRACE_ANDROID_LOG("config hook thread created");
  } else {
    TRACE_ANDROID_LOG("failed to start config hook thread: %d", rc);
  }
}

QBDI_FORCE_EXPORT void __libc_init(void *raw_args, android_onexit_fn onexit,
                                   trace_hook_main_fn main, void *structors) {
  android_libc_init_fn real_libc_init =
      (android_libc_init_fn)dlsym(RTLD_NEXT, "__libc_init");
  if (real_libc_init == NULL) {
    fprintf(stderr, "[trace-agent] failed to resolve real __libc_init\n");
    _exit(QBDIPRELOAD_ERR_STARTUP_FAILED);
  }

  trace_hook_backend_init();
  qbdipreload_on_start((void *)main);

  if (g_android_hook_target_active) {
    g_android_main = NULL;
    g_android_main_is_dobby_trampoline = false;
    real_libc_init(raw_args, onexit, main, structors);
    __builtin_unreachable();
  }

  trace_hook_main_fn original_main = NULL;
  if (trace_hook_backend_install_main_hook(main, trace_agent_android_main,
                                           &original_main)) {
    g_android_main = original_main;
    g_android_main_is_dobby_trampoline = true;
    real_libc_init(raw_args, onexit, main, structors);
  } else {
    g_android_main = main;
    g_android_main_is_dobby_trampoline = false;
    real_libc_init(raw_args, onexit, trace_agent_android_main, structors);
  }
  __builtin_unreachable();
}

QBDI_FORCE_EXPORT void exit(int status) {
  record_android_exit_once(status);
  void (*real_exit)(int) = (void (*)(int))dlsym(RTLD_NEXT, "exit");
  if (real_exit != NULL) {
    real_exit(status);
  }
  _exit(status);
}

QBDI_FORCE_EXPORT void _exit(int status) {
  record_android_exit_once(status);
  void (*real_exit)(int) = (void (*)(int))dlsym(RTLD_NEXT, "_exit");
  if (real_exit != NULL) {
    real_exit(status);
  }
  __builtin_unreachable();
}
#endif
