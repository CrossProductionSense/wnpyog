#include "hook_backend.h"

#include <stdbool.h>
#include <stdio.h>

#if defined(TRACE_AGENT_ENABLE_DOBBY)
#include "dobby.h"
#endif

void trace_hook_backend_init(void) {
  static bool initialized = false;
  if (initialized) {
    return;
  }
  initialized = true;

#if defined(TRACE_AGENT_ENABLE_DOBBY)
  fprintf(stderr, "[trace-agent] hook backend: Dobby enabled\n");
#else
  fprintf(stderr, "[trace-agent] hook backend: builtin\n");
#endif
}

bool trace_hook_backend_install_main_hook(trace_hook_main_fn target,
                                          trace_hook_main_fn replacement,
                                          trace_hook_main_fn *original_out) {
  void *original = NULL;
  bool ok = trace_hook_backend_install_hook((void *)target, (void *)replacement,
                                            &original);
  if (!ok) {
    return false;
  }

  *original_out = (trace_hook_main_fn)original;
  fprintf(stderr, "[trace-agent] DobbyHook main target=%p trampoline=%p\n",
          (void *)target, original);
  return true;
}

bool trace_hook_backend_install_hook(void *target, void *replacement,
                                     void **original_out) {
#if defined(TRACE_AGENT_ENABLE_DOBBY)
  if (target == NULL || replacement == NULL || original_out == NULL) {
    return false;
  }

  void *original = NULL;
  int status = DobbyHook(target, replacement, &original);
  if (status != 0 || original == NULL) {
    fprintf(stderr, "[trace-agent] DobbyHook failed status=%d target=%p\n",
            status, target);
    return false;
  }

  *original_out = original;
  fprintf(stderr, "[trace-agent] DobbyHook target=%p replacement=%p trampoline=%p\n",
          target, replacement, original);
  return true;
#else
  (void)target;
  (void)replacement;
  (void)original_out;
  return false;
#endif
}
