// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
#ifndef TRACE_AGENT_HOOK_BACKEND_H
#define TRACE_AGENT_HOOK_BACKEND_H

#include <stdbool.h>

typedef int (*trace_hook_main_fn)(int, char **, char **);

void trace_hook_backend_init(void);
bool trace_hook_backend_install_hook(void *target, void *replacement,
                                     void **original_out);
bool trace_hook_backend_install_main_hook(trace_hook_main_fn target,
                                          trace_hook_main_fn replacement,
                                          trace_hook_main_fn *original_out);

#endif
