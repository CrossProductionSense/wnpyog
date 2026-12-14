// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
#ifndef TRACE_AGENT_ANDROID_CONFIG_H
#define TRACE_AGENT_ANDROID_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct {
  pid_t pid;
  uint64_t offset;
  uint64_t snapshot_interval;
  bool have_offset;
  bool self_test;
  bool load_only;
  char module[256];
  char out[512];
  char status[512];
} AndroidInjectConfig;

size_t trace_android_find_module_bases(const char *module, uintptr_t *bases,
                                       char paths[][512], size_t max_bases);
bool trace_android_read_inject_config(const char *path,
                                      AndroidInjectConfig *config);
void trace_android_write_inject_status(const AndroidInjectConfig *config,
                                       const char *status);
void trace_android_apply_config_env(const AndroidInjectConfig *config);

#endif
