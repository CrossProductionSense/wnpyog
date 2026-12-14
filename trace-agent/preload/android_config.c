// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
#define _GNU_SOURCE

#if defined(__ANDROID__)
#include <android/log.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "android_config.h"

#define TRACE_ANDROID_LOG(...) \
  __android_log_print(ANDROID_LOG_INFO, "trace-agent", __VA_ARGS__)

typedef struct {
  uintptr_t start;
  uintptr_t end;
  uintptr_t offset;
  char perms[5];
  char path[512];
} AndroidMapEntry;

static bool parse_u64_text(const char *text, uint64_t *value) {
  if (text == NULL || text[0] == '\0') {
    return false;
  }
  char *end = NULL;
  errno = 0;
  uint64_t parsed = strtoull(text, &end, 0);
  if (errno != 0 || end == text || *end != '\0') {
    return false;
  }
  *value = parsed;
  return true;
}

static bool parse_android_map_line(const char *line, AndroidMapEntry *entry) {
  unsigned long start = 0;
  unsigned long end = 0;
  unsigned long offset = 0;
  char dev[32] = {0};
  unsigned long inode = 0;
  int path_index = 0;
  int matched = sscanf(line, "%lx-%lx %4s %lx %31s %lu %n", &start, &end,
                       entry->perms, &offset, dev, &inode, &path_index);
  if (matched < 6) {
    return false;
  }
  entry->start = (uintptr_t)start;
  entry->end = (uintptr_t)end;
  entry->offset = (uintptr_t)offset;
  entry->path[0] = '\0';
  if (path_index > 0 && line[path_index] != '\0') {
    snprintf(entry->path, sizeof(entry->path), "%s", line + path_index);
    size_t len = strlen(entry->path);
    while (len > 0 &&
           (entry->path[len - 1] == '\n' || entry->path[len - 1] == '\r')) {
      entry->path[--len] = '\0';
    }
  }
  return true;
}

static bool find_android_module_base(const char *module, uintptr_t *base,
                                     char *resolved_path,
                                     size_t resolved_path_size) {
  FILE *file = fopen("/proc/self/maps", "r");
  if (file == NULL) {
    fprintf(stderr, "[trace-agent] failed to open /proc/self/maps: %s\n",
            strerror(errno));
    return false;
  }

  uintptr_t found_base = UINTPTR_MAX;
  bool found = false;
  char matched_path[512] = {0};
  char line[1024];
  while (fgets(line, sizeof(line), file) != NULL) {
    AndroidMapEntry entry;
    if (!parse_android_map_line(line, &entry)) {
      continue;
    }
    if (entry.path[0] == '\0' || strstr(entry.path, module) == NULL) {
      continue;
    }
    if (!found) {
      snprintf(matched_path, sizeof(matched_path), "%s", entry.path);
    } else if (strcmp(matched_path, entry.path) != 0) {
      continue;
    }
    uintptr_t map_base = entry.start - entry.offset;
    if (map_base < found_base) {
      found_base = map_base;
    }
    found = true;
  }

  fclose(file);
  if (!found) {
    return false;
  }
  *base = found_base;
  if (resolved_path != NULL && resolved_path_size > 0) {
    snprintf(resolved_path, resolved_path_size, "%s", matched_path);
  }
  return true;
}

size_t trace_android_find_module_bases(const char *module, uintptr_t *bases,
                                       char paths[][512], size_t max_bases) {
  FILE *file = fopen("/proc/self/maps", "r");
  if (file == NULL) {
    fprintf(stderr, "[trace-agent] failed to open /proc/self/maps: %s\n",
            strerror(errno));
    return 0;
  }

  size_t count = 0;
  char line[1024];
  while (fgets(line, sizeof(line), file) != NULL) {
    AndroidMapEntry entry;
    if (!parse_android_map_line(line, &entry)) {
      continue;
    }
    if (entry.path[0] == '\0' || strstr(entry.path, module) == NULL) {
      continue;
    }
    bool seen = false;
    for (size_t i = 0; i < count; i++) {
      if (strcmp(paths[i], entry.path) == 0) {
        uintptr_t map_base = entry.start - entry.offset;
        if (map_base < bases[i]) {
          bases[i] = map_base;
        }
        seen = true;
        break;
      }
    }
    if (!seen && count < max_bases) {
      bases[count] = entry.start - entry.offset;
      snprintf(paths[count], 512, "%s", entry.path);
      count++;
    }
  }

  fclose(file);
  return count;
}

bool trace_android_read_inject_config(const char *path,
                                      AndroidInjectConfig *config) {
  memset(config, 0, sizeof(*config));
  config->snapshot_interval = 1000;

  FILE *file = fopen(path, "r");
  if (file == NULL) {
    TRACE_ANDROID_LOG("inject config not readable: %s", path);
    return false;
  }

  char line[1024];
  while (fgets(line, sizeof(line), file) != NULL) {
    char *newline = strchr(line, '\n');
    if (newline != NULL) {
      *newline = '\0';
    }
    if (line[0] == '\0' || line[0] == '#') {
      continue;
    }
    char *eq = strchr(line, '=');
    if (eq == NULL) {
      continue;
    }
    *eq = '\0';
    const char *key = line;
    const char *value = eq + 1;
    if (strcmp(key, "pid") == 0) {
      config->pid = (pid_t)atoi(value);
    } else if (strcmp(key, "module") == 0) {
      snprintf(config->module, sizeof(config->module), "%s", value);
    } else if (strcmp(key, "offset") == 0) {
      if (parse_u64_text(value, &config->offset)) {
        config->have_offset = true;
      }
    } else if (strcmp(key, "out") == 0) {
      snprintf(config->out, sizeof(config->out), "%s", value);
    } else if (strcmp(key, "status") == 0) {
      snprintf(config->status, sizeof(config->status), "%s", value);
    } else if (strcmp(key, "snapshot_interval") == 0) {
      (void)parse_u64_text(value, &config->snapshot_interval);
    } else if (strcmp(key, "self_test") == 0) {
      config->self_test = strcmp(value, "1") == 0 || strcmp(value, "true") == 0;
    } else if (strcmp(key, "stage") == 0) {
      config->load_only = strcmp(value, "load") == 0;
    }
  }
  fclose(file);

  if (config->pid != 0 && config->pid != getpid()) {
    TRACE_ANDROID_LOG("inject config pid mismatch path=%s config_pid=%d self=%d",
                      path, config->pid, getpid());
    return false;
  }
  bool ok = config->module[0] != '\0' && config->out[0] != '\0' &&
            config->have_offset;
  TRACE_ANDROID_LOG("inject config path=%s ok=%d module=%s offset=0x%" PRIx64
                    " out=%s",
                    path, ok ? 1 : 0, config->module, config->offset,
                    config->out);
  return ok;
}

void trace_android_write_inject_status(const AndroidInjectConfig *config,
                                       const char *status) {
  if (config == NULL || config->status[0] == '\0') {
    return;
  }
  FILE *file = fopen(config->status, "w");
  if (file == NULL) {
    fprintf(stderr, "[trace-agent] failed to write inject status %s: %s\n",
            config->status, strerror(errno));
    return;
  }
  fprintf(file, "%s\n", status);
  fclose(file);
}

void trace_android_apply_config_env(const AndroidInjectConfig *config) {
  char snapshot[32];
  snprintf(snapshot, sizeof(snapshot), "%" PRIu64, config->snapshot_interval);
  setenv("TRACE_AGENT_OUT", config->out, 1);
  setenv("TRACE_AGENT_SNAPSHOT_INTERVAL", snapshot, 1);
}
#endif
