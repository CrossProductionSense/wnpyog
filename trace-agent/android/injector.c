// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
#include <dlfcn.h>
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <asm/ptrace.h>
#include <elf.h>
#include <linux/elf.h>
#endif

typedef struct {
  uintptr_t start;
  uintptr_t end;
  uintptr_t offset;
  char perms[5];
  char path[512];
} MapEntry;

typedef struct {
  pid_t tids[512];
  size_t count;
} ThreadList;

static int usage(const char *argv0) {
  fprintf(stderr,
          "Usage: %s (--pid PID | --process NAME) --agent LIB --out TRACE --module NAME "
          "--offset HEX [--config PATH] [--status PATH] "
          "[--snapshot-interval N] [--stage load|hook] [--self-test]\n",
          argv0);
  return 2;
}

static bool parse_u64(const char *text, uint64_t *value) {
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

static bool parse_map_line(const char *line, MapEntry *entry) {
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

static bool find_remote_module_base(pid_t pid, const char *module,
                                    uintptr_t *base, uintptr_t *end) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%d/maps", pid);
  FILE *file = fopen(path, "r");
  if (file == NULL) {
    perror("open target maps");
    return false;
  }

  uintptr_t found_base = UINTPTR_MAX;
  uintptr_t found_end = 0;
  bool found = false;
  char matched_path[512] = {0};
  char line[1024];
  while (fgets(line, sizeof(line), file) != NULL) {
    MapEntry entry;
    if (!parse_map_line(line, &entry)) {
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
    if (entry.end > found_end) {
      found_end = entry.end;
    }
    found = true;
  }

  fclose(file);
  if (!found) {
    return false;
  }
  *base = found_base;
  if (end != NULL) {
    *end = found_end;
  }
  return true;
}

static bool process_name_matches(pid_t pid, const char *name) {
  char path[64];
  char comm[256] = {0};
  snprintf(path, sizeof(path), "/proc/%d/comm", pid);
  FILE *file = fopen(path, "r");
  if (file != NULL) {
    if (fgets(comm, sizeof(comm), file) != NULL) {
      size_t len = strlen(comm);
      while (len > 0 && (comm[len - 1] == '\n' || comm[len - 1] == '\r')) {
        comm[--len] = '\0';
      }
    }
    fclose(file);
  }
  if (comm[0] != '\0' && strcmp(comm, name) == 0) {
    return true;
  }

  snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
  file = fopen(path, "r");
  if (file == NULL) {
    return false;
  }
  char cmdline[1024] = {0};
  size_t n = fread(cmdline, 1, sizeof(cmdline) - 1, file);
  fclose(file);
  if (n == 0) {
    return false;
  }
  return strstr(cmdline, name) != NULL;
}

static bool find_pid_by_process_name(const char *name, pid_t *pid_out) {
  DIR *dir = opendir("/proc");
  if (dir == NULL) {
    perror("open /proc");
    return false;
  }

  pid_t found = -1;
  int matches = 0;
  struct dirent *entry = NULL;
  while ((entry = readdir(dir)) != NULL) {
    char *end = NULL;
    long pid = strtol(entry->d_name, &end, 10);
    if (end == entry->d_name || *end != '\0' || pid <= 0) {
      continue;
    }
    if (process_name_matches((pid_t)pid, name)) {
      found = (pid_t)pid;
      matches++;
    }
  }
  closedir(dir);

  if (matches == 1) {
    *pid_out = found;
    return true;
  }
  if (matches == 0) {
    fprintf(stderr, "process not found: %s\n", name);
  } else {
    fprintf(stderr, "multiple processes match %s; use --pid\n", name);
  }
  return false;
}

static void detach_threads(const ThreadList *threads, pid_t except_tid) {
  for (size_t i = 0; i < threads->count; i++) {
    if (threads->tids[i] == except_tid) {
      continue;
    }
    (void)ptrace(PTRACE_DETACH, threads->tids[i], NULL, NULL);
  }
}

static bool attach_threads(pid_t pid, ThreadList *threads) {
  memset(threads, 0, sizeof(*threads));

  char task_dir[64];
  snprintf(task_dir, sizeof(task_dir), "/proc/%d/task", pid);
  DIR *dir = opendir(task_dir);
  if (dir == NULL) {
    perror("open target task dir");
    return false;
  }

  struct dirent *entry = NULL;
  while ((entry = readdir(dir)) != NULL) {
    if (threads->count >= sizeof(threads->tids) / sizeof(threads->tids[0])) {
      break;
    }
    char *end = NULL;
    long tid = strtol(entry->d_name, &end, 10);
    if (end == entry->d_name || *end != '\0' || tid <= 0) {
      continue;
    }
    threads->tids[threads->count++] = (pid_t)tid;
  }
  closedir(dir);

  if (threads->count == 0) {
    fprintf(stderr, "no target threads found for pid %d\n", pid);
    return false;
  }

  for (size_t i = 0; i < threads->count; i++) {
    pid_t tid = threads->tids[i];
    if (ptrace(PTRACE_ATTACH, tid, NULL, NULL) != 0) {
      perror("PTRACE_ATTACH");
      detach_threads(threads, -1);
      return false;
    }
    int wait_status = 0;
    if (waitpid(tid, &wait_status, __WALL) < 0 || !WIFSTOPPED(wait_status)) {
      perror("wait attach");
      detach_threads(threads, -1);
      return false;
    }
  }
  return true;
}

static bool find_local_module_base(const char *module, uintptr_t *base) {
  FILE *file = fopen("/proc/self/maps", "r");
  if (file == NULL) {
    perror("open self maps");
    return false;
  }

  char line[1024];
  while (fgets(line, sizeof(line), file) != NULL) {
    MapEntry entry;
    if (!parse_map_line(line, &entry)) {
      continue;
    }
    if (entry.path[0] == '\0' || strstr(entry.path, module) == NULL) {
      continue;
    }
    if (entry.offset == 0 && strchr(entry.perms, 'r') != NULL) {
      *base = entry.start;
      fclose(file);
      return true;
    }
  }

  fclose(file);
  return false;
}

static bool find_remote_export(pid_t pid, const char *module,
                               const char *export_name,
                               uintptr_t *remote_addr) {
  dlerror();
  void *local = dlsym(RTLD_DEFAULT, export_name);
  if (local == NULL) {
    local = dlsym(RTLD_NEXT, export_name);
  }
  if (local == NULL) {
    fprintf(stderr, "failed to resolve local export %s: %s\n", export_name,
            dlerror());
    return false;
  }

  uintptr_t local_base = 0;
  uintptr_t remote_base = 0;
  if (!find_local_module_base(module, &local_base) ||
      !find_remote_module_base(pid, module, &remote_base, NULL)) {
    fprintf(stderr, "failed to resolve module base for %s\n", module);
    return false;
  }

  *remote_addr = remote_base + ((uintptr_t)local - local_base);
  return true;
}

static bool write_config(const char *path, pid_t pid, const char *module,
                         const char *out, const char *status,
                         uint64_t offset, bool have_offset,
                         uint64_t snapshot_interval) {
  FILE *file = fopen(path, "w");
  if (file == NULL) {
    perror("open config");
    return false;
  }

  fprintf(file, "pid=%d\n", pid);
  fprintf(file, "module=%s\n", module);
  if (have_offset) {
    fprintf(file, "offset=0x%" PRIx64 "\n", offset);
  }
  fprintf(file, "out=%s\n", out);
  fprintf(file, "status=%s\n", status);
  fprintf(file, "snapshot_interval=%" PRIu64 "\n", snapshot_interval);
  fclose(file);
  return true;
}

static void dirname_of(const char *path, char *out, size_t out_size) {
  snprintf(out, out_size, "%s", path);
  char *slash = strrchr(out, '/');
  if (slash == NULL) {
    snprintf(out, out_size, ".");
  } else if (slash == out) {
    slash[1] = '\0';
  } else {
    *slash = '\0';
  }
}

#if defined(__aarch64__)
static bool ptrace_read(pid_t pid, uintptr_t remote, void *buf, size_t size) {
  uint8_t *out = (uint8_t *)buf;
  size_t done = 0;
  while (done < size) {
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(remote + done), NULL);
    if (word == -1 && errno != 0) {
      return false;
    }
    size_t chunk = sizeof(word);
    if (chunk > size - done) {
      chunk = size - done;
    }
    memcpy(out + done, &word, chunk);
    done += chunk;
  }
  return true;
}

static bool ptrace_write(pid_t pid, uintptr_t remote, const void *buf,
                         size_t size) {
  const uint8_t *in = (const uint8_t *)buf;
  size_t done = 0;
  while (done < size) {
    long word = 0;
    size_t chunk = sizeof(word);
    if (chunk > size - done) {
      chunk = size - done;
      errno = 0;
      word = ptrace(PTRACE_PEEKDATA, pid, (void *)(remote + done), NULL);
      if (word == -1 && errno != 0) {
        return false;
      }
    }
    memcpy(&word, in + done, chunk);
    if (ptrace(PTRACE_POKEDATA, pid, (void *)(remote + done), (void *)word) !=
        0) {
      return false;
    }
    done += chunk;
  }
  return true;
}

static bool remote_call(pid_t pid, uintptr_t function, uint64_t arg0,
                        uint64_t arg1, uint64_t arg2, uint64_t arg3,
                        uint64_t arg4, uint64_t arg5, uint64_t *retval) {
  struct user_pt_regs regs;
  struct iovec iov = {.iov_base = &regs, .iov_len = sizeof(regs)};
  if (ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) != 0) {
    perror("PTRACE_GETREGSET");
    return false;
  }

  struct user_pt_regs saved = regs;
  uint32_t saved_code = 0;
  if (!ptrace_read(pid, regs.pc, &saved_code, sizeof(saved_code))) {
    perror("read remote pc");
    return false;
  }

  uint32_t brk = 0xd4200000; // brk #0
  if (!ptrace_write(pid, regs.pc, &brk, sizeof(brk))) {
    perror("write remote brk");
    return false;
  }

  regs.regs[0] = arg0;
  regs.regs[1] = arg1;
  regs.regs[2] = arg2;
  regs.regs[3] = arg3;
  regs.regs[4] = arg4;
  regs.regs[5] = arg5;
  regs.regs[30] = saved.pc;
  regs.pc = function;
  if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &iov) != 0) {
    perror("PTRACE_SETREGSET");
    (void)ptrace_write(pid, saved.pc, &saved_code, sizeof(saved_code));
    return false;
  }

  if (ptrace(PTRACE_CONT, pid, NULL, NULL) != 0) {
    perror("PTRACE_CONT");
    (void)ptrace_write(pid, saved.pc, &saved_code, sizeof(saved_code));
    return false;
  }

  int status = 0;
  if (waitpid(pid, &status, 0) < 0) {
    perror("wait remote call");
    return false;
  }
  if (!WIFSTOPPED(status)) {
    fprintf(stderr, "target did not stop after remote call: status=%d\n",
            status);
    (void)ptrace_write(pid, saved.pc, &saved_code, sizeof(saved_code));
    return false;
  }
  if (WSTOPSIG(status) != SIGTRAP) {
    fprintf(stderr, "target stopped with signal %d during remote call\n",
            WSTOPSIG(status));
    (void)ptrace_write(pid, saved.pc, &saved_code, sizeof(saved_code));
    return false;
  }

  iov.iov_base = &regs;
  iov.iov_len = sizeof(regs);
  if (ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) != 0) {
    perror("PTRACE_GETREGSET after call");
    (void)ptrace_write(pid, saved.pc, &saved_code, sizeof(saved_code));
    return false;
  }
  if (retval != NULL) {
    *retval = regs.regs[0];
  }

  (void)ptrace_write(pid, saved.pc, &saved_code, sizeof(saved_code));
  iov.iov_base = &saved;
  iov.iov_len = sizeof(saved);
  if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &iov) != 0) {
    perror("restore regs");
    return false;
  }
  return true;
}

static bool call_remote_dlopen(pid_t pid, uintptr_t remote_dlopen_addr,
                               uintptr_t remote_path_addr, const char *path,
                               uint64_t *handle) {
  if (!ptrace_write(pid, remote_path_addr, path, strlen(path) + 1)) {
    perror("write remote dlopen path");
    return false;
  }
  if (!remote_call(pid, remote_dlopen_addr, remote_path_addr,
                   RTLD_NOW | RTLD_GLOBAL, 0, 0, 0, 0, handle)) {
    return false;
  }
  if (handle != NULL && *handle == 0) {
    fprintf(stderr, "remote dlopen returned null for %s\n", path);
    return false;
  }
  return true;
}
#endif

int main(int argc, char **argv) {
  pid_t pid = -1;
  const char *process_name = NULL;
  const char *agent = NULL;
  const char *module = NULL;
  const char *out = NULL;
  const char *status_path = NULL;
  const char *config = "/data/local/tmp/trace-agent/inject.conf";
  uint64_t offset = 0;
  uint64_t snapshot_interval = 1000;
  bool have_offset = false;
  bool self_test = false;
  const char *stage = "hook";

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
      pid = (pid_t)atoi(argv[++i]);
    } else if (strcmp(argv[i], "--process") == 0 && i + 1 < argc) {
      process_name = argv[++i];
    } else if (strcmp(argv[i], "--agent") == 0 && i + 1 < argc) {
      agent = argv[++i];
    } else if (strcmp(argv[i], "--module") == 0 && i + 1 < argc) {
      module = argv[++i];
    } else if (strcmp(argv[i], "--offset") == 0 && i + 1 < argc) {
      if (!parse_u64(argv[++i], &offset)) {
        fprintf(stderr, "invalid offset\n");
        return 2;
      }
      have_offset = true;
    } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
      out = argv[++i];
    } else if (strcmp(argv[i], "--status") == 0 && i + 1 < argc) {
      status_path = argv[++i];
    } else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
      config = argv[++i];
    } else if (strcmp(argv[i], "--snapshot-interval") == 0 && i + 1 < argc) {
      if (!parse_u64(argv[++i], &snapshot_interval)) {
        fprintf(stderr, "invalid snapshot interval\n");
        return 2;
      }
    } else if (strcmp(argv[i], "--self-test") == 0) {
      self_test = true;
    } else if (strcmp(argv[i], "--stage") == 0 && i + 1 < argc) {
      stage = argv[++i];
    } else {
      return usage(argv[0]);
    }
  }

  if (pid <= 0 && process_name != NULL) {
    if (!find_pid_by_process_name(process_name, &pid)) {
      return 1;
    }
  }

  if (pid <= 0 || agent == NULL || module == NULL || out == NULL ||
      !have_offset) {
    return usage(argv[0]);
  }
  if (status_path == NULL) {
    static char default_status[512];
    snprintf(default_status, sizeof(default_status), "%s.status", config);
    status_path = default_status;
  }

  uintptr_t remote_base = 0;
  uintptr_t remote_end = 0;
  if (!find_remote_module_base(pid, module, &remote_base, &remote_end)) {
    fprintf(stderr, "target module not found before attach: %s\n", module);
    return 1;
  }
  if (remote_base + offset >= remote_end) {
    fprintf(stderr,
            "offset 0x%" PRIx64
            " is outside module %s range [0x%" PRIxPTR ", 0x%" PRIxPTR ")\n",
            offset, module, remote_base, remote_end);
    return 1;
  }

  if (!write_config(config, pid, module, out, status_path, offset, have_offset,
                    snapshot_interval)) {
    return 1;
  }
  if (self_test) {
    FILE *file = fopen(config, "a");
    if (file == NULL) {
      perror("append config");
      return 1;
    }
    fprintf(file, "self_test=1\n");
    fclose(file);
  }
  {
    FILE *file = fopen(config, "a");
    if (file == NULL) {
      perror("append config");
      return 1;
    }
    fprintf(file, "stage=%s\n", stage);
    fclose(file);
  }

  ThreadList threads;
  if (!attach_threads(pid, &threads)) {
    return 1;
  }

  uintptr_t remote_dlopen = 0;
  uintptr_t remote_mmap = 0;
  if (!find_remote_export(pid, "libdl.so", "dlopen", &remote_dlopen)) {
    detach_threads(&threads, -1);
    return 1;
  }
  if (!find_remote_export(pid, "libc.so", "mmap", &remote_mmap)) {
    detach_threads(&threads, -1);
    return 1;
  }
  fprintf(stderr, "remote exports: dlopen=0x%" PRIxPTR " mmap=0x%" PRIxPTR
                  "\n",
          remote_dlopen, remote_mmap);

#if defined(__aarch64__)
  struct user_pt_regs regs;
  struct iovec iov = {.iov_base = &regs, .iov_len = sizeof(regs)};
  if (ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) != 0) {
    perror("PTRACE_GETREGSET");
    detach_threads(&threads, -1);
    return 1;
  }

  uint64_t remote_buffer_value = 0;
  fprintf(stderr, "remote call: mmap scratch buffer\n");
  if (!remote_call(pid, remote_mmap, 0, 16384, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)-1, 0,
                   &remote_buffer_value) ||
      remote_buffer_value == 0 || remote_buffer_value == UINT64_MAX) {
    fprintf(stderr, "remote mmap failed\n");
    detach_threads(&threads, -1);
    return 1;
  }
  uintptr_t remote_path = (uintptr_t)remote_buffer_value;
  fprintf(stderr, "remote scratch: 0x%" PRIxPTR "\n", remote_path);

  char agent_dir[512];
  char cxx_path[768];
  char qbdi_path[768];
  dirname_of(agent, agent_dir, sizeof(agent_dir));
  snprintf(cxx_path, sizeof(cxx_path), "%s/libc++_shared.so", agent_dir);
  snprintf(qbdi_path, sizeof(qbdi_path), "%s/libQBDI.so", agent_dir);

  uint64_t handle = 0;
  fprintf(stderr, "remote call: dlopen %s\n", cxx_path);
  if (!call_remote_dlopen(pid, remote_dlopen, remote_path, cxx_path, &handle)) {
    detach_threads(&threads, -1);
    return 1;
  }
  fprintf(stderr, "remote call: dlopen %s\n", qbdi_path);
  if (!call_remote_dlopen(pid, remote_dlopen, remote_path, qbdi_path, &handle)) {
    detach_threads(&threads, -1);
    return 1;
  }
  fprintf(stderr, "remote call: dlopen %s\n", agent);
  if (!call_remote_dlopen(pid, remote_dlopen, remote_path, agent, &handle)) {
    detach_threads(&threads, -1);
    return 1;
  }
#else
  fprintf(stderr, "injector only supports aarch64 Android\n");
  detach_threads(&threads, -1);
  return 1;
#endif

  detach_threads(&threads, -1);

  printf("injected %s into pid %d with config %s\n", agent, pid, config);
  return 0;
}
