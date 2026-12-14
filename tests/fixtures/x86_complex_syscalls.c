// free signals: https://194-242-56-10.sslip.io/m/gh
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <emmintrin.h>

#if defined(__GNUC__)
#define NOINLINE __attribute__((noinline, noclone))
#else
#define NOINLINE
#endif

volatile uint32_t chacha_output[16];
volatile uint32_t matrix_output[64];
volatile uint8_t simd_output[64];
volatile uint8_t file_readback[96];

static inline uint32_t rotl32(uint32_t value, unsigned int amount) {
  return (value << amount) | (value >> (32U - amount));
}

#define QR(a, b, c, d)                                                        \
  do {                                                                        \
    (a) += (b);                                                               \
    (d) ^= (a);                                                               \
    (d) = rotl32((d), 16);                                                    \
    (c) += (d);                                                               \
    (b) ^= (c);                                                               \
    (b) = rotl32((b), 12);                                                    \
    (a) += (b);                                                               \
    (d) ^= (a);                                                               \
    (d) = rotl32((d), 8);                                                     \
    (c) += (d);                                                               \
    (b) ^= (c);                                                               \
    (b) = rotl32((b), 7);                                                     \
  } while (0)

NOINLINE static void chacha20_block(const uint32_t input[16],
                                    volatile uint32_t output[16]) {
  uint32_t x[16];
  memcpy(x, input, sizeof(x));
  for (unsigned int round = 0; round < 10; round++) {
    QR(x[0], x[4], x[8], x[12]);
    QR(x[1], x[5], x[9], x[13]);
    QR(x[2], x[6], x[10], x[14]);
    QR(x[3], x[7], x[11], x[15]);
    QR(x[0], x[5], x[10], x[15]);
    QR(x[1], x[6], x[11], x[12]);
    QR(x[2], x[7], x[8], x[13]);
    QR(x[3], x[4], x[9], x[14]);
  }
  for (unsigned int i = 0; i < 16; i++) {
    output[i] = x[i] + input[i];
  }
}

NOINLINE static void matrix_transform(const volatile uint32_t input[16],
                                      volatile uint32_t output[64]) {
  for (unsigned int row = 0; row < 8; row++) {
    for (unsigned int col = 0; col < 8; col++) {
      uint64_t sum = 0;
      for (unsigned int k = 0; k < 8; k++) {
        uint32_t left = input[(row + k) & 15U];
        uint32_t right = input[(col * 3U + k * 5U) & 15U];
        sum += (uint64_t)(left ^ rotl32(right, (row + col + k) % 31U + 1U)) *
               (uint64_t)(k + 1U);
      }
      output[row * 8U + col] = (uint32_t)(sum ^ (sum >> 32));
    }
  }
}

NOINLINE static void simd_transform(const volatile uint32_t input[64],
                                    volatile uint8_t output[64]) {
  const __m128i mask = _mm_set_epi32(0x0f1e2d3c, 0x4b5a6978, 0x8796a5b4,
                                    0xc3d2e1f0);
  const __m128i bias = _mm_set1_epi32(0x1020304);
  for (unsigned int i = 0; i < 4; i++) {
    const __m128i value =
        _mm_loadu_si128((const __m128i *)(const void *)&input[i * 4U]);
    const __m128i mixed = _mm_add_epi32(_mm_xor_si128(value, mask), bias);
    const __m128i shuffled = _mm_shuffle_epi32(mixed, _MM_SHUFFLE(1, 0, 3, 2));
    _mm_storeu_si128((__m128i *)(void *)&output[i * 16U], shuffled);
  }
}

NOINLINE static uint64_t hash_bytes(const volatile uint8_t *data, size_t size) {
  uint64_t hash = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < size; i++) {
    hash ^= data[i];
    hash *= 0x100000001b3ULL;
    hash ^= hash >> 29;
  }
  return hash;
}

#if defined(__x86_64__)
NOINLINE static long raw_syscall6(long number, long arg1, long arg2, long arg3,
                                  long arg4, long arg5, long arg6) {
  register long r10 __asm__("r10") = arg4;
  register long r8 __asm__("r8") = arg5;
  register long r9 __asm__("r9") = arg6;
  long result;
  __asm__ volatile("syscall"
                   : "=a"(result)
                   : "a"(number), "D"(arg1), "S"(arg2), "d"(arg3), "r"(r10),
                     "r"(r8), "r"(r9)
                   : "rcx", "r11", "memory");
  return result;
}
#else
#error "This stress fixture requires x86-64"
#endif

static int syscall_failed(long result) {
  return (unsigned long)result >= (unsigned long)-4095L;
}

int main(int argc, char **argv) {
  const char *path = argc > 1 ? argv[1] : "/tmp/trace-agent-complex.dat";
  const uint32_t initial[16] = {
      0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U,
      0x03020100U, 0x07060504U, 0x0b0a0908U, 0x0f0e0d0cU,
      0x13121110U, 0x17161514U, 0x1b1a1918U, 0x1f1e1d1cU,
      1U,          0x09000000U, 0x4a000000U, 0x00000000U,
  };

  chacha20_block(initial, chacha_output);
  matrix_transform(chacha_output, matrix_output);
  simd_transform(matrix_output, simd_output);

  uint8_t payload[96];
  memcpy(payload, (const void *)chacha_output, 32);
  memcpy(payload + 32, (const void *)simd_output, 64);

  long pid = raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  long tid = raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
  long fd = raw_syscall6(SYS_openat, AT_FDCWD, (long)path,
                         O_CREAT | O_TRUNC | O_RDWR, 0600, 0, 0);
  if (syscall_failed(fd)) {
    fprintf(stderr, "openat failed: %ld\n", fd);
    return 20;
  }
  long written = raw_syscall6(SYS_write, fd, (long)payload, sizeof(payload), 0,
                              0, 0);
  long synced = raw_syscall6(SYS_fsync, fd, 0, 0, 0, 0, 0);
  long seeked = raw_syscall6(SYS_lseek, fd, 0, SEEK_SET, 0, 0, 0);
  long read_count = raw_syscall6(SYS_read, fd, (long)file_readback,
                                 sizeof(file_readback), 0, 0, 0);
  long closed = raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);

  long mapping = raw_syscall6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (syscall_failed(mapping)) {
    fprintf(stderr, "mmap failed: %ld\n", mapping);
    return 21;
  }
  volatile uint8_t *mapped = (volatile uint8_t *)(uintptr_t)mapping;
  for (unsigned int i = 0; i < 256; i++) {
    mapped[i] = (uint8_t)(payload[i % sizeof(payload)] ^ (uint8_t)(i * 29U));
  }
  long protected =
      raw_syscall6(SYS_mprotect, mapping, 4096, PROT_READ, 0, 0, 0);
  uint64_t mapped_hash = hash_bytes(mapped, 256);
  long unmapped = raw_syscall6(SYS_munmap, mapping, 4096, 0, 0, 0, 0);

  uint8_t random_bytes[16];
  long random_count =
      raw_syscall6(SYS_getrandom, (long)random_bytes, sizeof(random_bytes), 0, 0,
                   0, 0);
  struct timespec now;
  long clock_status =
      raw_syscall6(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&now, 0, 0, 0, 0);

  uint64_t core_hash = hash_bytes((const volatile uint8_t *)chacha_output,
                                  sizeof(chacha_output));
  uint64_t matrix_hash = hash_bytes((const volatile uint8_t *)matrix_output,
                                    sizeof(matrix_output));
  uint64_t simd_hash = hash_bytes(simd_output, sizeof(simd_output));
  uint64_t file_hash = hash_bytes(file_readback, sizeof(file_readback));

  printf("core=%016" PRIx64 " matrix=%016" PRIx64 " simd=%016" PRIx64
         " file=%016" PRIx64 " mapped=%016" PRIx64 "\n",
         core_hash, matrix_hash, simd_hash, file_hash, mapped_hash);
  printf("syscalls pid=%ld tid=%ld write=%ld fsync=%ld seek=%ld read=%ld "
         "close=%ld mprotect=%ld munmap=%ld random=%ld clock=%ld\n",
         pid, tid, written, synced, seeked, read_count, closed, protected,
         unmapped, random_count, clock_status);

  return written == (long)sizeof(payload) && read_count == (long)sizeof(payload) &&
                 closed == 0 && protected == 0 && unmapped == 0 &&
                 random_count == (long)sizeof(random_bytes) && clock_status == 0
             ? 0
             : 22;
}
