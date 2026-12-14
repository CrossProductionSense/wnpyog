// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(__GNUC__)
#define NOINLINE __attribute__((noinline, noclone))
#else
#define NOINLINE
#endif

volatile uint8_t trace_buffer[32];
volatile uint8_t search_text[] = "TRACE-X86-BUFFER";
volatile uint32_t trace_table[16] = {
    0x10203040U, 0x11223344U, 0x55667788U, 0x90abcdefU,
    0x0f1e2d3cU, 0x4b5a6978U, 0x89abcdefU, 0x13579bdfU,
    0x2468ace0U, 0xa5a5a5a5U, 0x5a5a5a5aU, 0xc001d00dU,
    0x31415926U, 0x27182818U, 0xdeadbeefU, 0xfeedfaceU,
};

NOINLINE static void max_length_instruction(void) {
#if defined(__x86_64__)
  __asm__ volatile(
      ".rept 14\n\t"
      ".byte 0x66\n\t"
      ".endr\n\t"
      "nop\n\t"
      :
      :
      : "memory");
#endif
}

NOINLINE static uint64_t gcd_u64(uint64_t a, uint64_t b) {
  while (b != 0) {
    uint64_t next = a % b;
    a = b;
    b = next;
  }
  return a;
}

NOINLINE static void xor_transform(volatile uint8_t *buffer, size_t size,
                                   uint8_t key) {
  for (size_t i = 0; i < size; i++) {
    uint8_t mixed = (uint8_t)(buffer[i] ^ (uint8_t)(key + i * 13U));
    buffer[i] = (uint8_t)((mixed << 3) | (mixed >> 5));
  }
}

NOINLINE static uint64_t table_mix(const volatile uint32_t *table,
                                   const volatile uint8_t *input,
                                   size_t size) {
  uint64_t state = 0x9e3779b97f4a7c15ULL;
  for (size_t i = 0; i < size; i++) {
    uint32_t index = input[i] & 15U;
    uint32_t table_value;
#if defined(__x86_64__)
    __asm__ volatile("movl (%1,%2,4), %0"
                     : "=r"(table_value)
                     : "r"(table), "r"((uint64_t)index)
                     : "memory");
#else
    table_value = table[index];
#endif
    uint64_t value = table_value;
    state ^= value + (state << 7) + (state >> 3) + i;
  }
  return state;
}

NOINLINE static uint64_t checksum_text(const volatile uint8_t *text) {
  uint64_t hash = 1469598103934665603ULL;
  for (size_t i = 0; text[i] != 0; i++) {
    hash ^= text[i];
    hash *= 1099511628211ULL;
  }
  return hash;
}

NOINLINE static uint64_t marker_value(uint64_t input) {
  return (input ^ 0x13579bdfULL) + 0x1020304ULL;
}

int main(int argc, char **argv) {
  uint64_t variant = argc > 1 ? strtoull(argv[1], NULL, 0) : 1;
  static const uint8_t seed[16] = {
      'A', 'L', 'G', 'O', 'R', 'I', 'T', 'H',
      'M', '-', 'X', '8', '6', '-', '6', '4',
  };

  for (size_t i = 0; i < sizeof(seed); i++) {
    trace_buffer[i] = (uint8_t)(seed[i] + (variant == 2 && i == 7));
  }

  max_length_instruction();
  uint64_t text_hash = checksum_text(search_text);
  uint64_t before = table_mix(trace_table, trace_buffer, sizeof(seed));
  xor_transform(trace_buffer, sizeof(seed), (uint8_t)(0x5aU + variant));
  uint64_t after = table_mix(trace_table, trace_buffer, sizeof(seed));
  uint64_t divisor = gcd_u64(before | 1U, after | 1U);
  uint64_t marker = marker_value(variant);
  uint64_t result = before ^ after ^ text_hash ^ divisor ^ marker;

  printf("variant=%" PRIu64 " result=%016" PRIx64 " marker=%" PRIx64
         " first=%02x last=%02x\n",
         variant, result, marker, trace_buffer[0], trace_buffer[15]);
  return (int)(result & 0x7fU);
}
