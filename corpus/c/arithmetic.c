#include <stdint.h>

int64_t corpus_add(int64_t a, int64_t b) { return a + b; }

int64_t corpus_sub(int64_t a, int64_t b) { return a - b; }

int64_t corpus_mul(int64_t a, int64_t b) { return a * b; }

uint64_t corpus_bits(uint64_t a, uint64_t b) {
  return ((a & b) | (a ^ (b >> 3))) + (a << 2);
}

int64_t corpus_clamp(int64_t value, int64_t low, int64_t high) {
  if (value < low)
    return low;
  if (value > high)
    return high;
  return value;
}

int main(void) { return (int)corpus_add(1, 2); }
