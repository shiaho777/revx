#include <stdint.h>

static int64_t corpus_helper(int64_t value) { return value * 3 + 1; }

int64_t corpus_call_chain(int64_t value) {
  return corpus_helper(value) + corpus_helper(value + 1);
}

int64_t corpus_divmod(int64_t a, int64_t b) {
  if (b == 0)
    return 0;
  return a / b + a % b;
}

uint64_t corpus_rotate(uint64_t value, unsigned shift) {
  shift &= 63u;
  return (value << shift) | (value >> ((64u - shift) & 63u));
}

int64_t corpus_absdiff(int64_t a, int64_t b) {
  return a > b ? a - b : b - a;
}

int main(void) { return (int)corpus_call_chain(4); }
