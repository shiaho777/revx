#include <stdint.h>

int64_t corpus_branch(int64_t a, int64_t b, int64_t c) {
  if (a > b)
    return c + 1;
  return c - 3;
}

int64_t corpus_sum_loop(int64_t n, int64_t step) {
  int64_t total = 0;
  for (int64_t i = 0; i < n; i++)
    total += step;
  return total;
}

int64_t corpus_gcd(int64_t a, int64_t b) {
  while (b != 0) {
    int64_t t = a % b;
    a = b;
    b = t;
  }
  return a;
}

int64_t corpus_switch(int64_t value) {
  switch (value) {
  case 0:
    return 11;
  case 1:
    return 23;
  case 2:
    return 47;
  default:
    return 97;
  }
}

int main(void) { return (int)corpus_branch(1, 2, 3); }
