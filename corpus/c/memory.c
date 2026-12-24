#include <stdint.h>

int64_t corpus_array_sum(const int64_t *values, int64_t count) {
  int64_t total = 0;
  for (int64_t i = 0; i < count; i++)
    total += values[i];
  return total;
}

int64_t corpus_stack_sum(int64_t a, int64_t b, int64_t c) {
  int64_t buffer[4];
  buffer[0] = a;
  buffer[1] = b;
  buffer[2] = c;
  buffer[3] = a ^ b;
  return buffer[0] + buffer[1] + buffer[2] + buffer[3];
}

void corpus_swap(int64_t *left, int64_t *right) {
  int64_t temp = *left;
  *left = *right;
  *right = temp;
}

struct corpus_pair {
  int64_t x;
  int64_t y;
};

int64_t corpus_struct_field(int64_t value) {
  struct corpus_pair pair;
  pair.x = value;
  pair.y = value * 3;
  return pair.x + pair.y;
}

int main(void) { return (int)corpus_stack_sum(1, 2, 3); }
