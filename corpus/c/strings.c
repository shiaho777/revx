#include <stddef.h>
#include <stdint.h>

size_t corpus_strlen(const char *text) {
  const char *cursor = text;
  while (*cursor)
    cursor++;
  return (size_t)(cursor - text);
}

int corpus_strcmp(const char *left, const char *right) {
  while (*left && *left == *right) {
    left++;
    right++;
  }
  return (int)(unsigned char)*left - (int)(unsigned char)*right;
}

uint32_t corpus_checksum(const uint8_t *data, size_t length) {
  uint32_t hash = 2166136261u;
  for (size_t i = 0; i < length; i++) {
    hash ^= data[i];
    hash *= 16777619u;
  }
  return hash;
}

int main(void) {
  const char *text = "revx";
  return (int)corpus_strlen(text);
}
