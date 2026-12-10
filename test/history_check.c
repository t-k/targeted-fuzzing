/* Pushes a known input sequence into the history, then ends as a sanitizer report would: abort(),
 * no cleanup. test/test_history.sh extracts the file and compares. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tf_history.h"

int main(int argc, char **argv) {
  if (argc != 4) return 2;
  tf_history_open(argv[1]);
  long n = strtol(argv[2], NULL, 10), big_every = strtol(argv[3], NULL, 10);
  static unsigned char buf[3u << 20];
  for (long i = 0; i < n; i++) {
    /* Sizes vary so the byte ring wraps; every big_every-th input is 3 MiB. */
    size_t size = i % big_every == big_every - 1 ? sizeof buf : (size_t)(i % 37);
    for (size_t k = 0; k < size; k++) buf[k] = (unsigned char)(i * 31 + k);
    tf_history_push(buf, size);
  }
  abort();
}
