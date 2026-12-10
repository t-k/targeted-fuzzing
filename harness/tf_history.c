/*
 * Input history of a kill search, kept in a file so that it survives any way the process ends.
 */
#include "tf_history.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* The input that leaves the state can be far back: the state lasts until an input overwrites it,
 * and in pulsec's trial corpus it was more than 256 inputs before the one that kills. The kill can
 * also be a sanitizer report or a failed check (a stale length read past the buffer), which end
 * the process without returning here. So the history lives in a file mapped MAP_SHARED: what was
 * written stays in the file however the process ends, and AFL++'s forked children share it.
 * eval/history.py extracts it. Used by harness/tf_kill.c.
 *
 * Layout (tf_hist_file): a header with the number of inputs and bytes ever pushed, a ring of
 * TF_HIST_SLOTS (position, size) slots indexed by input number, and a ring of TF_HIST_DATA bytes
 * indexed by byte position. An input is still there when it is among the last TF_HIST_SLOTS and
 * its bytes among the last TF_HIST_DATA. */
#define TF_HIST_SLOTS 4096u
#define TF_HIST_DATA (32u << 20)
#define TF_HIST_MAGIC 0x31545349484654ULL /* "TFHIST1" */
typedef struct {
  uint64_t magic, count, bytes;
  struct {
    uint64_t pos, size;
  } slot[TF_HIST_SLOTS];
  uint8_t data[TF_HIST_DATA];
} tf_hist_file;
static tf_hist_file *g_hist;

void tf_history_open(const char *dir) {
  if (!dir || !dir[0]) return;
  char path[4096];
  snprintf(path, sizeof path, "%s/history.bin", dir);
  int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) return;
  if (ftruncate(fd, (off_t)sizeof(tf_hist_file)) == 0) {
    void *m = mmap(NULL, sizeof(tf_hist_file), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m != MAP_FAILED) {
      g_hist = m;
      g_hist->magic = TF_HIST_MAGIC;
    }
  }
  close(fd);
}

/* Called after an input has run (both runs), so on a kill the history ends with the input before. */
void tf_history_push(const uint8_t *data, size_t size) {
  if (!g_hist || size > TF_HIST_DATA) return;
  uint64_t pos = g_hist->bytes;
  size_t at = (size_t)(pos % TF_HIST_DATA), first = size < TF_HIST_DATA - at ? size : TF_HIST_DATA - at;
  if (first) memcpy(g_hist->data + at, data, first);
  if (size > first) memcpy(g_hist->data, data + first, size - first);
  g_hist->slot[g_hist->count % TF_HIST_SLOTS].pos = pos;
  g_hist->slot[g_hist->count % TF_HIST_SLOTS].size = size;
  g_hist->bytes = pos + size;
  g_hist->count++;
}
