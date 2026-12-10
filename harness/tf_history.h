#ifndef TF_HISTORY_H
#define TF_HISTORY_H
#include <stddef.h>
#include <stdint.h>

/* Starts keeping inputs in <dir>/history.bin; does nothing when dir is NULL or empty. */
void tf_history_open(const char *dir);
/* Appends an input that has finished running. */
void tf_history_push(const uint8_t *data, size_t size);

#endif
