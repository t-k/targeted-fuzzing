#ifndef TF_HARNESS_H
#define TF_HARNESS_H
/*
 * The interface between a target's existing libFuzzer harness and targeted-fuzzing.
 *
 * The target's harness is compiled unchanged, with its entry points renamed:
 *   -DLLVMFuzzerTestOneInput=tf_target_one_input -DLLVMFuzzerInitialize=tf_target_initialize
 * Its property checks (abort, trap, assertion) stay as they are: a check that fails only when a
 * mutant is active kills that mutant.
 *
 * A target may also provide an adapter (targets/<name>/observe.c) that defines
 * tf_target_observe and reports the target's observable output through tf_observe. Outputs that
 * differ between the original and the mutant run kill the mutant.
 */
#include <stddef.h>
#include <stdint.h>

int tf_target_one_input(const uint8_t *data, size_t size);
int tf_target_initialize(int *argc, char ***argv) __attribute__((weak));
void tf_target_observe(const uint8_t *data, size_t size) __attribute__((weak));

/* Adds bytes to the current run's output digest. */
void tf_observe(const void *bytes, size_t n);

/* Calls the target's initializer once, if it has one. */
void tf_init_target(int *argc, char ***argv);

/* Runs the target's harness and its adapter on one input, and returns the digest of everything
 * reported through tf_observe during the run. */
uint64_t tf_run_digest(const uint8_t *data, size_t size);
#endif
