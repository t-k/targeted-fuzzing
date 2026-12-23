#ifndef TF_POLICY_H
#define TF_POLICY_H

#include <stddef.h>
#include <stdint.h>

#ifdef C2PULSE
#include <pal.h>
#else
#define _requires(...)
#define _ensures(...)
#endif

/* Input length policy modes (M2) */
#define TF_LEN_MODE_REPLAY 0
#define TF_LEN_MODE_MERGE 1
#define TF_LEN_MODE_CORPUS 2

/* Input length policy decisions */
#define TF_LEN_ACCEPT 0
#define TF_LEN_CLAMP 1
#define TF_LEN_SKIP 2
#define TF_LEN_REJECT 3

/* Fork supervisor final status (M3) */
#define TF_FORK_OUT_OK 0
#define TF_FORK_OUT_CRASH 1
#define TF_FORK_OUT_CRASH_LIMIT 2
#define TF_FORK_OUT_INTERRUPTED 3
#define TF_FORK_OUT_ERROR 4

/*
 * M2: Decide how to handle an input file of length `file_size` under `mode`.
 * - REPLAY: never silently truncate; accept full `file_size` if <= `hard_cap`, else REJECT.
 * - MERGE: never produce truncated files; if `file_size > hard_cap` or
 *          (`max_len_set != 0` and `file_size > max_len`), SKIP; else ACCEPT full `file_size`.
 * - CORPUS: if `file_size > hard_cap`, SKIP; else if `file_size > max_len`, CLAMP to `max_len`;
 *           else ACCEPT `file_size`.
 */
static inline int tf_input_len_action(int mode, uint64_t file_size, uint64_t max_len,
                                      int max_len_set, uint64_t hard_cap)
  _requires(mode == 0 || mode == 1 || mode == 2)
  _requires(max_len <= hard_cap)
  _ensures(
    return == (
      (mode == 0 && file_size <= hard_cap) ? 0 :
      (mode == 0 && file_size > hard_cap)  ? 3 :
      (mode == 1 && (file_size > hard_cap || (max_len_set != 0 && file_size > max_len))) ? 2 :
      (mode == 1) ? 0 :
      (file_size > hard_cap) ? 2 :
      (file_size > max_len)  ? 1 : 0
    )
  )
{
  if (mode == TF_LEN_MODE_REPLAY) {
    if (file_size > hard_cap) return TF_LEN_REJECT;
    return TF_LEN_ACCEPT;
  }
  if (mode == TF_LEN_MODE_MERGE) {
    if (file_size > hard_cap) return TF_LEN_SKIP;
    if (max_len_set != 0 && file_size > max_len) return TF_LEN_SKIP;
    return TF_LEN_ACCEPT;
  }
  if (file_size > hard_cap) return TF_LEN_SKIP;
  if (file_size > max_len) return TF_LEN_CLAMP;
  return TF_LEN_ACCEPT;
}

static inline uint64_t tf_input_effective_len(int action, uint64_t file_size, uint64_t max_len)
  _requires(action == 0 || action == 1 || action == 2 || action == 3)
  _ensures(
    return == (
      (action == 0) ? file_size :
      (action == 1) ? max_len : 0ULL
    )
  )
{
  if (action == TF_LEN_ACCEPT) return file_size;
  if (action == TF_LEN_CLAMP) return max_len;
  return 0ULL;
}

/*
 * M3: Decide whether a crashed worker should be respawned, whether the respawn budget is
 * exhausted, and what final supervisor outcome to emit.
 */
static inline int tf_fork_should_respawn(int ignore_crashes, int want_stop,
                                         uint64_t respawns, uint64_t max_respawns)
  _ensures(return == ((ignore_crashes != 0 && want_stop == 0 && respawns < max_respawns) ? 1 : 0))
{
  if (ignore_crashes != 0 && want_stop == 0 && respawns < max_respawns) return 1;
  return 0;
}

static inline int tf_fork_is_respawn_exhausted(int ignore_crashes, int want_stop,
                                               uint64_t respawns, uint64_t max_respawns)
  _ensures(return == ((ignore_crashes != 0 && want_stop == 0 && respawns >= max_respawns) ? 1 : 0))
{
  if (ignore_crashes != 0 && want_stop == 0 && respawns >= max_respawns) return 1;
  return 0;
}

static inline int tf_fork_final_status(int infra_error, int crash_stop,
                                       int respawn_exhausted, int interrupted)
  _ensures(
    return == (
      (infra_error != 0) ? 4 :
      (crash_stop != 0) ? 1 :
      (respawn_exhausted != 0) ? 2 :
      (interrupted != 0) ? 3 : 0
    )
  )
  _ensures(respawn_exhausted == 0 || return != 0)
  _ensures(crash_stop == 0 || return != 0)
  _ensures(infra_error == 0 || return == 4)
{
  if (infra_error != 0) return TF_FORK_OUT_ERROR;
  if (crash_stop != 0) return TF_FORK_OUT_CRASH;
  if (respawn_exhausted != 0) return TF_FORK_OUT_CRASH_LIMIT;
  if (interrupted != 0) return TF_FORK_OUT_INTERRUPTED;
  return TF_FORK_OUT_OK;
}

/*
 * S3: Compute 16-byte aligned offset below the guard page so non-ASan inputs are always
 * aligned for uint32_t / uint64_t / max_align_t accesses while staying inside guard_cap.
 */
static inline uint64_t tf_aligned_guard_offset(uint64_t size, uint64_t guard_cap)
  _requires(guard_cap <= 1073741824ULL)
  _requires(guard_cap % 16ULL == 0ULL)
  _requires(size <= guard_cap)
  _ensures(return >= size)
  _ensures(return <= guard_cap)
  _ensures(return % 16ULL == 0ULL)
  _ensures(return - size < 16ULL)
{
  (void)guard_cap;
  uint64_t rem = size % 16ULL;
  if (rem == 0ULL) return size;
  return size + (16ULL - rem);
}

/*
 * Auto-expand effective corpus max_len when -max_len is not explicitly set:
 * keep at least default_max, expand up to max_seed_size, and clamp at hard_cap.
 */
static inline uint64_t tf_corpus_auto_max_len(uint64_t default_max, uint64_t max_seed_size,
                                              uint64_t hard_cap)
  _requires(default_max <= hard_cap)
  _ensures(return >= default_max)
  _ensures(return <= hard_cap)
  _ensures(return == ((max_seed_size <= default_max) ? default_max :
                      (max_seed_size <= hard_cap)    ? max_seed_size : hard_cap))
{
  if (max_seed_size <= default_max) return default_max;
  if (max_seed_size <= hard_cap) return max_seed_size;
  return hard_cap;
}

/*
 * Effective read limit for -minimize_crash / -cleanse_crash:
 * honor explicit -max_len when set; otherwise allow up to hard_cap (matching replay).
 */
static inline uint64_t tf_minimize_read_limit(uint64_t max_len, int max_len_set,
                                              uint64_t hard_cap)
  _requires(max_len <= hard_cap)
  _ensures(return == ((max_len_set != 0) ? max_len : hard_cap))
{
  if (max_len_set != 0) return max_len;
  return hard_cap;
}

#endif /* TF_POLICY_H */
