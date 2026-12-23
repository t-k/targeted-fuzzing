#include "tf_policy.h"

int verify_tf_input_len_action(int mode, uint64_t file_size, uint64_t max_len,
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
  return tf_input_len_action(mode, file_size, max_len, max_len_set, hard_cap);
}

uint64_t verify_tf_input_effective_len(int action, uint64_t file_size, uint64_t max_len)
  _requires(action == 0 || action == 1 || action == 2 || action == 3)
  _ensures(
    return == (
      (action == 0) ? file_size :
      (action == 1) ? max_len : 0ULL
    )
  )
{
  return tf_input_effective_len(action, file_size, max_len);
}

int verify_tf_fork_should_respawn(int ignore_crashes, int want_stop,
                                  uint64_t respawns, uint64_t max_respawns)
  _ensures(return == ((ignore_crashes != 0 && want_stop == 0 && respawns < max_respawns) ? 1 : 0))
{
  return tf_fork_should_respawn(ignore_crashes, want_stop, respawns, max_respawns);
}

int verify_tf_fork_is_respawn_exhausted(int ignore_crashes, int want_stop,
                                        uint64_t respawns, uint64_t max_respawns)
  _ensures(return == ((ignore_crashes != 0 && want_stop == 0 && respawns >= max_respawns) ? 1 : 0))
{
  return tf_fork_is_respawn_exhausted(ignore_crashes, want_stop, respawns, max_respawns);
}

int verify_tf_fork_final_status(int infra_error, int crash_stop,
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
  return tf_fork_final_status(infra_error, crash_stop, respawn_exhausted, interrupted);
}

uint64_t verify_tf_aligned_guard_offset(uint64_t size, uint64_t guard_cap)
  _requires(guard_cap <= 1073741824ULL)
  _requires(guard_cap % 16ULL == 0ULL)
  _requires(size <= guard_cap)
  _ensures(return >= size)
  _ensures(return <= guard_cap)
  _ensures(return % 16ULL == 0ULL)
  _ensures(return - size < 16ULL)
{
  return tf_aligned_guard_offset(size, guard_cap);
}

uint64_t verify_tf_corpus_auto_max_len(uint64_t default_max, uint64_t max_seed_size,
                                       uint64_t hard_cap)
  _requires(default_max <= hard_cap)
  _ensures(return >= default_max)
  _ensures(return <= hard_cap)
  _ensures(return == ((max_seed_size <= default_max) ? default_max :
                      (max_seed_size <= hard_cap)    ? max_seed_size : hard_cap))
{
  return tf_corpus_auto_max_len(default_max, max_seed_size, hard_cap);
}

uint64_t verify_tf_minimize_read_limit(uint64_t max_len, int max_len_set, uint64_t hard_cap)
  _requires(max_len <= hard_cap)
  _ensures(return == ((max_len_set != 0) ? max_len : hard_cap))
{
  return tf_minimize_read_limit(max_len, max_len_set, hard_cap);
}
