#include "tf_policy.h"

#include <assert.h>
#include <stdio.h>

int main(void) {
  const uint64_t hard = 64ULL * 1024ULL * 1024ULL;
  const uint64_t def_max = 4096ULL;

  /* M2: Replay mode never silently truncates */
  assert(tf_input_len_action(TF_LEN_MODE_REPLAY, 0, def_max, 0, hard) == TF_LEN_ACCEPT);
  assert(tf_input_len_action(TF_LEN_MODE_REPLAY, 4096, def_max, 0, hard) == TF_LEN_ACCEPT);
  assert(tf_input_len_action(TF_LEN_MODE_REPLAY, 5000, def_max, 0, hard) == TF_LEN_ACCEPT);
  assert(tf_input_len_action(TF_LEN_MODE_REPLAY, 5000, def_max, 1, hard) == TF_LEN_ACCEPT);
  assert(tf_input_len_action(TF_LEN_MODE_REPLAY, hard, def_max, 0, hard) == TF_LEN_ACCEPT);
  assert(tf_input_len_action(TF_LEN_MODE_REPLAY, hard + 1, def_max, 0, hard) == TF_LEN_REJECT);
  assert(tf_input_effective_len(TF_LEN_ACCEPT, 5000, def_max) == 5000);
  assert(tf_input_effective_len(TF_LEN_REJECT, hard + 1, def_max) == 0);

  /* M2: Merge mode never produces truncated files */
  assert(tf_input_len_action(TF_LEN_MODE_MERGE, 5000, def_max, 0, hard) == TF_LEN_ACCEPT);
  assert(tf_input_len_action(TF_LEN_MODE_MERGE, 5000, def_max, 1, hard) == TF_LEN_SKIP);
  assert(tf_input_len_action(TF_LEN_MODE_MERGE, 4096, def_max, 1, hard) == TF_LEN_ACCEPT);
  assert(tf_input_len_action(TF_LEN_MODE_MERGE, hard + 1, def_max, 0, hard) == TF_LEN_SKIP);
  assert(tf_input_effective_len(TF_LEN_SKIP, 5000, def_max) == 0);

  /* Corpus mode clamps above max_len and skips above hard_cap */
  assert(tf_input_len_action(TF_LEN_MODE_CORPUS, 100, def_max, 0, hard) == TF_LEN_ACCEPT);
  assert(tf_input_len_action(TF_LEN_MODE_CORPUS, 5000, def_max, 0, hard) == TF_LEN_CLAMP);
  assert(tf_input_len_action(TF_LEN_MODE_CORPUS, hard + 1, def_max, 0, hard) == TF_LEN_SKIP);
  assert(tf_input_effective_len(TF_LEN_CLAMP, 5000, def_max) == def_max);

  /* M3: Fork respawn and final status invariants */
  assert(tf_fork_should_respawn(0, 0, 0, 1000) == 0);
  assert(tf_fork_should_respawn(1, 0, 0, 1000) == 1);
  assert(tf_fork_should_respawn(1, 0, 999, 1000) == 1);
  assert(tf_fork_should_respawn(1, 0, 1000, 1000) == 0);
  assert(tf_fork_should_respawn(1, 1, 0, 1000) == 0);

  assert(tf_fork_is_respawn_exhausted(0, 0, 1000, 1000) == 0);
  assert(tf_fork_is_respawn_exhausted(1, 0, 999, 1000) == 0);
  assert(tf_fork_is_respawn_exhausted(1, 0, 1000, 1000) == 1);
  assert(tf_fork_is_respawn_exhausted(1, 1, 1000, 1000) == 0);

  for (int ie = 0; ie <= 1; ++ie) {
    for (int cs = 0; cs <= 1; ++cs) {
      for (int re = 0; re <= 1; ++re) {
        for (int intr = 0; intr <= 1; ++intr) {
          int out = tf_fork_final_status(ie, cs, re, intr);
          if (ie) assert(out == TF_FORK_OUT_ERROR);
          else if (cs) assert(out == TF_FORK_OUT_CRASH);
          else if (re) assert(out == TF_FORK_OUT_CRASH_LIMIT);
          else if (intr) assert(out == TF_FORK_OUT_INTERRUPTED);
          else assert(out == TF_FORK_OUT_OK);
          if (re) assert(out != TF_FORK_OUT_OK);
          if (cs) assert(out != TF_FORK_OUT_OK);
        }
      }
    }
  }

  /* S3: 16-byte aligned guard offset */
  const uint64_t cap = 4096ULL;
  for (uint64_t sz = 0; sz <= cap; ++sz) {
    uint64_t off = tf_aligned_guard_offset(sz, cap);
    assert(off >= sz);
    assert(off <= cap);
    assert(off % 16ULL == 0ULL);
    assert(off - sz < 16ULL);
  }

  /* v0.3.0: Auto corpus max_len expansion and minimize/cleanse read limit */
  const uint64_t one_mb = 1024ULL * 1024ULL;
  assert(tf_corpus_auto_max_len(def_max, 0, one_mb) == def_max);
  assert(tf_corpus_auto_max_len(def_max, 4096, one_mb) == def_max);
  assert(tf_corpus_auto_max_len(def_max, 6000, one_mb) == 6000);
  assert(tf_corpus_auto_max_len(def_max, one_mb, one_mb) == one_mb);
  assert(tf_corpus_auto_max_len(def_max, one_mb + 1, one_mb) == one_mb);

  assert(tf_minimize_read_limit(def_max, 0, hard) == hard);
  assert(tf_minimize_read_limit(8, 1, hard) == 8);
  assert(tf_minimize_read_limit(def_max, 1, hard) == def_max);

  printf("test_policy: OK\n");
  return 0;
}
