#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "tf_harness.h"
#include "tf_i2s.h"

enum { MAX_INPUT = 1024 * 1024, MAX_EDITS = 256 };
enum result { SEARCH_ERROR = -1, SEARCH_NONE, SEARCH_OUTPUT };

typedef struct {
  uint32_t site, rule, op;
  uint64_t param, budget, executions;
  size_t max_len;
  unsigned edits;
  const char *witness;
} search;

static bool number(const char *text, int base, uint64_t max, uint64_t *out) {
  if (*text < '0' || *text > '9') {
    if (base != 16 || !((*text >= 'a' && *text <= 'f') || (*text >= 'A' && *text <= 'F'))) return false;
  }
  char *end;
  errno = 0;
  uintmax_t parsed = strtoumax(text, &end, base);
  if (errno || *end || parsed > max) return false;
  *out = (uint64_t)parsed;
  return true;
}

static bool read_input(const char *path, uint8_t *data, size_t max_len, size_t *size) {
  FILE *file = fopen(path, "rb");
  if (!file) {
    perror(path);
    return false;
  }
  *size = fread(data, 1, max_len + 1, file);
  bool valid = !ferror(file) && *size <= max_len;
  fclose(file);
  if (!valid) fprintf(stderr, "tf_boundary: cannot read seed within size limit: %s\n", path);
  return valid;
}

static bool save_witness(const char *path, const uint8_t *data, size_t size) {
  const char suffix[] = ".XXXXXX";
  char *temporary = malloc(strlen(path) + sizeof suffix);
  if (!temporary) return false;
  strcpy(temporary, path);
  strcat(temporary, suffix);
  int fd = mkstemp(temporary);
  bool saved = false;
  if (fd >= 0) {
    FILE *file = fdopen(fd, "wb");
    if (file) {
      bool written = fwrite(data, 1, size, file) == size;
      if (fclose(file) == 0 && written) {
        // 完成したファイルだけを公開し、既存の出力は上書きしない。
        saved = link(temporary, path) == 0;
      }
    } else {
      close(fd);
    }
    if (!saved) perror(path);
    unlink(temporary);
  } else {
    perror(path);
  }
  free(temporary);
  return saved;
}

static enum result run_input(search *s, const uint8_t *data, size_t size, bool remember, bool *observed) {
  ++s->executions;
  tf_rt_set_observe_site(s->site);
  tf_rt_begin_run();
  uint64_t original = tf_run_digest(data, size);
  *observed = false;
  if (!tf_rt_reach_count(s->site)) return SEARCH_NONE;
  if (remember) {
    tf_obs obs[TF_I2S_OBS];
    size_t count = tf_rt_observations(s->site, obs, TF_I2S_OBS);
    tf_i2s_remember(data, size, obs, count);
    *observed = count != 0;
  }
  tf_rt_set_mutant(s->site, s->rule, s->op, s->param);
  tf_rt_begin_run();
  if (tf_run_digest(data, size) == original) return SEARCH_NONE;
  return save_witness(s->witness, data, size) ? SEARCH_OUTPUT : SEARCH_ERROR;
}

static enum result scan(search *s, FILE *seeds, uint8_t *seed, uint8_t *edited, bool edit) {
  char path[4096];
  bool have_seed = false;
  while (s->executions < s->budget && fgets(path, sizeof path, seeds)) {
    size_t length = strlen(path);
    if (length && path[length - 1] == '\n') {
      path[--length] = '\0';
    } else if (!feof(seeds)) {
      fprintf(stderr, "tf_boundary: seed list line is too long\n");
      return SEARCH_ERROR;
    }
    if (!length) continue;
    have_seed = true;
    size_t size;
    if (!read_input(path, seed, s->max_len, &size)) return SEARCH_ERROR;
    bool observed;
    enum result result = run_input(s, seed, size, edit, &observed);
    if (result != SEARCH_NONE) return result;
    if (!observed) continue;

    // 初回は左オペランドの最近点を試す。以降は観測と置換位置を変える。
    uint32_t rng = 0;
    for (unsigned i = 0; i < s->edits && s->executions < s->budget; ++i) {
      memcpy(edited, seed, size);
      size_t n = tf_i2s_mutate(edited, size, s->max_len, rng);
      rng = rng * UINT32_C(1664525) + UINT32_C(1013904223);
      if (!n) continue;
      result = run_input(s, edited, n, false, &observed);
      if (result != SEARCH_NONE) return result;
    }
  }
  if (ferror(seeds) || !have_seed) {
    fprintf(stderr, "tf_boundary: cannot read a nonempty seed list\n");
    return SEARCH_ERROR;
  }
  return SEARCH_NONE;
}

int main(int argc, char **argv) {
  uint64_t site, rule, op, param, max_len, budget, edits;
  if (argc != 10 || !number(argv[1], 10, UINT32_MAX, &site) || !number(argv[2], 10, UINT32_MAX, &rule) ||
      !number(argv[3], 10, UINT32_MAX, &op) || !number(argv[4], 16, UINT64_MAX, &param) ||
      !number(argv[5], 10, MAX_INPUT, &max_len) || !max_len || !number(argv[6], 10, UINT64_MAX, &budget) ||
      !budget || !number(argv[7], 10, MAX_EDITS, &edits)) {
    fprintf(stderr, "usage: %s site rule op param-hex max-len budget edits seeds.list witness\n", argv[0]);
    return 2;
  }
  search s = {(uint32_t)site, (uint32_t)rule, (uint32_t)op, param, budget, 0, (size_t)max_len, (unsigned)edits, argv[9]};
  if (!tf_rt_add_target(s.site) || !tf_rt_set_target_mutant(s.site, s.rule, s.op, s.param) ||
      !tf_rt_set_mutant(s.site, s.rule, s.op, s.param)) {
    fprintf(stderr, "tf_boundary: invalid mutant\n");
    return 2;
  }
  FILE *seeds = fopen(argv[8], "r");
  if (!seeds) {
    perror(argv[8]);
    return 2;
  }
  uint8_t *seed = malloc(s.max_len + 1);
  uint8_t *edited = malloc(s.max_len);
  enum result result = SEARCH_ERROR;
  if (seed && edited) {
    int target_argc = 1;
    char *target_args[] = {argv[0], NULL};
    char **target_argv = target_args;
    tf_init_target(&target_argc, &target_argv);
    result = scan(&s, seeds, seed, edited, false);
    if (result == SEARCH_NONE && s.edits && s.executions < s.budget) {
      result = fseek(seeds, 0, SEEK_SET) == 0 ? scan(&s, seeds, seed, edited, true) : SEARCH_ERROR;
    }
  }
  free(edited);
  free(seed);
  fclose(seeds);
  if (result == SEARCH_ERROR) return 2;
  printf("%s %" PRIu64 "\n", result == SEARCH_OUTPUT ? "output" : "none", s.executions);
  return 0;
}
