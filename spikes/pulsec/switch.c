/*
 * Spike S3: switch TMT-C mutants of pulsec's lowering.c on and off inside one process and compare
 * the emitter's output on the same input.
 *
 *   switch <mutants.tsv> <seed>...
 *
 * mutants.tsv: one mutant per line, "<site>\t<rule>\t<op_or_mode>\t<param hex>\t<label>".
 * For every seed the original runs twice (the second run checks that the emitter keeps no state
 * between calls). Each mutant then runs in a forked child: once over every seed, then switched
 * off and the originals again in the same process (switching back must give the first result).
 * Prints one TSV line per mutant:
 *   site, rule, op_or_mode, status (ok, signalN, exitN), seeds reaching the site, seeds where the
 *   comparison result changed, seeds where the output changed, seeds whose original differed after
 *   switching back, first killing seed, label
 */
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "lowering.h"
#include "source-map.h"
#include "spike_rt.h"

/* pulsec's fuzz target links without V8 and accepts every module; do the same. */
bool tmt_valid_javascript_module(const char *code, size_t length) {
  (void)code;
  (void)length;
  return true;
}

bool tmt_valid_javascript_module_latin1(const char *code, size_t length) {
  (void)code;
  (void)length;
  return true;
}

static uint64_t fnv1a(uint64_t h, const void *data, size_t n) {
  const uint8_t *p = (const uint8_t *)data;
  for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 0x100000001b3ULL;
  return h;
}

static uint64_t fold_output(uint64_t h, const char *code, size_t length, const tmt_run_log *runs, uint32_t bits) {
  h = fnv1a(h, &bits, sizeof bits);
  if (!code) return fnv1a(h, "null", 4);
  h = fnv1a(h, &length, sizeof length);
  h = fnv1a(h, code, length);
  if (runs) {
    h = fnv1a(h, &runs->count, sizeof runs->count);
    h = fnv1a(h, &runs->failed, sizeof runs->failed);
  }
  return h;
}

/* The lowering.c entry points of pulsec's fuzz target, folded into one digest. */
static uint64_t emit_digest(const uint8_t *data, size_t size) {
  uint64_t h = 0xcbf29ce484222325ULL;
  if (size < 2) return h;
  const uint8_t flags = data[0];
  size--;
  uint8_t *source = malloc(size);
  if (!source) abort();
  memcpy(source, data + 1, size);
  const uint32_t width = (uint32_t)size;
  size_t length = 0;
  bool checked = false, complete = false, script = false;
  tmt_parameter_route property = 0;
  const tmt_enum_hint hint = flags & 1 ? TMT_ENUMS_UNKNOWN : flags & 2 ? TMT_ENUMS_PRESENT : TMT_ENUMS_ABSENT;
  tmt_run_log runs = { 0 };
  char *code = tmt_emit_annotated_module(source, width, hint, flags & 4, flags & 8, &length, &checked, &complete,
                                         &script, &property, &runs);
  h = fold_output(h, code, length, &runs, (uint32_t)checked | (uint32_t)complete << 1 | (uint32_t)script << 2 |
                  (uint32_t)property << 3);
  free(code);
  free(runs.items);
  memset(&runs, 0, sizeof runs);
  const unsigned classic = flags & 64 ? 1 : 0;
  code = tmt_lower_runtime(source, width, flags & 16, flags & 32, classic, true, &length, &complete, &runs);
  h = fold_output(h, code, length, &runs, (uint32_t)complete);
  free(code);
  free(runs.items);
  memset(&runs, 0, sizeof runs);
  code = tmt_lower_runtime(source, width, flags & 16, true, classic, false, &length, &complete, &runs);
  h = fold_output(h, code, length, &runs, (uint32_t)complete);
  free(code);
  free(runs.items);
  code = tmt_lower_runtime(source, width, true, true, 2, true, &length, &complete, NULL);
  h = fold_output(h, code, length, NULL, (uint32_t)complete);
  free(code);
  h = fnv1a(h, (uint8_t[]){ (uint8_t)tmt_module_marker(source, width, flags & 128),
                            (uint8_t)tmt_unbound_export(source, width), (uint8_t)tmt_plain_script(source, width),
                            (uint8_t)tmt_leading_directive(source, width),
                            (uint8_t)tmt_leading_triple_slash(source, width) }, 5);
  free(source);
  return h;
}

typedef struct {
  uint8_t *data;
  size_t size;
  const char *path;
} seed_input;

static seed_input read_seed(const char *path) {
  seed_input s = { NULL, 0, path };
  FILE *f = fopen(path, "rb");
  if (!f) return s;
  if (fseek(f, 0, SEEK_END) == 0) {
    long n = ftell(f);
    if (n > 0 && fseek(f, 0, SEEK_SET) == 0) {
      s.data = malloc((size_t)n);
      if (s.data && fread(s.data, 1, (size_t)n, f) == (size_t)n) s.size = (size_t)n;
    }
  }
  fclose(f);
  return s;
}

typedef struct {
  uint32_t site, rule, op_or_mode;
  uint64_t param;
  char label[256];
} mutant_line;

/* Runs one mutant over every seed in this (forked) process, then switches the mutant off and runs
 * the originals again in the same process. */
static int run_mutant(const mutant_line *m, const seed_input *seeds, const uint64_t *expected, size_t nseeds) {
  size_t reached = 0, infected = 0, killed = 0, switch_back_diff = 0;
  const char *first_kill = "-";
  for (size_t i = 0; i < nseeds; i++) {
    spike_rt_begin_run();
    uint64_t got = emit_digest(seeds[i].data, seeds[i].size);
    if (spike_rt_reach_count(m->site)) reached++;
    if (spike_rt_infected()) infected++;
    if (got != expected[i]) {
      if (!killed) first_kill = seeds[i].path;
      killed++;
    }
  }
  spike_rt_set_off();
  for (size_t i = 0; i < nseeds; i++) {
    if (emit_digest(seeds[i].data, seeds[i].size) != expected[i]) switch_back_diff++;
  }
  printf("%u\t%u\t%u\tok\t%zu\t%zu\t%zu\t%zu\t%s\t%s\n", m->site, m->rule, m->op_or_mode, reached, infected, killed,
         switch_back_diff, first_kill, m->label);
  fflush(stdout);
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr, "usage: %s <mutants.tsv> <seed>...\n", argv[0]);
    return 2;
  }
  size_t nseeds = (size_t)(argc - 2);
  seed_input *seeds = calloc(nseeds, sizeof *seeds);
  uint64_t *expected = calloc(nseeds, sizeof *expected);
  if (!seeds || !expected) return 1;

  size_t nondeterministic = 0;
  spike_rt_set_off();
  for (size_t i = 0; i < nseeds; i++) {
    seeds[i] = read_seed(argv[i + 2]);
    expected[i] = emit_digest(seeds[i].data, seeds[i].size);
    if (emit_digest(seeds[i].data, seeds[i].size) != expected[i]) nondeterministic++;
  }
  printf("# original: seeds=%zu nondeterministic=%zu\n", nseeds, nondeterministic);
  printf("# site\trule\top_or_mode\tstatus\treached\tinfected\tkilled\tswitch_back_diff\tfirst_kill\tlabel\n");
  fflush(stdout);

  /* Read every mutant before the first fork: a child that dies through a path that flushes stdio
   * (fflush on an input stream seeks the shared descriptor back) would otherwise rewind the
   * parent's read position, and the parent would read mutants again or read spliced lines. */
  mutant_line *mutants = NULL;
  size_t nmutants = 0, cap = 0;
  FILE *mf = fopen(argv[1], "r");
  if (!mf) return 1;
  char line[1024];
  while (fgets(line, sizeof line, mf)) {
    mutant_line m = { 0 };
    if (sscanf(line, "%u\t%u\t%u\t%llx\t%255[^\n]", &m.site, &m.rule, &m.op_or_mode,
               (unsigned long long *)&m.param, m.label) < 4) continue;
    if (nmutants == cap) {
      cap = cap ? cap * 2 : 64;
      mutant_line *grown = realloc(mutants, cap * sizeof *mutants);
      if (!grown) return 1;
      mutants = grown;
    }
    mutants[nmutants++] = m;
  }
  fclose(mf);

  for (size_t k = 0; k < nmutants; k++) {
    const mutant_line *m = &mutants[k];
    /* A mutant may read out of bounds (ASan aborts) or never finish: one child per mutant. */
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
      alarm(60);
      if (!spike_rt_set_mutant(m->site, m->rule, m->op_or_mode, m->param)) _exit(3);
      _exit(run_mutant(m, seeds, expected, nseeds));
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return 1;
    if (WIFSIGNALED(status) || (WIFEXITED(status) && WEXITSTATUS(status) != 0)) {
      printf("%u\t%u\t%u\t%s%d\t-\t-\t-\t-\t-\t%s\n", m->site, m->rule, m->op_or_mode,
             WIFSIGNALED(status) ? "signal" : "exit", WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status),
             m->label);
      fflush(stdout);
    }
  }
  free(mutants);
  for (size_t i = 0; i < nseeds; i++) free(seeds[i].data);
  free(seeds);
  free(expected);
  return nondeterministic ? 1 : 0;
}
