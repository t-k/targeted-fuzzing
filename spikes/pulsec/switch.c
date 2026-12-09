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

#include "emit_digest.h"
#include "spike_rt.h"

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
