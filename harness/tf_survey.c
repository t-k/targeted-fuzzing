/*
 * Survey: run every seed against every mutant of a target, with each mutant switched on inside
 * the same process as the original, and classify the mutants. Generalized from spike S3.
 *
 *   tf_survey [-t <seconds per seed>] [-T <max timeouts>] [-s K/N] <mutants.tsv> <seed-list>
 *
 * mutants.tsv: "<id>\t<site>\t<rule>\t<op_or_mode>\t<param hex>\t<label>" per line ("#" comments).
 * seed-list:   one seed path per line.
 *
 * The originals run first, each seed twice (a target that keeps state between runs gives two
 * digests and fails the survey). Seeds whose original run fails are left out and listed. Sites
 * that no seed reaches are recorded, and mutants at those sites are reported without running.
 *
 * Every pass runs in a forked child. When the child dies on a seed (a sanitizer report, a failed
 * property check, a timeout), the parent records that seed and starts a new child at the next one,
 * so every seed is counted for every mutant. The exception: after -T timeouts (default 3, 0: no
 * limit) a mutant's pass stops, since a mutant that hangs on every seed would otherwise take seeds
 * x timeout; its line is followed by "# truncated\t<id>", and its counts are lower bounds.
 *
 * Output, one TSV line per mutant (shard K of N takes every N-th mutant from K-1):
 *   id, site, rule, op_or_mode, param, reached, infected, killed (total), by output, by crash,
 *   by timeout, by sanitizer, up to three killing seed indexes (comma separated, or -), label
 * A "# seeds" line lists the seed indexes left out.
 */
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include "tf_harness.h"
#include "tf_rt.h"
#include "tmt_c_rt.h"

/* Exit codes the sanitizers are told to use (see eval/survey.sh), to tell their reports apart
 * from other crashes. */
#define TF_ASAN_EXIT 86
#define TF_UBSAN_EXIT 87

typedef struct {
  uint8_t *data;
  size_t size;
} seed_input;

typedef struct {
  char id[40];
  uint32_t site, rule, op_or_mode;
  uint64_t param;
  char label[512];
} mutant_line;

enum { SEED_OK = 0, SEED_EXCLUDED = 1 };
enum { KILL_OUTPUT, KILL_CRASH, KILL_TIMEOUT, KILL_SANITIZER, KILL_KINDS };

/* State shared between the parent and the child of one pass. */
typedef struct {
  volatile size_t current; /* seed the child is running */
  volatile bool pass_done; /* set only when child completes the entire seed loop normally */
  size_t reached, infected, killed[KILL_KINDS];
  size_t first_kill[3];
  size_t nkills_listed;
  bool truncated; /* stopped after g_max_timeouts timeouts: the counts are lower bounds */
} pass_state;

static seed_input *g_seeds;
static uint64_t *g_expected;
static uint8_t *g_status;
static uint8_t *g_reached_site; /* shared: sites any seed reached, written by the original pass */
static size_t g_nseeds;
static unsigned g_seed_timeout = 10;
static size_t g_max_timeouts = 3;
static pass_state *g_pass;

static bool read_file(const char *path, seed_input *s) {
  FILE *f = fopen(path, "rb");
  if (!f) return false;
  bool ok = false;
  if (fseek(f, 0, SEEK_END) == 0) {
    long n = ftell(f);
    if (n >= 0 && fseek(f, 0, SEEK_SET) == 0) {
      s->data = malloc(n ? (size_t)n : 1u);
      if (s->data && fread(s->data, 1, (size_t)n, f) == (size_t)n) {
        s->size = (size_t)n;
        ok = true;
      }
    }
  }
  fclose(f);
  return ok;
}

static void note_kill(int kind, size_t seed) {
  g_pass->killed[kind]++;
  if (g_pass->nkills_listed < 3) g_pass->first_kill[g_pass->nkills_listed++] = seed;
}

/* The original pass: each seed twice, observing every site. */
static int child_original(size_t from) {
  for (size_t i = from; i < g_nseeds; i++) {
    g_pass->current = i;
    if (g_status[i] != SEED_OK) continue;
    alarm(g_seed_timeout);
    tf_rt_set_observe();
    tf_rt_begin_run();
    uint64_t first = tf_run_digest(g_seeds[i].data, g_seeds[i].size);
    for (uint32_t s = 0; s < TMT_RT_MAX_SITES; s++)
      if (tf_rt_reach_count(s)) g_reached_site[s] = 1;
    tf_rt_set_off();
    uint64_t second = tf_run_digest(g_seeds[i].data, g_seeds[i].size);
    alarm(0);
    g_expected[i] = first;
    if (first != second) {
      fprintf(stderr, "tf_survey: seed %zu gives different outputs on two runs\n", i);
      _exit(4);
    }
  }
  g_pass->pass_done = true;
  return 0;
}

static int child_mutant(const mutant_line *m, size_t from) {
  if (!tf_rt_set_mutant(m->site, m->rule, m->op_or_mode, m->param)) _exit(3);
  for (size_t i = from; i < g_nseeds; i++) {
    g_pass->current = i;
    if (g_status[i] != SEED_OK) continue;
    alarm(g_seed_timeout);
    tf_rt_begin_run();
    uint64_t got = tf_run_digest(g_seeds[i].data, g_seeds[i].size);
    alarm(0);
    if (tf_rt_reach_count(m->site)) g_pass->reached++;
    if (tf_rt_infected()) g_pass->infected++;
    if (got != g_expected[i]) note_kill(KILL_OUTPUT, i);
  }
  g_pass->pass_done = true;
  return 0;
}

static int kind_of_status(int status, bool watchdog) {
  if (watchdog || (WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM)) return KILL_TIMEOUT;
  if (WIFEXITED(status) && (WEXITSTATUS(status) == TF_ASAN_EXIT || WEXITSTATUS(status) == TF_UBSAN_EXIT))
    return KILL_SANITIZER;
  return KILL_CRASH;
}

static double now_seconds(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

/* Waits for the child, and kills it when its current seed has not changed for twice the seed
 * timeout plus 5 s. The child's own alarm() does not end every hang: a sanitizer report, for
 * example, runs after the seed's code, and a survey shard stopped for an hour there. */
static int wait_child(pid_t pid, int *status, bool *watchdog) {
  const double limit = 2.0 * g_seed_timeout + 5.0;
  size_t last = g_pass->current;
  double since = now_seconds();
  for (;;) {
    pid_t r = waitpid(pid, status, WNOHANG);
    if (r == pid) return 0;
    if (r < 0) return -1;
    size_t cur = g_pass->current;
    double t = now_seconds();
    if (cur != last) {
      last = cur;
      since = t;
    } else if (t - since > limit) {
      fprintf(stderr, "tf_survey: watchdog: seed %zu made no progress for %.0f s; killing the pass\n", cur, t - since);
      kill(pid, SIGKILL);
      if (waitpid(pid, status, 0) < 0) return -1;
      *watchdog = true;
      return 0;
    }
    nanosleep(&(struct timespec){.tv_sec = 0, .tv_nsec = 20000000}, NULL);
  }
}

/* Runs one pass (the original when m is NULL) to the end, restarting after each failing seed.
 * Returns -1 when a child fails outside a seed (setup, nondeterminism). */
static int run_pass(const mutant_line *m) {
  size_t from = 0;
  for (;;) {
    g_pass->current = SIZE_MAX;
    g_pass->pass_done = false;
    fflush(NULL);
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
#ifdef __linux__
      /* A survey stopped by survey.sh's `timeout -s KILL` must not leave a spinning child behind
       * (the watchdog that would kill it dies with the parent). */
      prctl(PR_SET_PDEATHSIG, SIGKILL);
      if (getppid() != parent) _exit(5);
#else
      (void)parent;
#endif
      _exit(m ? child_mutant(m, from) : child_original(from));
    }
    int status = 0;
    bool watchdog = false;
    if (wait_child(pid, &status, &watchdog) < 0) return -1;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && g_pass->pass_done) return 0;
    size_t at = g_pass->current;
    if (at == SIZE_MAX || (WIFEXITED(status) && (WEXITSTATUS(status) == 3 || WEXITSTATUS(status) == 4))) return -1;
    if (m) {
      /* The original passed this seed, and a mutant changes nothing until its site gives a
       * different result, so the site was reached and infected. (A timeout may also come from a
       * loaded host; survey.sh reruns timeouts.) */
      g_pass->reached++;
      g_pass->infected++;
      int kind = kind_of_status(status, watchdog);
      note_kill(kind, at);
      /* A mutant that hangs on every seed would take seeds x timeout: its kill is established. */
      if (kind == KILL_TIMEOUT && g_max_timeouts && g_pass->killed[KILL_TIMEOUT] >= g_max_timeouts) {
        g_pass->truncated = true;
        return 0;
      }
    } else {
      g_status[at] = SEED_EXCLUDED;
    }
    from = at + 1;
  }
}

static void *shared_alloc(size_t n) {
  void *p = mmap(NULL, n ? n : 1u, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
  if (p == MAP_FAILED) {
    perror("mmap");
    exit(1);
  }
  return p;
}

static char *trim_line(char *line) {
  size_t n = strlen(line);
  while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
  return line;
}

int main(int argc, char **argv) {
  unsigned shard_k = 1, shard_n = 1;
  int opt;
  while ((opt = getopt(argc, argv, "t:s:T:")) != -1) {
    if (opt == 't') g_seed_timeout = (unsigned)strtoul(optarg, NULL, 10);
    else if (opt == 'T') g_max_timeouts = (size_t)strtoul(optarg, NULL, 10);
    else if (opt == 's' && sscanf(optarg, "%u/%u", &shard_k, &shard_n) == 2 && shard_k >= 1 && shard_k <= shard_n) {
    } else {
      fprintf(stderr, "usage: %s [-t seconds] [-T max timeouts, 0: no limit] [-s K/N] <mutants.tsv> <seed-list>\n", argv[0]);
      return 2;
    }
  }
  if (argc - optind != 2) {
    fprintf(stderr, "usage: %s [-t seconds] [-T max timeouts, 0: no limit] [-s K/N] <mutants.tsv> <seed-list>\n", argv[0]);
    return 2;
  }
  tf_init_target(&argc, &argv);

  /* Read every seed and mutant before the first fork: see spikes/pulsec/switch.c. */
  FILE *sf = fopen(argv[optind + 1], "r");
  if (!sf) return 1;
  size_t cap = 0;
  char path[4096];
  while (fgets(path, sizeof path, sf)) {
    trim_line(path);
    if (!path[0]) continue;
    if (g_nseeds == cap) {
      cap = cap ? 2 * cap : 256;
      g_seeds = realloc(g_seeds, cap * sizeof *g_seeds);
      if (!g_seeds) return 1;
    }
    seed_input s = { NULL, 0 };
    if (!read_file(path, &s)) {
      fprintf(stderr, "tf_survey: cannot read %s\n", path);
      return 1;
    }
    g_seeds[g_nseeds++] = s;
  }
  fclose(sf);

  mutant_line *mutants = NULL;
  size_t nmutants = 0, mcap = 0, index = 0;
  FILE *mf = fopen(argv[optind], "r");
  if (!mf) return 1;
  char line[2048];
  while (fgets(line, sizeof line, mf)) {
    if (line[0] == '#') continue;
    mutant_line m;
    memset(&m, 0, sizeof m);
    unsigned long long param = 0;
    if (sscanf(trim_line(line), "%39[^\t]\t%u\t%u\t%u\t%llx\t%511[^\n]", m.id, &m.site, &m.rule, &m.op_or_mode, &param,
               m.label) < 5)
      continue;
    m.param = param;
    if (index++ % shard_n != shard_k - 1) continue;
    if (nmutants == mcap) {
      mcap = mcap ? 2 * mcap : 256;
      mutants = realloc(mutants, mcap * sizeof *mutants);
      if (!mutants) return 1;
    }
    mutants[nmutants++] = m;
  }
  fclose(mf);

  g_expected = shared_alloc(g_nseeds * sizeof *g_expected);
  g_status = shared_alloc(g_nseeds);
  g_reached_site = shared_alloc(TMT_RT_MAX_SITES);
  g_pass = shared_alloc(sizeof *g_pass);

  if (run_pass(NULL) != 0) {
    fprintf(stderr, "tf_survey: the original pass failed\n");
    return 1;
  }
  printf("# seeds=%zu excluded=", g_nseeds);
  bool any = false;
  for (size_t i = 0; i < g_nseeds; i++)
    if (g_status[i] != SEED_OK) printf("%s%zu", any ? "," : "", i), any = true;
  printf("%s\n", any ? "" : "-");
  printf("# id\tsite\trule\top_or_mode\tparam\treached\tinfected\tkilled\toutput\tcrash\ttimeout\tsanitizer\tkills\tlabel\n");
  fflush(stdout);

  for (size_t k = 0; k < nmutants; k++) {
    const mutant_line *m = &mutants[k];
    memset(g_pass, 0, sizeof *g_pass);
    if (m->site < TMT_RT_MAX_SITES && g_reached_site[m->site] && run_pass(m) != 0) {
      printf("%s\t%u\t%u\t%u\t%llx\terror\t-\t-\t-\t-\t-\t-\t-\t%s\n", m->id, m->site, m->rule, m->op_or_mode,
             (unsigned long long)m->param, m->label);
      continue;
    }
    size_t total = 0;
    for (int kind = 0; kind < KILL_KINDS; kind++) total += g_pass->killed[kind];
    char kills[64] = "-";
    for (size_t j = 0, len = 0; j < g_pass->nkills_listed; j++)
      len += (size_t)snprintf(kills + len, sizeof kills - len, "%s%zu", j ? "," : "", g_pass->first_kill[j]);
    printf("%s\t%u\t%u\t%u\t%llx\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%s\t%s\n", m->id, m->site, m->rule, m->op_or_mode,
           (unsigned long long)m->param, g_pass->reached, g_pass->infected, total, g_pass->killed[KILL_OUTPUT],
           g_pass->killed[KILL_CRASH], g_pass->killed[KILL_TIMEOUT], g_pass->killed[KILL_SANITIZER], kills, m->label);
    if (g_pass->truncated) printf("# truncated\t%s\n", m->id);
    fflush(stdout);
  }
  free(mutants);
  return 0;
}
