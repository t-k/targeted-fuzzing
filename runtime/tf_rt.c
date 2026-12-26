/*
 * Probe runtime for the TMT-C probe ABI v1. See tf_rt.h.
 *
 * All integer comparisons are evaluated on order-preserving ranks (tmt_rt_rank_i64 from TMT-C's
 * PAL-verified core for signed values, the value itself for unsigned ones), so one code path
 * serves every integer domain.
 */
#include "tf_rt.h"

#include <string.h>

#include "TfInfect.h"
#include "tmt_c_rt.h"

/* libFuzzer's registration hooks, the ones a -fsanitize-coverage=inline-8bit-counters,pc-table
 * module constructor calls. Each call pair registers one module; counters and PC table must have
 * the same length and be registered back to back so libFuzzer pairs them. */
void __sanitizer_cov_8bit_counters_init(uint8_t *start, uint8_t *stop);
void __sanitizer_cov_pcs_init(const uintptr_t *pcs_beg, const uintptr_t *pcs_end);

enum { MODE_OFF, MODE_OBSERVE, MODE_MUTANT };

#define TF_COUNTERS (TF_MAX_TARGETS * TF_BANKS * TF_LEVELS)

static uint8_t g_counters[TF_COUNTERS];
static uintptr_t g_pcs[2u * TF_COUNTERS];
static uint8_t g_prop_counters[TF_PROP_COUNTERS];
static uintptr_t g_prop_pcs[2u * TF_PROP_COUNTERS];

static int g_mode = MODE_OFF;
static bool g_feedback = false;
static bool g_prop_feedback = false;
static int g_prop_phase = 0; /* 0=off, 1=orig, 2=mutant */
static uint32_t g_prop_target_site = UINT32_MAX;
static bool g_prop_armed = false;
static bool g_prop_truncated = false;
static uint32_t g_prop_orig[TF_PROP_TRACE_CAP];
static uint32_t g_prop_orig_len = 0;
static uint32_t g_prop_mut[TF_PROP_TRACE_CAP];
static uint32_t g_prop_mut_len = 0;
static tmt_rt_mutant_spec g_mutant;
static uint32_t g_registered_sites = 0;

static uint8_t g_slot_of_site[TMT_RT_MAX_SITES]; /* target slot + 1, 0 when not a target */
static uint32_t g_target_count = 0;

typedef struct {
  bool set;
  uint32_t rule, op_or_mode;
  uint64_t param;
} target_mutant;
static target_mutant g_target_mutant[TF_MAX_TARGETS];

static uint32_t g_run_gen = 1;
static uint32_t g_reach_gen[TMT_RT_MAX_SITES];
static uint64_t g_reach_count[TMT_RT_MAX_SITES];
static int8_t g_best_level[TF_MAX_TARGETS];
static bool g_infected = false;
static tf_obs g_obs[TF_MAX_TARGETS][TF_MAX_OBS];
static uint32_t g_obs_count[TF_MAX_TARGETS];

uint32_t tmt_rt_fast_active_site = TMT_RT_FAST_OFF;

__attribute__((constructor)) static void tf_rt_register_counters(void) {
  memset(g_best_level, -1, sizeof g_best_level);
  for (size_t i = 0; i < TF_COUNTERS; i++) {
    /* Distinct non-zero fake PCs. libFuzzer only symbolizes them when asked to print PCs. */
    g_pcs[2u * i] = (uintptr_t)&g_counters[i];
    g_pcs[2u * i + 1u] = i % TF_LEVELS == 0 ? 1u : 0u; /* flag 1: function entry */
  }
  __sanitizer_cov_8bit_counters_init(g_counters, g_counters + TF_COUNTERS);
  __sanitizer_cov_pcs_init(g_pcs, g_pcs + 2u * TF_COUNTERS);
  for (size_t i = 0; i < TF_PROP_COUNTERS; i++) {
    g_prop_pcs[2u * i] = (uintptr_t)&g_prop_counters[i];
    g_prop_pcs[2u * i + 1u] = (i == 0) ? 1u : 0u;
  }
  __sanitizer_cov_8bit_counters_init(g_prop_counters, g_prop_counters + TF_PROP_COUNTERS);
  __sanitizer_cov_pcs_init(g_prop_pcs, g_prop_pcs + 2u * TF_PROP_COUNTERS);
}

void tf_rt_set_off(void) {
  g_mode = MODE_OFF;
  memset(&g_mutant, 0, sizeof g_mutant);
  __atomic_store_n(&tmt_rt_fast_active_site, TMT_RT_FAST_OFF, __ATOMIC_RELEASE);
}

void tf_rt_set_observe(void) {
  g_mode = MODE_OBSERVE;
  memset(&g_mutant, 0, sizeof g_mutant);
  __atomic_store_n(&tmt_rt_fast_active_site, TMT_RT_FAST_SLOWPATH, __ATOMIC_RELEASE);
}

void tf_rt_set_observe_site(uint32_t site) {
  g_mode = MODE_OBSERVE;
  memset(&g_mutant, 0, sizeof g_mutant);
  __atomic_store_n(&tmt_rt_fast_active_site, site < TMT_RT_MAX_SITES ? site : TMT_RT_FAST_SLOWPATH, __ATOMIC_RELEASE);
}

int tf_rt_set_mutant(uint32_t site, uint32_t rule, uint32_t op_or_mode, uint64_t param) {
  if (site >= TMT_RT_MAX_SITES || ((rule < TMT_RULE_CMP_BOUNDARY || rule > TMT_RULE_PR_REVERT) && rule != TF_RULE_FLIP)) {
    return 0;
  }
  memset(&g_mutant, 0, sizeof g_mutant);
  g_mutant.active = 1;
  g_mutant.site_id = site;
  g_mutant.rule = rule;
  g_mutant.op_or_mode = op_or_mode;
  g_mutant.param_u64 = param;
  g_mode = MODE_MUTANT;
  __atomic_store_n(&tmt_rt_fast_active_site, site, __ATOMIC_RELEASE);
  return 1;
}

int tf_rt_add_target(uint32_t site) {
  if (site >= TMT_RT_MAX_SITES || g_target_count >= TF_MAX_TARGETS) return 0;
  if (!g_slot_of_site[site]) g_slot_of_site[site] = (uint8_t)(++g_target_count);
  return 1;
}

int tf_rt_set_target_mutant(uint32_t site, uint32_t rule, uint32_t op_or_mode, uint64_t param) {
  if (site >= TMT_RT_MAX_SITES || !g_slot_of_site[site]) return 0;
  g_target_mutant[g_slot_of_site[site] - 1u] = (target_mutant){ true, rule, op_or_mode, param };
  return 1;
}

void tf_rt_enable_feedback(bool on) { g_feedback = on; }

void tf_rt_enable_prop_feedback(bool on) { g_prop_feedback = on; }

void tf_rt_begin_prop_orig(uint32_t target_site) {
  tf_rt_begin_run();
  g_prop_phase = 1;
  g_prop_target_site = target_site;
  g_prop_armed = false;
  g_prop_truncated = false;
  g_prop_orig_len = 0;
  g_prop_mut_len = 0;
  g_mode = MODE_OBSERVE;
  memset(&g_mutant, 0, sizeof g_mutant);
  __atomic_store_n(&tmt_rt_fast_active_site, TMT_RT_FAST_SLOWPATH, __ATOMIC_RELEASE);
}

void tf_rt_begin_prop_mutant(uint32_t target_site) {
  tf_rt_begin_run();
  g_prop_phase = 2;
  g_prop_target_site = target_site;
  g_prop_armed = false;
  g_prop_mut_len = 0;
  /* Keep active mutant spec while observing every site via slowpath. */
  __atomic_store_n(&tmt_rt_fast_active_site, TMT_RT_FAST_SLOWPATH, __ATOMIC_RELEASE);
}

void tf_rt_cancel_prop(void) {
  g_prop_phase = 0;
  g_prop_armed = false;
}

bool tf_rt_prop_truncated(void) { return g_prop_truncated; }

static void prop_record(uint32_t site, int outcome) {
  if (g_prop_phase == 0) return;
  if (site == g_prop_target_site) {
    /* Arm downstream recording once the target site executes; exclude target_site itself. */
    g_prop_armed = true;
    return;
  }
  if (!g_prop_armed) return;
  uint32_t entry = (site << 1) | (uint32_t)(outcome != 0);
  if (g_prop_phase == 1) {
    if (g_prop_orig_len < TF_PROP_TRACE_CAP) {
      g_prop_orig[g_prop_orig_len++] = entry;
    } else {
      g_prop_truncated = true;
    }
  } else if (g_prop_phase == 2) {
    if (g_prop_mut_len < TF_PROP_TRACE_CAP) {
      g_prop_mut[g_prop_mut_len++] = entry;
    } else {
      g_prop_truncated = true;
    }
  }
}

static void prop_note_div(uint32_t entry, uint32_t *divs, uint32_t *first_div_site) {
  uint32_t s = entry >> 1;
  if (*first_div_site == UINT32_MAX) *first_div_site = s;
  ++(*divs);
  if (g_prop_feedback) {
    /* Distinct downstream diverging site slot (first 384 counters). */
    uint32_t slot = (s * UINT32_C(2654435761)) % 384u;
    if (g_prop_counters[slot] < 255u) ++g_prop_counters[slot];
  }
}

uint32_t tf_rt_finish_prop(void) {
  g_prop_phase = 0;
  g_prop_armed = false;
  uint32_t i = 0, j = 0;
  uint32_t divs = 0;
  uint32_t first_div_site = UINT32_MAX;
  const uint32_t resync_win = 8u;
  while (i < g_prop_orig_len && j < g_prop_mut_len) {
    if (g_prop_orig[i] == g_prop_mut[j]) {
      ++i;
      ++j;
      continue;
    }
    /* Bounded lookahead to resynchronize after inserted/skipped comparisons. */
    uint32_t match_k = 0;
    int match_side = 0; /* 1: extra in mut, 2: extra in orig */
    for (uint32_t k = 1u; k <= resync_win; ++k) {
      if (j + k < g_prop_mut_len && g_prop_orig[i] == g_prop_mut[j + k]) {
        match_k = k;
        match_side = 1;
        break;
      }
      if (i + k < g_prop_orig_len && g_prop_orig[i + k] == g_prop_mut[j]) {
        match_k = k;
        match_side = 2;
        break;
      }
    }
    if (match_side == 1) {
      for (uint32_t k = 0; k < match_k; ++k) prop_note_div(g_prop_mut[j + k], &divs, &first_div_site);
      j += match_k;
    } else if (match_side == 2) {
      for (uint32_t k = 0; k < match_k; ++k) prop_note_div(g_prop_orig[i + k], &divs, &first_div_site);
      i += match_k;
    } else {
      prop_note_div(g_prop_mut[j], &divs, &first_div_site);
      ++i;
      ++j;
    }
  }
  while (i < g_prop_orig_len) {
    prop_note_div(g_prop_orig[i++], &divs, &first_div_site);
  }
  while (j < g_prop_mut_len) {
    prop_note_div(g_prop_mut[j++], &divs, &first_div_site);
  }
  if (divs > 0 && g_prop_feedback) {
    /* Log2 divergence depth bucket in the remaining 128 counters. */
    uint32_t depth_b = 0;
    uint32_t tmp = divs;
    while (tmp > 1u && depth_b < 15u) {
      tmp >>= 1;
      ++depth_b;
    }
    uint32_t fslot = (first_div_site == UINT32_MAX) ? 0u : ((first_div_site % 8u) * 16u + depth_b);
    uint32_t cidx = 384u + (fslot % 128u);
    if (g_prop_counters[cidx] < 255u) ++g_prop_counters[cidx];
  }
  return divs;
}

void tf_rt_begin_run(void) {
  g_run_gen++;
  if (g_run_gen == 0u) {
    memset(g_reach_gen, 0, sizeof g_reach_gen);
    g_run_gen = 1u;
  }
  g_infected = false;
  memset(g_best_level, -1, sizeof g_best_level);
  memset(g_obs_count, 0, sizeof g_obs_count);
}

size_t tf_rt_observations(uint32_t site, tf_obs *out, size_t max) {
  if (site >= TMT_RT_MAX_SITES || !g_slot_of_site[site]) return 0;
  uint32_t slot = g_slot_of_site[site] - 1u;
  size_t n = g_obs_count[slot] < max ? g_obs_count[slot] : max;
  memcpy(out, g_obs[slot], n * sizeof *out);
  return n;
}

uint64_t tf_rt_reach_count(uint32_t site) {
  return site < TMT_RT_MAX_SITES && g_reach_gen[site] == g_run_gen ? g_reach_count[site] : 0;
}

bool tf_rt_infected(void) { return g_infected; }

int tf_rt_best_level(uint32_t site) {
  if (site >= TMT_RT_MAX_SITES || !g_slot_of_site[site]) return -1;
  return g_best_level[g_slot_of_site[site] - 1u];
}

uint32_t tf_rt_registered_sites(void) { return g_registered_sites; }

void tmt_rt_register_build(uint64_t build_id, uint32_t site_count) {
  (void)build_id;
  if (site_count > g_registered_sites) g_registered_sites = site_count;
}

static void note_reach(uint32_t site) {
  if (site >= TMT_RT_MAX_SITES) return;
  if (g_reach_gen[site] != g_run_gen) {
    g_reach_gen[site] = g_run_gen;
    g_reach_count[site] = 0;
  }
  g_reach_count[site]++;
}

/* Records the operands at a target site and writes the closeness to the counters. The distance
 * is to the infection set of the target's mutant (TfInfect), or to rhs without a mutant. */
static void feed_distance(uint32_t site, uint32_t dom, uint32_t op, uint64_t lr, uint64_t rr, uint64_t dmin,
                          uint64_t dmax, uint64_t (*rank_param)(uint64_t)) {
  uint8_t slot1 = g_slot_of_site[site];
  if (!slot1) return;
  uint32_t slot = slot1 - 1u;
  uint64_t target = rr, d;
  const target_mutant *m = &g_target_mutant[slot];
  if (m->set) {
    TfInfect_ivs set = TfInfect_infect_set(m->rule, m->op_or_mode, op, rr, rank_param(m->param), dmin, dmax);
    if (set.n == 0) return; /* this mutant cannot change the comparison for this rhs */
    d = TfInfect_distance(lr, set);
    target = TfInfect_nearest(lr, set);
  } else {
    d = lr > rr ? lr - rr : rr - lr;
  }
  uint32_t n = g_obs_count[slot];
  bool seen = false;
  for (uint32_t i = 0; i < n && !seen; i++) seen = g_obs[slot][i].lhs_rank == lr && g_obs[slot][i].rhs_rank == rr;
  if (!seen && n < TF_MAX_OBS) {
    g_obs[slot][n] = (tf_obs){ lr, rr, target, dom };
    g_obs_count[slot] = n + 1u;
  }
  unsigned lg = d == 0 ? 64u : (unsigned)__builtin_clzll(d);
  unsigned hm = 64u - (unsigned)__builtin_popcountll(lr ^ target);
  if ((int)lg > g_best_level[slot]) g_best_level[slot] = (int8_t)lg;
  if (!g_feedback) return;
  g_counters[(slot * TF_BANKS + 0u) * TF_LEVELS + lg] = 1;
  g_counters[(slot * TF_BANKS + 1u) * TF_LEVELS + hm] = 1;
}

static int eval_rank(uint32_t op, uint64_t l, uint64_t r) {
  switch (op) {
    case TMT_OP_LT: return l < r;
    case TMT_OP_LE: return l <= r;
    case TMT_OP_GT: return l > r;
    case TMT_OP_GE: return l >= r;
    case TMT_OP_EQ: return l == r;
    case TMT_OP_NE: return l != r;
    default: return 0;
  }
}

/* The mutated result at the active site, on ranks. dmin/dmax are the domain's rank bounds. */
static int mutant_result(uint32_t op, uint64_t lr, uint64_t rr, uint64_t dmin, uint64_t dmax,
                         uint64_t (*rank_param)(uint64_t), int orig) {
  switch (g_mutant.rule) {
    case TMT_RULE_CMP_BOUNDARY:
    case TMT_RULE_CMP_NEGATION:
      return eval_rank(g_mutant.op_or_mode, lr, rr);
    case TMT_RULE_INT_THRESHOLD:
      return eval_rank(op, lr, rank_param(g_mutant.param_u64));
    case TMT_RULE_CMP_MARGIN:
      if (g_mutant.op_or_mode == 1u) return rr == dmin ? orig : eval_rank(op, lr, rr - 1u);
      if (g_mutant.op_or_mode == 2u) return rr == dmax ? orig : eval_rank(op, lr, rr + 1u);
      return orig;
    default:
      return orig;
  }
}

/* TF_RULE_FLIP at the active site: call after note_reach, so the reach count is this evaluation's index. */
static int flip_result(uint32_t site, int orig) {
  uint64_t k = g_mutant.param_u64;
  return k == 0u || g_reach_count[site] == k ? !orig : orig;
}

static uint64_t rank_param_i32(uint64_t p) { return tmt_rt_rank_i64((int64_t)(int32_t)(int64_t)p); }
static uint64_t rank_param_i64(uint64_t p) { return tmt_rt_rank_i64((int64_t)p); }
static uint64_t rank_param_u32(uint64_t p) { return (uint64_t)(uint32_t)p; }
static uint64_t rank_param_u64(uint64_t p) { return p; }

static int probe_int(uint32_t site, uint32_t dom, uint32_t op, uint64_t lr, uint64_t rr, uint64_t dmin, uint64_t dmax,
                     uint64_t (*rank_param)(uint64_t)) {
  int orig = eval_rank(op, lr, rr);
  if (g_mode == MODE_OFF) return orig;
  note_reach(site);
  if (g_mode == MODE_OBSERVE) {
    if (site < TMT_RT_MAX_SITES) feed_distance(site, dom, op, lr, rr, dmin, dmax, rank_param);
    prop_record(site, orig);
    return orig;
  }
  if (site != g_mutant.site_id) {
    prop_record(site, orig);
    return orig;
  }
  int res = g_mutant.rule == TF_RULE_FLIP ? flip_result(site, orig) : mutant_result(op, lr, rr, dmin, dmax, rank_param, orig);
  if (res != orig) g_infected = true;
  prop_record(site, res);
  return res;
}

#define I32_MIN_RANK 0x7FFFFFFF80000000ULL /* tmt_rt_rank_i64(INT32_MIN) */
#define I32_MAX_RANK 0x800000007FFFFFFFULL /* tmt_rt_rank_i64(INT32_MAX) */

int tmt_rt_cmp_i32(uint32_t site, int32_t lhs, int32_t rhs, uint32_t op) {
  return probe_int(site, TMT_DOM_I32, op, tmt_rt_rank_i64(lhs), tmt_rt_rank_i64(rhs), I32_MIN_RANK, I32_MAX_RANK,
                   rank_param_i32);
}

int tmt_rt_cmp_u32(uint32_t site, uint32_t lhs, uint32_t rhs, uint32_t op) {
  return probe_int(site, TMT_DOM_U32, op, lhs, rhs, 0u, UINT32_MAX, rank_param_u32);
}

int tmt_rt_cmp_i64(uint32_t site, int64_t lhs, int64_t rhs, uint32_t op) {
  return probe_int(site, TMT_DOM_I64, op, tmt_rt_rank_i64(lhs), tmt_rt_rank_i64(rhs), 0u, UINT64_MAX, rank_param_i64);
}

int tmt_rt_cmp_u64(uint32_t site, uint64_t lhs, uint64_t rhs, uint32_t op) {
  return probe_int(site, TMT_DOM_U64, op, lhs, rhs, 0u, UINT64_MAX, rank_param_u64);
}

static int eval_f64(uint32_t op, double l, double r) {
  switch (op) {
    case TMT_OP_LT: return l < r;
    case TMT_OP_LE: return l <= r;
    case TMT_OP_GT: return l > r;
    case TMT_OP_GE: return l >= r;
    case TMT_OP_EQ: return l == r;
    case TMT_OP_NE: return l != r;
    default: return 0;
  }
}

int tmt_rt_cmp_f64(uint32_t site, double lhs, double rhs, uint32_t op) {
  int orig = eval_f64(op, lhs, rhs);
  if (g_mode == MODE_OFF) return orig;
  note_reach(site);
  if (g_mode != MODE_MUTANT || site != g_mutant.site_id) {
    prop_record(site, orig);
    return orig;
  }
  int res = orig;
  if (g_mutant.rule == TF_RULE_FLIP) {
    res = flip_result(site, orig);
  } else if (g_mutant.rule == TMT_RULE_CMP_BOUNDARY || g_mutant.rule == TMT_RULE_CMP_NEGATION) {
    res = eval_f64(g_mutant.op_or_mode, lhs, rhs);
  }
  if (res != orig) g_infected = true;
  prop_record(site, res);
  return res;
}

int tmt_rt_cmp_ptr(uint32_t site, const void *lhs, const void *rhs, uint32_t op) {
  int orig = op == TMT_OP_EQ ? lhs == rhs : op == TMT_OP_NE ? lhs != rhs : 0;
  if (g_mode == MODE_OFF) return orig;
  note_reach(site);
  if (g_mode != MODE_MUTANT || site != g_mutant.site_id) {
    prop_record(site, orig);
    return orig;
  }
  int res = orig;
  if (g_mutant.rule == TF_RULE_FLIP) res = flip_result(site, orig);
  else if (g_mutant.rule == TMT_RULE_CMP_NEGATION) res = !orig;
  if (res != orig) g_infected = true;
  prop_record(site, res);
  return res;
}

uint32_t tmt_rt_logic_mode(uint32_t site) {
  if (g_mode == MODE_OFF) return 0u;
  note_reach(site);
  if (g_prop_phase != 0 && site == g_prop_target_site) g_prop_armed = true;
  if (g_mode != MODE_MUTANT || site != g_mutant.site_id || g_mutant.rule == TF_RULE_FLIP) return 0u;
  /* A logical mutant always takes effect when reached; whether the result changes is decided
   * by the instrumented expression, which this runtime does not see. */
  g_infected = true;
  return g_mutant.op_or_mode;
}

void tmt_rt_mark_reached(uint32_t site) { (void)tmt_rt_logic_mode(site); }
