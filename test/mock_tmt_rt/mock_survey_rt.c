/* Minimal self-contained runtime stub for standalone CI survey watchdog/timeout-cap tests. */
#include "tf_rt.h"
#include "tmt_c_rt.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static uint32_t g_active_site = UINT32_MAX;
static uint32_t g_active_rule = 0;
static uint32_t g_active_op = 0;
static uint64_t g_reach[TMT_RT_MAX_SITES];
static bool g_infected = false;

void tf_rt_clear_mutant(void) {
  g_active_site = UINT32_MAX;
  g_active_rule = 0;
  g_active_op = 0;
}

void tf_rt_set_off(void) { tf_rt_clear_mutant(); }
void tf_rt_set_observe(void) { tf_rt_clear_mutant(); }

int tf_rt_set_mutant(uint32_t site, uint32_t rule, uint32_t op_or_mode, uint64_t param) {
  (void)param;
  if (site >= TMT_RT_MAX_SITES) return 0;
  g_active_site = site;
  g_active_rule = rule;
  g_active_op = op_or_mode;
  return 1;
}

void tf_rt_begin_run(void) {
  memset(g_reach, 0, sizeof g_reach);
  g_infected = false;
}

uint64_t tf_rt_reach_count(uint32_t site) {
  return site < TMT_RT_MAX_SITES ? g_reach[site] : 0u;
}

bool tf_rt_infected(void) { return g_infected; }

static int eval_u32(uint32_t lhs, uint32_t rhs, uint32_t op) {
  switch (op) {
    case 1u: return lhs < rhs;
    case 2u: return lhs <= rhs;
    case 3u: return lhs > rhs;
    case 4u: return lhs >= rhs;
    case 5u: return lhs == rhs;
    case 6u: return lhs != rhs;
    default: return 0;
  }
}

int tmt_rt_cmp_u32(uint32_t site, uint32_t lhs, uint32_t rhs, uint32_t op) {
  if (site < TMT_RT_MAX_SITES) g_reach[site]++;
  int orig = eval_u32(lhs, rhs, op);
  if (site == g_active_site && g_active_rule == 1u) {
    int mut = eval_u32(lhs, rhs, g_active_op);
    if (mut != orig) g_infected = true;
    return mut;
  }
  return orig;
}
