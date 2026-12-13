module TfBandit

(*
 * Formal specification and verification of the two-arm adaptive bandit
 * (harness/tf_bandit.c, docs/design.md section 4.5):
 *   - Nonzero share invariant: i2s_pct always stays in [5, 80].
 *   - Monotone adaptation: if I2S strictly outperforms generic, share increases
 *     (or stays at max); if I2S has zero rewards or trails generic, share decreases
 *     (or stays at min).
 *)

let min_pct : nat = 5
let init_pct : nat = 25
let max_pct : nat = 80

type share = p:nat{min_pct <= p /\ p <= max_pct}

let clamp_share (x:int) : share =
  if x < min_pct then min_pct
  else if x > max_pct then max_pct
  else x

let choose_arm (p:share) (seed:nat) : arm:nat{arm = 0 \/ arm = 1} =
  if seed % 100 < p then 1 else 0

let update_share (p:share) (p0 p1 r0 r1:nat) : share =
  let lhs_i2s = r1 * (p0 + 1) in
  let rhs_gen = r0 * (p1 + 1) in
  if r1 > 0 && lhs_i2s > rhs_gen then
    if p + 15 > max_pct then max_pct else p + 15
  else if r1 = 0 || lhs_i2s < rhs_gen then
    if p > min_pct + 10 then p - 10 else min_pct
  else
    p

(* Lemma 1: Both arms always have a strictly positive probability of selection. *)
let lemma_nonzero_both_arms (p:share)
  : Lemma (ensures choose_arm p 0 = 1 /\ choose_arm p 99 = 0)
  = ()

(* Lemma 2: Update preserves [min_pct, max_pct] and moves upward when I2S wins. *)
let lemma_i2s_wins_increases (p:share) (p0 p1 r0 r1:nat)
  : Lemma (requires r1 > 0 /\ r1 * (p0 + 1) > r0 * (p1 + 1))
          (ensures update_share p p0 p1 r0 r1 >= p /\
                   (p < max_pct ==> update_share p p0 p1 r0 r1 > p))
  = ()

(* Lemma 3: When I2S has zero rewards, share strictly decreases until min_pct. *)
let lemma_i2s_zero_decays (p:share) (p0 p1 r0:nat)
  : Lemma (ensures update_share p p0 p1 r0 0 <= p /\
                   (p > min_pct ==> update_share p p0 p1 r0 0 < p))
  = ()

(* Lemma 4: Even with positive rewards, if I2S trails generic, share decreases until min_pct. *)
let lemma_i2s_trails_decays (p:share) (p0 p1 r0 r1:nat)
  : Lemma (requires r1 * (p0 + 1) < r0 * (p1 + 1))
          (ensures update_share p p0 p1 r0 r1 <= p /\
                   (p > min_pct ==> update_share p p0 p1 r0 r1 < p))
  = ()
