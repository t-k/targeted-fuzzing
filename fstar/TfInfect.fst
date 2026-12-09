module TfInfect

(* Where a TMT-C probe mutant changes the result of its comparison (docs/design.md, 4.5).

   Values are order-preserving ranks in [dmin, dmax] (the runtime maps every integer domain to
   U64 ranks; see runtime/tf_rt.c). For a site comparing `x op y`, a mutant gives a different
   result exactly when the left operand x lies in a set of at most three intervals, computed here
   from the right operand y. The runtime uses the set for branch-distance feedback, and the
   input-to-state mutator writes a point of it into the input.

   The mutant semantics are those of runtime/tf_rt.c (mutant_result), which follow TMT-C's runtime:
     boundary, negation   compare with the replacement operator `mop`
     threshold            compare x with the replacement constant `param` instead of y
     margin               compare x with y - 1 (mop 1) or y + 1 (mop 2), keeping the original
                          result where that would leave the domain *)

module U32 = FStar.UInt32
module U64 = FStar.UInt64
module T = TmtCTypes
module I = TmtCInterval

let valid_op (op: U32.t) : bool = U32.gte op 1ul && U32.lte op 6ul

(* ---- Specification ---------------------------------------------------------------------- *)

(* The mutant's comparison, on mathematical integers. *)
let mutated_spec (rule mop op: U32.t) (x y param dmin dmax: int) : bool =
  let orig = I.eval_cmp_spec op x y in
  if rule = T.rule_cmp_boundary || rule = T.rule_cmp_negation then I.eval_cmp_spec mop x y
  else if rule = T.rule_int_threshold then I.eval_cmp_spec op x param
  else if rule = T.rule_cmp_margin then
    (if mop = 1ul then (if y = dmin then orig else I.eval_cmp_spec op x (y - 1))
     else if mop = 2ul then (if y = dmax then orig else I.eval_cmp_spec op x (y + 1))
     else orig)
  else orig

let infects_spec (rule mop op: U32.t) (x y param dmin dmax: int) : bool =
  mutated_spec rule mop op x y param dmin dmax <> I.eval_cmp_spec op x y

(* ---- Interval sets ---------------------------------------------------------------------- *)

(* Up to three closed intervals; slot i is present when i < n. *)
type ivs = {
  n: U32.t;
  lo0: U64.t; hi0: U64.t;
  lo1: U64.t; hi1: U64.t;
  lo2: U64.t; hi2: U64.t
}

let in_iv (x: int) (lo hi: U64.t) : bool = U64.v lo <= x && x <= U64.v hi

let mem (x: int) (s: ivs) : bool =
  (U32.v s.n >= 1 && in_iv x s.lo0 s.hi0) ||
  (U32.v s.n >= 2 && in_iv x s.lo1 s.hi1) ||
  (U32.v s.n >= 3 && in_iv x s.lo2 s.hi2)

let empty : ivs = { n = 0ul; lo0 = 0UL; hi0 = 0UL; lo1 = 0UL; hi1 = 0UL; lo2 = 0UL; hi2 = 0UL }

(* Adds [lo, hi] when it is not empty. *)
let add (s: ivs) (lo hi: U64.t) : ivs =
  if U64.gt lo hi || U32.gte s.n 3ul then s
  else if s.n = 0ul then { s with n = 1ul; lo0 = lo; hi0 = hi }
  else if s.n = 1ul then { s with n = 2ul; lo1 = lo; hi1 = hi }
  else { s with n = 3ul; lo2 = lo; hi2 = hi }

let add_mem (s: ivs) (lo hi: U64.t) (x: int)
  : Lemma (requires U32.v s.n < 3)
          (ensures mem x (add s lo hi) <==> (mem x s || in_iv x lo hi))
  = ()

(* ---- Same right operand, different operator (boundary, negation) ------------------------- *)

(* x < y, x = y and x > y each give one result per operator. *)
let eval_by_class (op: U32.t) (x y: int)
  : Lemma (requires valid_op op)
          (ensures I.eval_cmp_spec op x y ==
                   (if x < y then I.op_on_below op else if x = y then I.op_on_eq op else I.op_on_above op))
  = ()

(* The x in [dmin, dmax] where `x op y` and `x mop y` differ. *)
let differ_ops (op mop: U32.t) (y dmin dmax: U64.t) : ivs =
  let s = empty in
  let s = if I.op_on_below op <> I.op_on_below mop && U64.gt y dmin then add s dmin (U64.sub y 1UL) else s in
  let s = if I.op_on_eq op <> I.op_on_eq mop then add s y y else s in
  if I.op_on_above op <> I.op_on_above mop && U64.lt y dmax then add s (U64.add y 1UL) dmax else s

let differ_ops_sound (op mop: U32.t) (y dmin dmax: U64.t) (x: int)
  : Lemma (requires valid_op op /\ valid_op mop /\ U64.v dmin <= x /\ x <= U64.v dmax /\
                    U64.v dmin <= U64.v y /\ U64.v y <= U64.v dmax)
          (ensures mem x (differ_ops op mop y dmin dmax) <==>
                   I.eval_cmp_spec op x (U64.v y) <> I.eval_cmp_spec mop x (U64.v y))
  = eval_by_class op x (U64.v y);
    eval_by_class mop x (U64.v y)

(* ---- Same operator, different right operand (threshold, margin) -------------------------- *)

let umin (a b: U64.t) : U64.t = if U64.lt a b then a else b
let umax (a b: U64.t) : U64.t = if U64.lt a b then b else a

(* The x where `x op a` and `x op b` differ. *)
let band (op: U32.t) (a b: U64.t) : ivs =
  if a = b then empty
  else
    let lo = umin a b in
    let hi = umax a b in
    (* x < a vs x < b, and x >= a vs x >= b, differ for lo <= x < hi; <= and > for lo < x <= hi. *)
    if op = T.op_lt || op = T.op_ge then add empty lo (U64.sub hi 1UL)
    else if op = T.op_le || op = T.op_gt then add empty (U64.add lo 1UL) hi
    else if op = T.op_eq || op = T.op_ne then add (add empty a a) b b
    else empty

let band_sound (op: U32.t) (a b: U64.t) (x: int)
  : Lemma (requires valid_op op)
          (ensures mem x (band op a b) <==> I.eval_cmp_spec op x (U64.v a) <> I.eval_cmp_spec op x (U64.v b))
  = if a = b then ()
    else begin
      let lo = umin a b in
      let hi = umax a b in
      let l = U64.v lo in
      let h = U64.v hi in
      assert (l < h);
      assert ((U64.v a = l /\ U64.v b = h) \/ (U64.v a = h /\ U64.v b = l));
      if op = T.op_lt || op = T.op_ge then begin
        add_mem empty lo (U64.sub hi 1UL) x;
        assert (I.eval_cmp_spec op x l <> I.eval_cmp_spec op x h <==> (l <= x /\ x <= h - 1))
      end
      else if op = T.op_le || op = T.op_gt then begin
        add_mem empty (U64.add lo 1UL) hi x;
        assert (I.eval_cmp_spec op x l <> I.eval_cmp_spec op x h <==> (l + 1 <= x /\ x <= h))
      end
      else begin
        add_mem empty a a x;
        add_mem (add empty a a) b b x
      end
    end

(* ---- The infection set ------------------------------------------------------------------- *)

let infect_set (rule mop op: U32.t) (y param dmin dmax: U64.t) : ivs =
  if not (valid_op op) then empty
  else if rule = T.rule_cmp_boundary || rule = T.rule_cmp_negation then
    (if valid_op mop then differ_ops op mop y dmin dmax else empty)
  else if rule = T.rule_int_threshold then band op y param
  else if rule = T.rule_cmp_margin then
    (if mop = 1ul then (if U64.lte y dmin then empty else band op y (U64.sub y 1UL))
     else if mop = 2ul then (if U64.gte y dmax then empty else band op y (U64.add y 1UL))
     else empty)
  else empty

(* Theorem: for operands in the domain, x is in the infection set exactly when the mutant changes
   the comparison's result. (A replacement operator outside 1..6 evaluates to false in the
   runtime, which this set does not model; TMT-C never generates one.) *)
let infect_set_sound (rule mop op: U32.t) (y param dmin dmax: U64.t) (x: int)
  : Lemma (requires valid_op op /\ (rule = T.rule_cmp_boundary \/ rule = T.rule_cmp_negation ==> valid_op mop) /\
                    U64.v dmin <= x /\ x <= U64.v dmax /\ U64.v dmin <= U64.v y /\ U64.v y <= U64.v dmax)
          (ensures mem x (infect_set rule mop op y param dmin dmax) <==>
                   infects_spec rule mop op x (U64.v y) (U64.v param) (U64.v dmin) (U64.v dmax))
  = if rule = T.rule_cmp_boundary || rule = T.rule_cmp_negation then differ_ops_sound op mop y dmin dmax x
    else if rule = T.rule_int_threshold then band_sound op y param x
    else if rule = T.rule_cmp_margin then
      (if mop = 1ul && U64.gt y dmin then band_sound op y (U64.sub y 1UL) x
       else if mop = 2ul && U64.lt y dmax then band_sound op y (U64.add y 1UL) x)

(* Boundary mutants (the operator flipped) infect exactly at x = y, as TMT-C's Theorem 1. *)
let boundary_set_is_point (op: U32.t) (y dmin dmax: U64.t) (x: int)
  : Lemma (requires U32.v op >= 1 /\ U32.v op <= 4 /\ U64.v dmin <= U64.v y /\ U64.v y <= U64.v dmax)
          (ensures mem x (infect_set T.rule_cmp_boundary (T.flip_cmp_op op) op y 0UL dmin dmax) <==> x = U64.v y)
  = ()

(* Negation mutants infect on the whole domain. *)
let negation_set_is_domain (op: U32.t) (y dmin dmax: U64.t) (x: int)
  : Lemma (requires valid_op op /\ U64.v dmin <= x /\ x <= U64.v dmax /\ U64.v dmin <= U64.v y /\ U64.v y <= U64.v dmax)
          (ensures mem x (infect_set T.rule_cmp_negation (T.negate_cmp_op op) op y 0UL dmin dmax))
  = differ_ops_sound op (T.negate_cmp_op op) y dmin dmax x

(* ---- Distance and the nearest infecting value -------------------------------------------- *)

let no_infection : U64.t = 0xFFFFFFFFFFFFFFFFUL

let dist_iv (x lo hi: U64.t) : U64.t =
  if U64.lt x lo then U64.sub lo x else if U64.gt x hi then U64.sub x hi else 0UL

let dist_iv_zero (x lo hi: U64.t)
  : Lemma (dist_iv x lo hi = 0UL <==> in_iv (U64.v x) lo hi)
  = ()

(* Distance from x to the set, or no_infection when the set is empty. *)
let distance (x: U64.t) (s: ivs) : U64.t =
  let d0 = if U32.gte s.n 1ul then dist_iv x s.lo0 s.hi0 else no_infection in
  let d1 = if U32.gte s.n 2ul then umin d0 (dist_iv x s.lo1 s.hi1) else d0 in
  if U32.gte s.n 3ul then umin d1 (dist_iv x s.lo2 s.hi2) else d1

(* Theorem: distance 0 exactly when x infects. *)
let distance_zero (x: U64.t) (s: ivs)
  : Lemma (distance x s = 0UL <==> mem (U64.v x) s)
  = dist_iv_zero x s.lo0 s.hi0;
    dist_iv_zero x s.lo1 s.hi1;
    dist_iv_zero x s.lo2 s.hi2

let clamp (x lo hi: U64.t) : U64.t = if U64.lt x lo then lo else if U64.gt x hi then hi else x

(* The point of the set nearest to x (x itself when it infects), or x when the set is empty. *)
let nearest (x: U64.t) (s: ivs) : U64.t =
  if s.n = 0ul then x
  else
    let p0 = clamp x s.lo0 s.hi0 in
    let d0 = dist_iv x s.lo0 s.hi0 in
    let p1 = if U32.gte s.n 2ul then clamp x s.lo1 s.hi1 else p0 in
    let d1 = if U32.gte s.n 2ul then dist_iv x s.lo1 s.hi1 else d0 in
    let p01 = if U64.lt d1 d0 then p1 else p0 in
    let d01 = umin d0 d1 in
    if U32.gte s.n 3ul && U64.lt (dist_iv x s.lo2 s.hi2) d01 then clamp x s.lo2 s.hi2 else p01

let wf (s: ivs) : prop =
  U32.v s.n <= 3 /\
  (U32.v s.n >= 1 ==> U64.v s.lo0 <= U64.v s.hi0) /\
  (U32.v s.n >= 2 ==> U64.v s.lo1 <= U64.v s.hi1) /\
  (U32.v s.n >= 3 ==> U64.v s.lo2 <= U64.v s.hi2)

let add_wf (s: ivs) (lo hi: U64.t) : Lemma (requires wf s) (ensures wf (add s lo hi)) = ()

let infect_set_wf (rule mop op: U32.t) (y param dmin dmax: U64.t)
  : Lemma (requires U64.v dmin <= U64.v dmax)
          (ensures wf (infect_set rule mop op y param dmin dmax))
  = ()

(* Theorem: the nearest point infects, and is at the set's distance from x. *)
let nearest_sound (x: U64.t) (s: ivs)
  : Lemma (requires wf s /\ U32.v s.n >= 1)
          (ensures mem (U64.v (nearest x s)) s /\
                   dist_iv x (nearest x s) (nearest x s) = distance x s)
  = ()
