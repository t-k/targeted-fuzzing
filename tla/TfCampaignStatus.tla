-------------------------- MODULE TfCampaignStatus --------------------------
(*
 * State-transition and exit-code model for eval/campaign_targeted.py.
 * Ensures that evaluation failures (parent timeout, missing/invalid summary,
 * failed repro, unrun targets, engine errors) are never masked as normal
 * NOT_KILLED_WITHIN_BUDGET and never produce CLI exit code 0.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS Targets, MaxSlices

Statuses == {
  "NOT_RUN",
  "NOT_KILLED_WITHIN_BUDGET",
  "INCONCLUSIVE",
  "ENGINE_ERROR",
  "KILLED_VERIFIED"
}

SliceOutcomes == {
  "NOT_KILLED_WITHIN_BUDGET",
  "INCONCLUSIVE",
  "ENGINE_ERROR",
  "KILLED_VERIFIED"
}

VARIABLES
  st,        \* Targets -> Statuses
  attempts,  \* Targets -> 0..MaxSlices
  hadErr,    \* Targets -> BOOLEAN (whether any slice hit ENGINE_ERROR)
  done       \* BOOLEAN (campaign finished)

vars == <<st, attempts, hadErr, done>>

MergeStatus(cur, out) ==
  IF cur = "KILLED_VERIFIED" \/ out = "KILLED_VERIFIED" THEN "KILLED_VERIFIED"
  ELSE IF cur = "ENGINE_ERROR" \/ out = "ENGINE_ERROR" THEN "ENGINE_ERROR"
  ELSE IF cur = "INCONCLUSIVE" \/ out = "INCONCLUSIVE" THEN "INCONCLUSIVE"
  ELSE IF out = "NOT_KILLED_WITHIN_BUDGET" THEN "NOT_KILLED_WITHIN_BUDGET"
  ELSE cur

AnyEngineError == \E t \in Targets : st[t] = "ENGINE_ERROR" \/ hadErr[t]
AnyIncomplete  == \E t \in Targets : st[t] \in {"INCONCLUSIVE", "NOT_RUN"}

ExitCode ==
  IF AnyEngineError THEN 1
  ELSE IF AnyIncomplete THEN 3
  ELSE 0

TypeOK ==
  /\ st \in [Targets -> Statuses]
  /\ attempts \in [Targets -> 0..MaxSlices]
  /\ hadErr \in [Targets -> BOOLEAN]
  /\ done \in BOOLEAN

Init ==
  /\ st = [t \in Targets |-> "NOT_RUN"]
  /\ attempts = [t \in Targets |-> 0]
  /\ hadErr = [t \in Targets |-> FALSE]
  /\ done = FALSE

RunSlice(t, out) ==
  /\ ~done
  /\ st[t] \notin {"KILLED_VERIFIED", "ENGINE_ERROR"}
  /\ attempts[t] < MaxSlices
  /\ st' = [st EXCEPT ![t] = MergeStatus(@, out)]
  /\ attempts' = [attempts EXCEPT ![t] = @ + 1]
  /\ hadErr' = [hadErr EXCEPT ![t] = @ \/ (out = "ENGINE_ERROR")]
  /\ UNCHANGED done

Finish ==
  /\ ~done
  /\ done' = TRUE
  /\ UNCHANGED <<st, attempts, hadErr>>

Next ==
  \/ (\E t \in Targets, out \in SliceOutcomes : RunSlice(t, out))
  \/ Finish
  \/ (done /\ UNCHANGED vars)

\* Safety invariants:
\* 1. Unattempted targets are always NOT_RUN; attempted targets are never NOT_RUN.
AttemptsMatchNotRun ==
  \A t \in Targets : (attempts[t] = 0) <=> (st[t] = "NOT_RUN")

\* 2. ExitCode = 0 iff every target is KILLED_VERIFIED or NOT_KILLED_WITHIN_BUDGET and no engine error occurred.
ZeroExitIsComplete ==
  (ExitCode = 0) <=>
    (/\ ~AnyEngineError
     /\ \A t \in Targets : st[t] \in {"KILLED_VERIFIED", "NOT_KILLED_WITHIN_BUDGET"})

\* 3. Engine error always takes precedence over INCOMPLETE (exit code 1).
EngineErrorPrecedence ==
  AnyEngineError => (ExitCode = 1)

\* 4. Incomplete without engine error always exits 3.
IncompleteExitsThree ==
  (~AnyEngineError /\ AnyIncomplete) => (ExitCode = 3)

\* 5. A target that recorded hadErr can never end up NOT_KILLED_WITHIN_BUDGET.
ErrorNeverMaskedAsNotKilled ==
  \A t \in Targets : hadErr[t] => (st[t] /= "NOT_KILLED_WITHIN_BUDGET")

Spec == Init /\ [][Next]_vars

=============================================================================
