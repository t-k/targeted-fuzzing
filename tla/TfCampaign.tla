---------------------------- MODULE TfCampaign ----------------------------
(*
 * The campaign controller of docs/design.md 4.8: targets (surviving mutants) move between states
 * while one executor works on one target at a time, and the controller may crash and resume
 * from what it wrote to disk.
 *
 * Writes to disk are of two kinds:
 *   - an output file (a killing input, or an input on which the original fails), written once
 *     per target and never removed;
 *   - a journal line for every change of a target's state or budget level, appended atomically
 *     in the same step as the change.
 * What is not on disk is the executor's progress on the running target (reaching, reached,
 * infected): a crash loses it, and the target is run again from the queue.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS Targets, MaxLevel, MaxCrashes

None == "none"
Terminal == {"killed", "original", "equivalent", "exhausted"}
States == {"queued", "running"} \cup Terminal
Progress == {"reaching", "reached", "infected"}

VARIABLES
  st,        \* in memory: target -> state
  lvl,       \* in memory: target -> budget level (budget halves with each level down)
  prog,      \* in memory: progress of the running target
  active,    \* the running target, or None
  out,       \* on disk: target -> "none" | "kill" | "bug" (output files)
  jst, jlvl, \* on disk: state and level as the journal records them
  crashes

vars == <<st, lvl, prog, active, out, jst, jlvl, crashes>>

TypeOK ==
  /\ st \in [Targets -> States]
  /\ lvl \in [Targets -> 0..MaxLevel]
  /\ prog \in [Targets -> Progress]
  /\ active \in Targets \cup {None}
  /\ out \in [Targets -> {"none", "kill", "bug"}]
  /\ jst \in [Targets -> States]
  /\ jlvl \in [Targets -> 0..MaxLevel]
  /\ crashes \in 0..MaxCrashes

Init ==
  /\ st = [t \in Targets |-> "queued"]
  /\ lvl = [t \in Targets |-> MaxLevel]
  /\ prog = [t \in Targets |-> "reaching"]
  /\ active = None
  /\ out = [t \in Targets |-> "none"]
  /\ jst = st
  /\ jlvl = lvl
  /\ crashes = 0

\* A state change together with its journal line.
SetState(t, s) == st' = [st EXCEPT ![t] = s] /\ jst' = [jst EXCEPT ![t] = s]

Schedule(t) ==
  /\ active = None
  /\ st[t] = "queued"
  /\ active' = t
  /\ SetState(t, "running")
  /\ prog' = [prog EXCEPT ![t] = "reaching"]
  /\ UNCHANGED <<lvl, out, jlvl, crashes>>

Advance ==
  /\ active /= None
  /\ prog[active] /= "infected"
  /\ prog' = [prog EXCEPT ![active] = IF @ = "reaching" THEN "reached" ELSE "infected"]
  /\ UNCHANGED <<st, lvl, active, out, jst, jlvl, crashes>>

\* The mutant run differs from the original on an input. First the killing input is written
\* (the target is still running), then the state change is journaled; a crash may fall between.
WriteKill ==
  /\ active /= None
  /\ prog[active] = "infected"
  /\ out[active] = "none"
  /\ out' = [out EXCEPT ![active] = "kill"]
  /\ UNCHANGED <<st, lvl, prog, active, jst, jlvl, crashes>>

\* The original fails on an input: a real bug, reported instead of a kill.
WriteBug ==
  /\ active /= None
  /\ out[active] = "none"
  /\ out' = [out EXCEPT ![active] = "bug"]
  /\ UNCHANGED <<st, lvl, prog, active, jst, jlvl, crashes>>

Finish ==
  /\ active /= None
  /\ out[active] /= "none"
  /\ SetState(active, IF out[active] = "kill" THEN "killed" ELSE "original")
  /\ active' = None
  /\ UNCHANGED <<lvl, prog, out, jlvl, crashes>>

\* The budget of the running target is spent: back to the queue one level down, or retired.
Stall ==
  /\ active /= None
  /\ out[active] = "none"
  /\ LET t == active IN
       /\ IF lvl[t] > 0
            THEN /\ lvl' = [lvl EXCEPT ![t] = @ - 1]
                 /\ jlvl' = [jlvl EXCEPT ![t] = @ - 1]
                 /\ SetState(t, "queued")
            ELSE /\ SetState(t, "exhausted")
                 /\ UNCHANGED <<lvl, jlvl>>
  /\ active' = None
  /\ UNCHANGED <<prog, out, crashes>>

\* CBMC triage finds no state in which the mutant changes the result: equivalent candidate.
Triage(t) ==
  /\ st[t] = "queued"
  /\ SetState(t, "equivalent")
  /\ UNCHANGED <<lvl, prog, active, out, jlvl, crashes>>

\* Lose memory; resume from the journal and the output files. A target journaled as running
\* goes back to the queue. A target with an output file is terminal whatever the journal says:
\* the crash may have fallen between writing the file and journaling the state.
Recover(t) ==
  IF out[t] = "kill" THEN "killed"
  ELSE IF out[t] = "bug" THEN "original"
  ELSE IF jst[t] = "running" THEN "queued"
  ELSE jst[t]

Crash ==
  /\ crashes < MaxCrashes
  /\ crashes' = crashes + 1
  /\ st' = [t \in Targets |-> Recover(t)]
  /\ jst' = [t \in Targets |-> Recover(t)]
  /\ lvl' = jlvl
  /\ prog' = [t \in Targets |-> "reaching"]
  /\ active' = None
  /\ UNCHANGED <<out, jlvl>>

Done ==
  /\ \A t \in Targets : st[t] \in Terminal
  /\ UNCHANGED vars

Next ==
  \/ \E t \in Targets : Schedule(t) \/ Triage(t)
  \/ Advance \/ WriteKill \/ WriteBug \/ Finish \/ Stall \/ Crash \/ Done

Spec ==
  /\ Init /\ [][Next]_vars
  /\ WF_vars(\E t \in Targets : Schedule(t))
  /\ WF_vars(Stall)
  /\ WF_vars(Finish)

----------------------------------------------------------------------------
\* Properties.

\* Exactly the running target is "running".
OneRunning == \A t \in Targets : (st[t] = "running") <=> (active = t)

\* Outputs and states agree: killed targets have a killing input and original bugs a report; a
\* target with an output is finished, or running in the step before its state is journaled.
OutputsMatch ==
  \A t \in Targets :
    /\ (st[t] = "killed") => out[t] = "kill"
    /\ (st[t] = "original") => out[t] = "bug"
    /\ out[t] /= "none" => st[t] \in {"running", "killed", "original"}
    /\ out[t] = "kill" => st[t] /= "original"
    /\ out[t] = "bug" => st[t] /= "killed"

\* Memory never runs ahead of the journal (so a crash loses nothing but progress).
JournalCurrent == \A t \in Targets : jst[t] = st[t] /\ jlvl[t] = lvl[t]

Inv == TypeOK /\ OneRunning /\ OutputsMatch /\ JournalCurrent

\* At most one output per target, never changed or removed (no double kill).
OutputsWriteOnce == [][\A t \in Targets : out[t] /= "none" => out'[t] = out[t]]_vars

\* Terminal states are kept, across crashes too (resume does not redo finished targets).
TerminalStable == [][\A t \in Targets : st[t] \in Terminal => st'[t] = st[t]]_vars

\* Budget levels only go down, across crashes too.
LevelMonotone == [][\A t \in Targets : lvl'[t] <= lvl[t]]_vars

\* Every target is eventually finished (killed, a bug, equivalent or out of budget).
AllFinish == <>(\A t \in Targets : st[t] \in Terminal)

\* No queued target waits forever.
NoStarvation == \A t \in Targets : (st[t] = "queued") ~> (st[t] /= "queued")
=============================================================================
