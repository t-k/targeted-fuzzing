---------------------------- MODULE TfMinimize ----------------------------
EXTENDS Integers, TLC

CONSTANTS InitSize, MaxRuns
VARIABLES phase, origIntact, existingDestIntact, bestSize, bestVerified, runs, saved, exitCode

vars == <<phase, origIntact, existingDestIntact, bestSize, bestVerified, runs, saved, exitCode>>

Terminal == {"done_ok", "done_error", "done_interrupted"}

Init ==
    /\ phase = "verify_orig"
    /\ origIntact = TRUE
    /\ existingDestIntact = TRUE
    /\ bestSize = InitSize
    /\ bestVerified = FALSE
    /\ runs = 0
    /\ saved = FALSE
    /\ exitCode = -1

VerifyOrig(crashes) ==
    /\ phase = "verify_orig"
    /\ IF crashes THEN
         /\ bestVerified' = TRUE
         /\ phase' = "minimizing"
         /\ UNCHANGED <<origIntact, existingDestIntact, bestSize, runs, saved, exitCode>>
       ELSE
         /\ phase' = "done_error"
         /\ exitCode' = 2
         /\ UNCHANGED <<origIntact, existingDestIntact, bestSize, bestVerified, runs, saved>>

TryShrink(newSize, sameCrash) ==
    /\ phase = "minimizing"
    /\ runs < MaxRuns
    /\ bestSize > 0
    /\ newSize \in 0..(bestSize - 1)
    /\ runs' = runs + 1
    /\ bestSize' = IF sameCrash THEN newSize ELSE bestSize
    /\ UNCHANGED <<phase, origIntact, existingDestIntact, bestVerified, saved, exitCode>>

FinishMinimize(saveOk) ==
    /\ phase = "minimizing"
    /\ IF saveOk THEN
         /\ saved' = TRUE
         /\ phase' = "done_ok"
         /\ exitCode' = 0
         /\ UNCHANGED <<origIntact, existingDestIntact, bestSize, bestVerified, runs>>
       ELSE
         /\ saved' = FALSE
         /\ phase' = "done_error"
         /\ exitCode' = 2
         /\ UNCHANGED <<origIntact, existingDestIntact, bestSize, bestVerified, runs>>

Interrupt(saveOk) ==
    /\ phase \in {"verify_orig", "minimizing"}
    /\ phase' = "done_interrupted"
    /\ saved' = (phase = "minimizing" /\ bestVerified /\ bestSize < InitSize /\ saveOk)
    /\ exitCode' = 130
    /\ UNCHANGED <<origIntact, existingDestIntact, bestSize, bestVerified, runs>>

Next ==
    \/ (\E c \in BOOLEAN : VerifyOrig(c))
    \/ (\E ns \in 0..InitSize, sc \in BOOLEAN : TryShrink(ns, sc))
    \/ (\E ok \in BOOLEAN : FinishMinimize(ok))
    \/ (\E ok \in BOOLEAN : Interrupt(ok))
    \/ (phase \in Terminal /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

Safety ==
    /\ origIntact = TRUE
    /\ existingDestIntact = TRUE
    /\ runs <= MaxRuns
    /\ bestSize \in 0..InitSize
    /\ (saved => bestVerified /\ ((phase = "done_ok" /\ exitCode = 0) \/ (phase = "done_interrupted" /\ exitCode = 130 /\ bestSize < InitSize)))
    /\ (phase = "done_error" => ~saved /\ exitCode = 2)
    /\ (phase = "done_interrupted" => exitCode = 130 /\ (saved => bestVerified /\ bestSize < InitSize))

EventuallyDone == <>(phase \in Terminal)

============================================================================
