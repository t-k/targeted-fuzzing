---------------------------- MODULE TfFork ----------------------------
EXTENDS Integers, TLC

CONSTANTS Workers, MaxCrashes
VARIABLES active, sharedCov, crashes, stopRequested, ignoreCrashes, phase, exitCode

vars == <<active, sharedCov, crashes, stopRequested, ignoreCrashes, phase, exitCode>>

Terminal == {"done_ok", "done_crash", "done_interrupted"}

Init ==
    /\ active = Workers
    /\ sharedCov = 0
    /\ crashes = 0
    /\ stopRequested = FALSE
    /\ ignoreCrashes \in BOOLEAN
    /\ phase = "running"
    /\ exitCode = -1

WorkerDiscover ==
    /\ phase = "running"
    /\ active > 0
    /\ sharedCov < 3
    /\ sharedCov' = sharedCov + 1
    /\ UNCHANGED <<active, crashes, stopRequested, ignoreCrashes, phase, exitCode>>

WorkerExitOk ==
    /\ phase = "running"
    /\ active > 0
    /\ active' = active - 1
    /\ UNCHANGED <<sharedCov, crashes, stopRequested, ignoreCrashes, phase, exitCode>>

WorkerCrash ==
    /\ phase = "running"
    /\ active > 0
    /\ crashes < MaxCrashes
    /\ crashes' = crashes + 1
    /\ IF ~ignoreCrashes THEN
         /\ active' = active - 1
         /\ stopRequested' = TRUE
         /\ UNCHANGED <<sharedCov, ignoreCrashes, phase, exitCode>>
       ELSE IF ~stopRequested THEN
         \* Respawn immediately to keep parallelism in ignore_crashes mode
         /\ UNCHANGED <<active, sharedCov, stopRequested, ignoreCrashes, phase, exitCode>>
       ELSE
         /\ active' = active - 1
         /\ UNCHANGED <<sharedCov, stopRequested, ignoreCrashes, phase, exitCode>>

SignalStop ==
    /\ phase = "running"
    /\ ~stopRequested
    /\ stopRequested' = TRUE
    /\ UNCHANGED <<active, sharedCov, crashes, ignoreCrashes, phase, exitCode>>

Finish ==
    /\ phase = "running"
    /\ active = 0
    /\ IF crashes > 0 /\ ~ignoreCrashes THEN
         /\ phase' = "done_crash"
         /\ exitCode' = 77
       ELSE IF stopRequested THEN
         /\ phase' = "done_interrupted"
         /\ exitCode' = 130
       ELSE
         /\ phase' = "done_ok"
         /\ exitCode' = 0
    /\ UNCHANGED <<active, sharedCov, crashes, stopRequested, ignoreCrashes>>

Next ==
    \/ WorkerDiscover
    \/ WorkerExitOk
    \/ WorkerCrash
    \/ SignalStop
    \/ Finish
    \/ (phase \in Terminal /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars /\ WF_vars(WorkerExitOk) /\ WF_vars(Finish)

Safety ==
    /\ active \in 0..Workers
    /\ sharedCov \in 0..3
    /\ crashes \in 0..MaxCrashes
    /\ (phase \in Terminal => active = 0 /\ exitCode >= 0)
    /\ (phase = "done_crash" => crashes > 0 /\ ~ignoreCrashes /\ exitCode = 77)
    /\ (phase = "done_ok" => exitCode = 0 /\ (ignoreCrashes \/ crashes = 0))

MonotoneCov == [][sharedCov' >= sharedCov]_vars
EventuallyDone == <>(phase \in Terminal)

============================================================================
