---------------------------- MODULE TfFork ----------------------------
EXTENDS Integers, TLC

CONSTANTS Workers, MaxCrashes, MaxRespawns
VARIABLES active, sharedCov, crashes, respawns, respawnExhausted, stopRequested, ignoreCrashes, phase, exitCode

vars == <<active, sharedCov, crashes, respawns, respawnExhausted, stopRequested, ignoreCrashes, phase, exitCode>>

Terminal == {"done_ok", "done_crash", "done_crash_limit", "done_interrupted"}

Init ==
    /\ active = Workers
    /\ sharedCov = 0
    /\ crashes = 0
    /\ respawns = 0
    /\ respawnExhausted = FALSE
    /\ stopRequested = FALSE
    /\ ignoreCrashes \in BOOLEAN
    /\ phase = "running"
    /\ exitCode = -1

WorkerDiscover ==
    /\ phase = "running"
    /\ active > 0
    /\ sharedCov < 3
    /\ sharedCov' = sharedCov + 1
    /\ UNCHANGED <<active, crashes, respawns, respawnExhausted, stopRequested, ignoreCrashes, phase, exitCode>>

WorkerExitOk ==
    /\ phase = "running"
    /\ active > 0
    /\ active' = active - 1
    /\ UNCHANGED <<sharedCov, crashes, respawns, respawnExhausted, stopRequested, ignoreCrashes, phase, exitCode>>

WorkerCrash ==
    /\ phase = "running"
    /\ active > 0
    /\ crashes < MaxCrashes
    /\ crashes' = crashes + 1
    /\ IF ~ignoreCrashes THEN
         /\ active' = active - 1
         /\ stopRequested' = TRUE
         /\ UNCHANGED <<sharedCov, respawns, respawnExhausted, ignoreCrashes, phase, exitCode>>
       ELSE IF ~stopRequested /\ respawns < MaxRespawns THEN
         \* Respawn immediately to keep parallelism in ignore_crashes mode
         /\ respawns' = respawns + 1
         /\ UNCHANGED <<active, sharedCov, respawnExhausted, stopRequested, ignoreCrashes, phase, exitCode>>
       ELSE IF ~stopRequested /\ respawns >= MaxRespawns THEN
         \* Respawn budget exhausted: do not silently finish as ok
         /\ active' = active - 1
         /\ respawnExhausted' = TRUE
         /\ stopRequested' = TRUE
         /\ UNCHANGED <<sharedCov, respawns, ignoreCrashes, phase, exitCode>>
       ELSE
         /\ active' = active - 1
         /\ UNCHANGED <<sharedCov, respawns, respawnExhausted, stopRequested, ignoreCrashes, phase, exitCode>>

SignalStop ==
    /\ phase = "running"
    /\ ~stopRequested
    /\ stopRequested' = TRUE
    /\ UNCHANGED <<active, sharedCov, crashes, respawns, respawnExhausted, ignoreCrashes, phase, exitCode>>

Finish ==
    /\ phase = "running"
    /\ active = 0
    /\ IF crashes > 0 /\ ~ignoreCrashes THEN
         /\ phase' = "done_crash"
         /\ exitCode' = 77
       ELSE IF respawnExhausted THEN
         /\ phase' = "done_crash_limit"
         /\ exitCode' = 77
       ELSE IF stopRequested THEN
         /\ phase' = "done_interrupted"
         /\ exitCode' = 130
       ELSE
         /\ phase' = "done_ok"
         /\ exitCode' = 0
    /\ UNCHANGED <<active, sharedCov, crashes, respawns, respawnExhausted, stopRequested, ignoreCrashes>>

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
    /\ respawns \in 0..MaxRespawns
    /\ (phase \in Terminal => active = 0 /\ exitCode >= 0)
    /\ (phase = "done_crash" => crashes > 0 /\ ~ignoreCrashes /\ exitCode = 77)
    /\ (phase = "done_crash_limit" => respawnExhausted /\ ignoreCrashes /\ crashes > MaxRespawns /\ exitCode = 77)
    /\ ((phase \in Terminal /\ crashes > 0 /\ ~ignoreCrashes) => (phase = "done_crash" /\ exitCode = 77))
    /\ ((phase \in Terminal /\ respawnExhausted) => (phase = "done_crash_limit" /\ exitCode = 77))
    /\ ((phase = "done_ok") => ~(ignoreCrashes /\ crashes > MaxRespawns))
    /\ (respawnExhausted => phase # "done_ok")
    /\ (phase = "done_ok" => exitCode = 0 /\ ~respawnExhausted /\ (ignoreCrashes \/ crashes = 0))

MonotoneCov == [][sharedCov' >= sharedCov]_vars
EventuallyDone == <>(phase \in Terminal)

============================================================================
