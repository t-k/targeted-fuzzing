---------------------------- MODULE TfFork ----------------------------
EXTENDS Integers, TLC

CONSTANTS Workers, MaxCrashes, MaxRespawns, MaxTotalRespawns
VARIABLES active, sharedCov, crashes, stalledRespawns, totalRespawns, respawnExhausted, stopRequested, ignoreCrashes, badSeedPending, phase, exitCode

vars == <<active, sharedCov, crashes, stalledRespawns, totalRespawns, respawnExhausted, stopRequested, ignoreCrashes, badSeedPending, phase, exitCode>>

Terminal == {"done_ok", "done_crash", "done_crash_limit", "done_interrupted"}

Init ==
    /\ active = Workers
    /\ sharedCov = 0
    /\ crashes = 0
    /\ stalledRespawns = 0
    /\ totalRespawns = 0
    /\ respawnExhausted = FALSE
    /\ stopRequested = FALSE
    /\ ignoreCrashes \in BOOLEAN
    /\ badSeedPending \in BOOLEAN
    /\ phase = "running"
    /\ exitCode = -1

WorkerDiscover ==
    /\ phase = "running"
    /\ active > 0
    /\ ~badSeedPending
    /\ sharedCov < 3
    /\ sharedCov' = sharedCov + 1
    /\ stalledRespawns' = IF totalRespawns < MaxTotalRespawns THEN 0 ELSE stalledRespawns
    /\ UNCHANGED <<active, crashes, totalRespawns, respawnExhausted, stopRequested, ignoreCrashes, badSeedPending, phase, exitCode>>

WorkerExitOk ==
    /\ phase = "running"
    /\ active > 0
    /\ (~badSeedPending \/ stopRequested)
    /\ active' = active - 1
    /\ UNCHANGED <<sharedCov, crashes, stalledRespawns, totalRespawns, respawnExhausted, stopRequested, ignoreCrashes, badSeedPending, phase, exitCode>>

WorkerBadSeedCrash ==
    /\ phase = "running"
    /\ active > 0
    /\ badSeedPending
    /\ crashes < MaxCrashes
    /\ crashes' = crashes + 1
    /\ IF ~ignoreCrashes THEN
         /\ active' = active - 1
         /\ stopRequested' = TRUE
         /\ UNCHANGED <<sharedCov, stalledRespawns, totalRespawns, respawnExhausted, ignoreCrashes, badSeedPending, phase, exitCode>>
       ELSE IF ~stopRequested /\ stalledRespawns < MaxRespawns /\ totalRespawns < MaxTotalRespawns THEN
         \* Supervisor records bad seed in shared skip table before respawn
         /\ totalRespawns' = totalRespawns + 1
         /\ badSeedPending' = FALSE
         /\ UNCHANGED <<active, sharedCov, stalledRespawns, respawnExhausted, stopRequested, ignoreCrashes, phase, exitCode>>
       ELSE IF ~stopRequested /\ (stalledRespawns >= MaxRespawns \/ totalRespawns >= MaxTotalRespawns) THEN
         /\ active' = active - 1
         /\ respawnExhausted' = TRUE
         /\ stopRequested' = TRUE
         /\ UNCHANGED <<sharedCov, stalledRespawns, totalRespawns, ignoreCrashes, badSeedPending, phase, exitCode>>
       ELSE
         /\ active' = active - 1
         /\ UNCHANGED <<sharedCov, stalledRespawns, totalRespawns, respawnExhausted, stopRequested, ignoreCrashes, badSeedPending, phase, exitCode>>

WorkerCrash ==
    /\ phase = "running"
    /\ active > 0
    /\ ~badSeedPending
    /\ crashes < MaxCrashes
    /\ crashes' = crashes + 1
    /\ IF ~ignoreCrashes THEN
         /\ active' = active - 1
         /\ stopRequested' = TRUE
         /\ UNCHANGED <<sharedCov, stalledRespawns, totalRespawns, respawnExhausted, ignoreCrashes, badSeedPending, phase, exitCode>>
       ELSE IF ~stopRequested /\ stalledRespawns < MaxRespawns /\ totalRespawns < MaxTotalRespawns THEN
         \* Respawn immediately to keep parallelism in ignore_crashes mode
         /\ stalledRespawns' = stalledRespawns + 1
         /\ totalRespawns' = totalRespawns + 1
         /\ UNCHANGED <<active, sharedCov, respawnExhausted, stopRequested, ignoreCrashes, badSeedPending, phase, exitCode>>
       ELSE IF ~stopRequested /\ (stalledRespawns >= MaxRespawns \/ totalRespawns >= MaxTotalRespawns) THEN
         \* Respawn budget exhausted: do not silently finish as ok
         /\ active' = active - 1
         /\ respawnExhausted' = TRUE
         /\ stopRequested' = TRUE
         /\ UNCHANGED <<sharedCov, stalledRespawns, totalRespawns, ignoreCrashes, badSeedPending, phase, exitCode>>
       ELSE
         /\ active' = active - 1
         /\ UNCHANGED <<sharedCov, stalledRespawns, totalRespawns, respawnExhausted, stopRequested, ignoreCrashes, badSeedPending, phase, exitCode>>

SignalStop ==
    /\ phase = "running"
    /\ ~stopRequested
    /\ stopRequested' = TRUE
    /\ UNCHANGED <<active, sharedCov, crashes, stalledRespawns, totalRespawns, respawnExhausted, ignoreCrashes, badSeedPending, phase, exitCode>>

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
    /\ UNCHANGED <<active, sharedCov, crashes, stalledRespawns, totalRespawns, respawnExhausted, stopRequested, ignoreCrashes, badSeedPending>>

Next ==
    \/ WorkerDiscover
    \/ WorkerExitOk
    \/ WorkerBadSeedCrash
    \/ WorkerCrash
    \/ SignalStop
    \/ Finish
    \/ (phase \in Terminal /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars /\ WF_vars(WorkerBadSeedCrash) /\ WF_vars(WorkerExitOk) /\ WF_vars(Finish)

Safety ==
    /\ active \in 0..Workers
    /\ sharedCov \in 0..3
    /\ crashes \in 0..MaxCrashes
    /\ stalledRespawns \in 0..MaxRespawns
    /\ totalRespawns \in 0..MaxTotalRespawns
    /\ (phase \in Terminal => active = 0 /\ exitCode >= 0)
    /\ (phase = "done_crash" => crashes > 0 /\ ~ignoreCrashes /\ exitCode = 77)
    /\ (phase = "done_crash_limit" => respawnExhausted /\ ignoreCrashes /\ exitCode = 77)
    /\ ((phase \in Terminal /\ crashes > 0 /\ ~ignoreCrashes) => (phase = "done_crash" /\ exitCode = 77))
    /\ ((phase \in Terminal /\ respawnExhausted) => (phase = "done_crash_limit" /\ exitCode = 77))
    /\ (respawnExhausted => phase # "done_ok")
    /\ ((phase = "done_ok") => ~(ignoreCrashes /\ crashes > MaxTotalRespawns))
    /\ (phase = "done_ok" => exitCode = 0 /\ ~respawnExhausted /\ ~badSeedPending /\ (ignoreCrashes \/ crashes = 0))
    /\ ((ignoreCrashes /\ crashes > 0 /\ ~badSeedPending) => totalRespawns <= MaxTotalRespawns)

MonotoneCov == [][sharedCov' >= sharedCov]_vars
EventuallyDone == <>(phase \in Terminal)
BadSeedResolved == (ignoreCrashes /\ badSeedPending /\ ~stopRequested /\ totalRespawns < MaxTotalRespawns /\ stalledRespawns < MaxRespawns) ~> (~badSeedPending \/ (stopRequested /\ ~respawnExhausted))

============================================================================
