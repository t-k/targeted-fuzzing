---------------------------- MODULE TfFuzzer ----------------------------
EXTENDS Integers, TLC

CONSTANTS InitSeeds, MaxRuns
VARIABLES phase, origSeedsIntact, corpusCount, runs, artifactSaved, summaryStatus, exitCode

vars == <<phase, origSeedsIntact, corpusCount, runs, artifactSaved, summaryStatus, exitCode>>

Terminal == {"done_ok", "done_crash", "done_timeout", "done_interrupted", "done_error"}

Init ==
    /\ phase = "init"
    /\ origSeedsIntact = TRUE
    /\ corpusCount = 0
    /\ runs = 0
    /\ artifactSaved = 0
    /\ summaryStatus = "none"
    /\ exitCode = -1

ParseFail ==
    /\ phase = "init"
    /\ phase' = "done_error"
    /\ summaryStatus' = "error"
    /\ exitCode' = 2
    /\ UNCHANGED <<origSeedsIntact, corpusCount, runs, artifactSaved>>

StartLoad ==
    /\ phase = "init"
    /\ phase' = "loading"
    /\ UNCHANGED <<origSeedsIntact, corpusCount, runs, artifactSaved, summaryStatus, exitCode>>

LoadSeed(outcome, saveOk) ==
    /\ phase = "loading"
    /\ corpusCount < InitSeeds
    /\ IF outcome = "ok" THEN
         /\ corpusCount' = corpusCount + 1
         /\ phase' = IF corpusCount + 1 = InitSeeds THEN "fuzzing" ELSE "loading"
         /\ UNCHANGED <<origSeedsIntact, runs, artifactSaved, summaryStatus, exitCode>>
       ELSE IF outcome = "crash" THEN
         /\ artifactSaved' = IF saveOk THEN 1 ELSE 0
         /\ phase' = "done_crash"
         /\ summaryStatus' = "crash"
         /\ exitCode' = 77
         /\ UNCHANGED <<origSeedsIntact, corpusCount, runs>>
       ELSE
         /\ artifactSaved' = IF saveOk THEN 1 ELSE 0
         /\ phase' = "done_timeout"
         /\ summaryStatus' = "timeout"
         /\ exitCode' = 77
         /\ UNCHANGED <<origSeedsIntact, corpusCount, runs>>

FinishEmptyLoad ==
    /\ phase = "loading"
    /\ InitSeeds = 0
    /\ phase' = "fuzzing"
    /\ UNCHANGED <<origSeedsIntact, corpusCount, runs, artifactSaved, summaryStatus, exitCode>>

FuzzStep(outcome, newCov, saveOk) ==
    /\ phase = "fuzzing"
    /\ runs < MaxRuns
    /\ runs' = runs + 1
    /\ IF outcome = "ok" THEN
         /\ corpusCount' = IF newCov THEN corpusCount + 1 ELSE corpusCount
         /\ phase' = IF runs + 1 = MaxRuns THEN "done_ok" ELSE "fuzzing"
         /\ summaryStatus' = IF runs + 1 = MaxRuns THEN "ok" ELSE "none"
         /\ exitCode' = IF runs + 1 = MaxRuns THEN 0 ELSE -1
         /\ UNCHANGED <<origSeedsIntact, artifactSaved>>
       ELSE IF outcome = "crash" THEN
         /\ artifactSaved' = IF saveOk THEN 1 ELSE 0
         /\ phase' = "done_crash"
         /\ summaryStatus' = "crash"
         /\ exitCode' = 77
         /\ UNCHANGED <<origSeedsIntact, corpusCount>>
       ELSE
         /\ artifactSaved' = IF saveOk THEN 1 ELSE 0
         /\ phase' = "done_timeout"
         /\ summaryStatus' = "timeout"
         /\ exitCode' = 77
         /\ UNCHANGED <<origSeedsIntact, corpusCount>>

FuzzZeroBudget ==
    /\ phase = "fuzzing"
    /\ runs = MaxRuns
    /\ phase' = "done_ok"
    /\ summaryStatus' = "ok"
    /\ exitCode' = 0
    /\ UNCHANGED <<origSeedsIntact, corpusCount, runs, artifactSaved>>

Interrupt ==
    /\ phase \in {"loading", "fuzzing"}
    /\ phase' = "done_interrupted"
    /\ summaryStatus' = "interrupted"
    /\ exitCode' = 130
    /\ UNCHANGED <<origSeedsIntact, corpusCount, runs, artifactSaved>>

Next ==
    \/ ParseFail
    \/ StartLoad
    \/ (\E o \in {"ok", "crash", "timeout"}, s \in BOOLEAN : LoadSeed(o, s))
    \/ FinishEmptyLoad
    \/ (\E o \in {"ok", "crash", "timeout"}, c \in BOOLEAN, s \in BOOLEAN : FuzzStep(o, c, s))
    \/ FuzzZeroBudget
    \/ Interrupt
    \/ (phase \in Terminal /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

OriginalSeedsIntact == origSeedsIntact = TRUE
RunsBounded == runs <= MaxRuns
ArtifactOnlyOnFailure ==
    /\ artifactSaved \in 0..1
    /\ (artifactSaved = 1 => phase \in {"done_crash", "done_timeout"})
SummaryMatchesTerminal ==
    /\ (phase \in Terminal => summaryStatus # "none" /\ exitCode >= 0)
    /\ (phase \notin Terminal => summaryStatus = "none" /\ exitCode = -1)
    /\ (phase = "done_ok" => summaryStatus = "ok" /\ exitCode = 0)
    /\ (phase = "done_error" => summaryStatus = "error" /\ exitCode = 2)
    /\ (phase = "done_crash" => summaryStatus = "crash" /\ exitCode = 77)
    /\ (phase = "done_timeout" => summaryStatus = "timeout" /\ exitCode = 77)
    /\ (phase = "done_interrupted" => summaryStatus = "interrupted" /\ exitCode = 130)

EventuallyTerminates == <>(phase \in Terminal)

============================================================================
