---------------------------- MODULE TfFuzzer ----------------------------
EXTENDS Integers, TLC

CONSTANTS InitSeeds, MaxRuns
VARIABLES phase, origSeedsIntact, corpusCount, runs, artifactSaved, summaryStatus, exitCode

vars == <<phase, origSeedsIntact, corpusCount, runs, artifactSaved, summaryStatus, exitCode>>

Terminal == {"done_ok", "done_crash", "done_timeout", "done_oom", "done_leak", "done_interrupted", "done_error"}
FailureTerminal == {"done_crash", "done_timeout", "done_oom", "done_leak"}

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

\* All initial seeds are executed during loading and count toward -runs=N;
\* if seed count >= MaxRuns, fuzzing runs 0 times and finishes as done_ok (matches engine/tf_fuzzer.c).
LoadSeed(outcome, saveOk) ==
    /\ phase = "loading"
    /\ corpusCount < InitSeeds
    /\ runs' = runs + 1
    /\ IF outcome = "ok" THEN
         /\ corpusCount' = corpusCount + 1
         /\ IF corpusCount + 1 = InitSeeds THEN
              IF runs + 1 >= MaxRuns THEN
                /\ phase' = "done_ok"
                /\ summaryStatus' = "ok"
                /\ exitCode' = 0
              ELSE
                /\ phase' = "fuzzing"
                /\ UNCHANGED <<summaryStatus, exitCode>>
            ELSE
              /\ phase' = "loading"
              /\ UNCHANGED <<summaryStatus, exitCode>>
         /\ UNCHANGED <<origSeedsIntact, artifactSaved>>
       ELSE IF outcome = "crash" THEN
         /\ artifactSaved' = IF saveOk THEN 1 ELSE 0
         /\ phase' = "done_crash"
         /\ summaryStatus' = "crash"
         /\ exitCode' = 77
         /\ UNCHANGED <<origSeedsIntact, corpusCount>>
       ELSE IF outcome = "timeout" THEN
         /\ artifactSaved' = IF saveOk THEN 1 ELSE 0
         /\ phase' = "done_timeout"
         /\ summaryStatus' = "timeout"
         /\ exitCode' = 77
         /\ UNCHANGED <<origSeedsIntact, corpusCount>>
       ELSE
         /\ artifactSaved' = IF saveOk THEN 1 ELSE 0
         /\ phase' = "done_oom"
         /\ summaryStatus' = "oom"
         /\ exitCode' = 77
         /\ UNCHANGED <<origSeedsIntact, corpusCount>>

\* Empty corpus executes one fallback empty input (matches engine/tf_fuzzer.c).
FinishEmptyLoad ==
    /\ phase = "loading"
    /\ InitSeeds = 0
    /\ runs' = runs + 1
    /\ corpusCount' = 1
    /\ IF runs + 1 >= MaxRuns THEN
         /\ phase' = "done_ok"
         /\ summaryStatus' = "ok"
         /\ exitCode' = 0
       ELSE
         /\ phase' = "fuzzing"
         /\ UNCHANGED <<summaryStatus, exitCode>>
    /\ UNCHANGED <<origSeedsIntact, artifactSaved>>

\* New corpus files are published with O_EXCL (never overwriting existing seeds).
FuzzStep(outcome, newCov, saveOk) ==
    /\ phase = "fuzzing"
    /\ runs < MaxRuns
    /\ runs' = runs + 1
    /\ IF outcome = "ok" THEN
         /\ corpusCount' = IF newCov THEN corpusCount + 1 ELSE corpusCount
         /\ origSeedsIntact' = origSeedsIntact
         /\ phase' = IF runs + 1 = MaxRuns THEN "done_ok" ELSE "fuzzing"
         /\ summaryStatus' = IF runs + 1 = MaxRuns THEN "ok" ELSE "none"
         /\ exitCode' = IF runs + 1 = MaxRuns THEN 0 ELSE -1
         /\ UNCHANGED artifactSaved
       ELSE IF outcome = "crash" THEN
         /\ artifactSaved' = IF saveOk THEN 1 ELSE 0
         /\ phase' = "done_crash"
         /\ summaryStatus' = "crash"
         /\ exitCode' = 77
         /\ UNCHANGED <<origSeedsIntact, corpusCount>>
       ELSE IF outcome = "timeout" THEN
         /\ artifactSaved' = IF saveOk THEN 1 ELSE 0
         /\ phase' = "done_timeout"
         /\ summaryStatus' = "timeout"
         /\ exitCode' = 77
         /\ UNCHANGED <<origSeedsIntact, corpusCount>>
       ELSE IF outcome = "oom" THEN
         /\ artifactSaved' = IF saveOk THEN 1 ELSE 0
         /\ phase' = "done_oom"
         /\ summaryStatus' = "oom"
         /\ exitCode' = 77
         /\ UNCHANGED <<origSeedsIntact, corpusCount>>
       ELSE
         /\ artifactSaved' = IF saveOk THEN 1 ELSE 0
         /\ phase' = "done_leak"
         /\ summaryStatus' = "leak"
         /\ exitCode' = 77
         /\ UNCHANGED <<origSeedsIntact, corpusCount>>

DeadlineStop(sawLeak, saveOk) ==
    /\ phase = "fuzzing"
    /\ IF sawLeak THEN
         /\ artifactSaved' = IF saveOk THEN 1 ELSE 0
         /\ phase' = "done_leak"
         /\ summaryStatus' = "leak"
         /\ exitCode' = 77
       ELSE
         /\ phase' = "done_ok"
         /\ summaryStatus' = "ok"
         /\ exitCode' = 0
         /\ UNCHANGED artifactSaved
    /\ UNCHANGED <<origSeedsIntact, corpusCount, runs>>

FuzzZeroBudget ==
    /\ phase = "fuzzing"
    /\ runs >= MaxRuns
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
    \/ (\E o \in {"ok", "crash", "timeout", "oom"}, s \in BOOLEAN : LoadSeed(o, s))
    \/ FinishEmptyLoad
    \/ (\E o \in {"ok", "crash", "timeout", "oom", "leak"}, c \in BOOLEAN, s \in BOOLEAN : FuzzStep(o, c, s))
    \/ (\E l \in BOOLEAN, s \in BOOLEAN : DeadlineStop(l, s))
    \/ FuzzZeroBudget
    \/ Interrupt
    \/ (phase \in Terminal /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

OriginalSeedsIntact == origSeedsIntact = TRUE
EmptyCorpusRunsAtLeastOne == (InitSeeds = 0 /\ phase = "done_ok") => runs >= 1
RunsBounded == runs <= (IF InitSeeds = 0 THEN (IF MaxRuns < 1 THEN 1 ELSE MaxRuns) ELSE (IF InitSeeds > MaxRuns THEN InitSeeds ELSE MaxRuns))
ArtifactOnlyOnFailure ==
    /\ artifactSaved \in 0..1
    /\ (artifactSaved = 1 => phase \in FailureTerminal)
SummaryMatchesTerminal ==
    /\ (phase \in Terminal => summaryStatus # "none" /\ exitCode >= 0)
    /\ (phase \notin Terminal => summaryStatus = "none" /\ exitCode = -1)
    /\ (phase = "done_ok" => summaryStatus = "ok" /\ exitCode = 0)
    /\ (phase = "done_error" => summaryStatus = "error" /\ exitCode = 2)
    /\ (phase = "done_crash" => summaryStatus = "crash" /\ exitCode = 77)
    /\ (phase = "done_timeout" => summaryStatus = "timeout" /\ exitCode = 77)
    /\ (phase = "done_oom" => summaryStatus = "oom" /\ exitCode = 77)
    /\ (phase = "done_leak" => summaryStatus = "leak" /\ exitCode = 77)
    /\ (phase = "done_interrupted" => summaryStatus = "interrupted" /\ exitCode = 130)

EventuallyTerminates == <>(phase \in Terminal)

============================================================================
