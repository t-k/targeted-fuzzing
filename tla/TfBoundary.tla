---------------------------- MODULE TfBoundary ----------------------------
EXTENDS Naturals, TLC

CONSTANTS Seeds, Budget, Edits
VARIABLES phase, remaining, editsLeft, runs, originals, published

vars == <<phase, remaining, editsLeft, runs, originals, published>>
Init == /\ phase = "originals"
        /\ remaining = Seeds
        /\ editsLeft = 0
        /\ runs = 0
        /\ originals = 0
        /\ published = 0

Original(hit) ==
    /\ phase = "originals"
    /\ remaining > 0 /\ runs < Budget
    /\ runs' = runs + 1
    /\ originals' = originals + 1
    /\ remaining' = remaining - 1
    /\ phase' = IF hit THEN "done" ELSE phase
    /\ published' = IF hit THEN 1 ELSE published
    /\ UNCHANGED editsLeft

Rewind ==
    /\ phase = "originals" /\ remaining = 0 /\ runs < Budget /\ Edits > 0
    /\ phase' = "observe"
    /\ remaining' = Seeds
    /\ UNCHANGED <<editsLeft, runs, originals, published>>

Observe(hit, observed) ==
    /\ phase = "observe" /\ remaining > 0 /\ runs < Budget
    /\ runs' = runs + 1
    /\ remaining' = remaining - 1
    /\ editsLeft' = IF observed /\ ~hit THEN Edits ELSE 0
    /\ phase' = IF hit THEN "done" ELSE IF observed THEN "edit" ELSE "observe"
    /\ published' = IF hit THEN 1 ELSE published
    /\ UNCHANGED originals

Edit(hit, attempted) ==
    /\ phase = "edit" /\ editsLeft > 0 /\ runs < Budget
    /\ (hit => attempted)
    /\ runs' = IF attempted THEN runs + 1 ELSE runs
    /\ editsLeft' = editsLeft - 1
    /\ phase' = IF hit THEN "done" ELSE IF editsLeft = 1 THEN "observe" ELSE "edit"
    /\ published' = IF hit THEN 1 ELSE published
    /\ UNCHANGED <<remaining, originals>>

Finish ==
    /\ phase # "done"
    /\ runs = Budget \/ (remaining = 0 /\ (phase = "observe" \/ (phase = "originals" /\ Edits = 0)))
    /\ phase' = "done"
    /\ UNCHANGED <<remaining, editsLeft, runs, originals, published>>

Next == (\E hit \in BOOLEAN : Original(hit))
        \/ Rewind
        \/ (\E hit, observed \in BOOLEAN : Observe(hit, observed))
        \/ (\E hit, attempted \in BOOLEAN : Edit(hit, attempted))
        \/ Finish
        \/ (phase = "done" /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Bounded == runs \in 0..Budget /\ remaining \in 0..Seeds /\ editsLeft \in 0..Edits
OriginalsFirst == phase \in {"observe", "edit"} => originals = Seeds
PublishedOnlyAtEnd == published \in 0..1 /\ (published = 1 => phase = "done")
EventuallyDone == <>(phase = "done")

============================================================================
