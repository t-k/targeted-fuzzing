#!/bin/sh
# Each broken variant of all 7 TLA+ models must make TLC report a violation; a variant that
# passes means a property is too weak to notice that mistake.
set -eu
cd "$(dirname "$0")"
W=$(mktemp -d "${TMPDIR:-/tmp}/tfmutants.XXXXXX")
trap 'rm -rf "$W"' EXIT
fail=0

check_model() { # model_base, name, perl substitution
  base=$1
  name=$2
  sub=$3
  mkdir -p "$W/${base}-${name}"
  perl -0pe "$sub" "${base}.tla" >"$W/${base}-${name}/${base}.tla"
  if cmp -s "${base}.tla" "$W/${base}-${name}/${base}.tla"; then
    echo "BAD VARIANT ${base}/${name}: substitution did not apply"
    fail=1
    return
  fi
  cp "${base}.cfg" "$W/${base}-${name}/"
  if (cd "$W/${base}-${name}" && tla2tools -workers 4 -metadir "$W/${base}-${name}/states" "${base}.tla" -config "${base}.cfg" >log 2>&1); then
    echo "NOT CAUGHT ${base}/${name}"
    fail=1
  elif grep -qE 'Error:.*violated|is violated(\.| by the initial state:)|Temporal properties were violated' "$W/${base}-${name}/log"; then
    echo "caught ${base}/${name}: $(grep -m1 -E 'Error:.*violated|is violated(\.| by the initial state:)|Temporal properties were violated' "$W/${base}-${name}/log" | cut -c1-110)"
  else
    echo "TLC ERROR (not a property violation) ${base}/${name}:"
    tail -n 20 "$W/${base}-${name}/log"
    fail=1
  fi
}

# --- Archive broken variants ---
# Publish before all 4 files are copied.
check_model Archive publish-incomplete 's/files = 4/files >= 3/'
# Second writer steals ownership.
check_model Archive steal-owner 's/owner = 0 \/\\ owner\x27 = w/owner\x27 = w/'

# --- TfCampaign broken variants ---
check_model TfCampaign recover-ignores-outputs 's/IF out\[t\] = "kill" THEN "killed"\n  ELSE IF out\[t\] = "bug" THEN "original"\n  ELSE //'
check_model TfCampaign stall-not-journaled 's/\/\\ jlvl. = \[jlvl EXCEPT !\[t\] = @ - 1\]/\/\\ jlvl\x27 = jlvl/'
check_model TfCampaign recover-keeps-running 's/ELSE IF jst\[t\] = "running" THEN "queued"\n  //'
check_model TfCampaign write-kill-twice 's/(WriteKill ==\n  \/\\ active \/= None\n  \/\\ prog\[active\] = "infected"\n)  \/\\ out\[active\] = "none"\n/$1/'
check_model TfCampaign triage-running 's/(Triage\(t\) ==\n  \/\\ st\[t\] = )"queued"/$1st[t]/'
check_model TfCampaign no-schedule-fairness 's/  \/\\ WF_vars\(\\E t \\in Targets : Schedule\(t\)\)\n//'
check_model TfCampaign stall-forever 's/IF lvl\[t\] > 0/IF lvl[t] >= 0/; s/\[lvl EXCEPT !\[t\] = @ - 1\]/[lvl EXCEPT ![t] = IF @ = 0 THEN 0 ELSE @ - 1]/; s/\[jlvl EXCEPT !\[t\] = @ - 1\]/[jlvl EXCEPT ![t] = IF @ = 0 THEN 0 ELSE @ - 1]/'

# --- TfBoundary broken variants ---
# Rewind before all originals are checked.
check_model TfBoundary rewind-early 's/remaining = 0 \/\\ runs < Budget \/\\ Edits > 0/runs < Budget \/\\ Edits > 0/'
# Publish without entering done phase.
check_model TfBoundary publish-while-running 's/phase\x27 = IF hit THEN "done" ELSE phase/phase\x27 = phase/'

# --- TfFuzzer broken variants ---
# Saving a new corpus unit without O_EXCL overwrites an original seed.
check_model TfFuzzer overwrite-original-seed 's/origSeedsIntact\x27 = origSeedsIntact/origSeedsIntact\x27 = IF newCov THEN FALSE ELSE origSeedsIntact/'
# OOM exits 0 instead of 77.
check_model TfFuzzer oom-exits-ok 's/phase\x27 = "done_oom"\n         \/\\ summaryStatus\x27 = "oom"\n         \/\\ exitCode\x27 = 77/phase\x27 = "done_oom"\n         \/\\ summaryStatus\x27 = "oom"\n         \/\\ exitCode\x27 = 0/'
# Empty corpus skips fallback execution (runs=0 on done_ok).
mkdir -p "$W/TfFuzzerEmpty-skip-fallback"
perl -0pe 's/runs\x27 = runs \+ 1\n    \/\\ corpusCount\x27 = 1\n    \/\\ IF runs \+ 1 >= MaxRuns/runs\x27 = runs\n    \/\\ corpusCount\x27 = 0\n    \/\\ IF runs >= MaxRuns/' TfFuzzer.tla >"$W/TfFuzzerEmpty-skip-fallback/TfFuzzer.tla"
cp TfFuzzerEmpty.cfg "$W/TfFuzzerEmpty-skip-fallback/"
if (cd "$W/TfFuzzerEmpty-skip-fallback" && tla2tools -workers 2 -metadir "$W/TfFuzzerEmpty-skip-fallback/states" TfFuzzer.tla -config TfFuzzerEmpty.cfg >log 2>&1); then
  echo "NOT CAUGHT TfFuzzerEmpty/skip-fallback"
  fail=1
elif grep -qE 'Error:.*violated|is violated(\.| by the initial state:)|Temporal properties were violated' "$W/TfFuzzerEmpty-skip-fallback/log"; then
  echo "caught TfFuzzerEmpty/skip-fallback: $(grep -m1 -E 'Error:.*violated|is violated(\.| by the initial state:)|Temporal properties were violated' "$W/TfFuzzerEmpty-skip-fallback/log" | cut -c1-110)"
else
  echo "TLC ERROR TfFuzzerEmpty/skip-fallback:"
  tail -n 20 "$W/TfFuzzerEmpty-skip-fallback/log"
  fail=1
fi

# --- TfMinimize broken variants ---
# Saving without O_EXCL clobbers existing destination file.
check_model TfMinimize clobber-existing-dest 's/\/\\ UNCHANGED <<origIntact, existingDestIntact, bestSize, bestVerified, runs>>/\/\\ existingDestIntact\x27 = FALSE\n         \/\\ UNCHANGED <<origIntact, bestSize, bestVerified, runs>>/'
# Interrupt saves unverified input before VerifyOrig succeeds.
check_model TfMinimize interrupt-saves-unverified 's/saved\x27 = \(phase = "minimizing" \/\\ bestVerified \/\\ bestSize < InitSize \/\\ saveOk\)/saved\x27 = saveOk/'

# --- TfFork broken variants (M3 regression guards) ---
check_model TfFork exhausted-returns-ok 's/ELSE IF respawnExhausted THEN\n         \/\\ phase\x27 = "done_crash_limit"\n         \/\\ exitCode\x27 = 77\n       //'
check_model TfFork exhausted-forgets-flag 's/\/\\ respawnExhausted\x27 = TRUE\n         \/\\ stopRequested\x27 = TRUE\n         \/\\ UNCHANGED <<sharedCov, stalledRespawns, totalRespawns, ignoreCrashes, badSeedPending, phase, exitCode>>/\/\\ UNCHANGED <<sharedCov, stalledRespawns, totalRespawns, respawnExhausted, stopRequested, ignoreCrashes, badSeedPending, phase, exitCode>>/g'
check_model TfFork respawn-past-limit 's/ELSE IF ~stopRequested \/\\ stalledRespawns < MaxRespawns \/\\ totalRespawns < MaxTotalRespawns THEN/ELSE IF ~stopRequested THEN/g'
check_model TfFork crash-returns-ok 's/IF crashes > 0 \/\\ ~ignoreCrashes THEN\n         \/\\ phase\x27 = "done_crash"\n         \/\\ exitCode\x27 = 77\n       ELSE //'
check_model TfFork bad-seed-not-skipped 's/\/\\ badSeedPending\x27 = FALSE\n         \/\\ UNCHANGED <<active, sharedCov, stalledRespawns, respawnExhausted, stopRequested, ignoreCrashes, phase, exitCode>>/\/\\ UNCHANGED <<active, sharedCov, stalledRespawns, respawnExhausted, stopRequested, ignoreCrashes, badSeedPending, phase, exitCode>>/'

# --- TfCampaignStatus broken variants ---
# Engine error masked as NOT_KILLED_WITHIN_BUDGET.
check_model TfCampaignStatus mask-engine-error 's/ELSE IF cur = "ENGINE_ERROR" \\\/ out = "ENGINE_ERROR" THEN "ENGINE_ERROR"\n  //'
# Incomplete campaign returns exit code 0.
check_model TfCampaignStatus incomplete-exits-zero 's/ELSE IF AnyIncomplete THEN 3/ELSE IF AnyIncomplete THEN 0/'

exit $fail
