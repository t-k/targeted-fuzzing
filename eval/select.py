#!/usr/bin/env python3
"""Pick benchmark targets from a survey (eval/survey.sh) for eval/trial.sh.

    select.py <survey.tsv> <set> [max] > targets.tsv

Sets:
  killable   B1 with labels: mutants that one or two seeds kill (not only by a timeout); those
             seeds are left out, so a search has to find a kill again
  hard       mutants the seeds reach but never kill (infected or not); no label, some may be
             equivalent
  infection  hard mutants that no seed infects, at a site where flipping the comparison kills on
             some seed (eval/flips_report.py's infection class); needs the flip survey:
             select.py <survey.tsv> infection <max> [flip-survey.tsv], by default flip-<h>.tsv
             next to survey-<h>.tsv
At most `max` targets (default 20), sampled by a hash of the mutant ID so that the choice is the
same on every run and does not depend on the order of the survey.
"""
import hashlib
import re
import sys


def main():
    path, kind = sys.argv[1], sys.argv[2]
    limit = int(sys.argv[3]) if len(sys.argv) > 3 else 20
    flip_kills = set()
    if kind == "infection":
        flip_path = sys.argv[4] if len(sys.argv) > 4 else re.sub(r"survey-([^/]*)$", r"flip-\1", path)
        with open(flip_path) as f:
            for line in f:
                c = line.rstrip("\n").split("\t")
                if not line.startswith("#") and len(c) >= 14 and c[5] not in ("error", "-") and int(c[7]) > 0:
                    flip_kills.add(c[1])
    rows = []
    with open(path) as f:
        for line in f:
            if line.startswith("#"):
                continue
            c = line.rstrip("\n").split("\t")
            if len(c) < 14 or c[5] in ("error", "-"):
                continue
            mid, site, rule, op, param = c[:5]
            reached, infected, killed, timeout = int(c[5]), int(c[6]), int(c[7]), int(c[10])
            kills, label = c[12], c[13]
            if kind == "killable":
                if not 1 <= killed <= 2 or killed == timeout:
                    continue
                leave = kills
            elif kind == "hard":
                if reached == 0 or killed != 0:
                    continue
                leave = "-"
            elif kind == "infection":
                if reached == 0 or killed != 0 or infected != 0 or site not in flip_kills:
                    continue
                leave = "-"
            else:
                sys.exit(f"unknown set {kind}")
            rows.append((hashlib.sha256(mid.encode()).hexdigest(), [mid, site, rule, op, param, leave, label]))
    rows.sort()
    for _, r in rows[:limit]:
        print("\t".join(r))
    print(f"select.py: {min(limit, len(rows))} of {len(rows)} {kind} mutants", file=sys.stderr)


if __name__ == "__main__":
    main()
