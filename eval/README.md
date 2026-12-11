# Evaluation

The evaluation harness of docs/design.md, section 7. Every component is admitted through it.

## Layout

| Path | Runs on | Role |
|---|---|---|
| `containers/` | host | Campaign image: Clang 22 with libFuzzer and sanitizers, libclang, AFL++, Node |
| `eval/stage.sh` | host | Exports each target and targeted-mutation-c at their pinned commits into `build/eval` (`git archive` only) |
| `eval/build.sh` | container | Builds tmt-cc, instruments the target, links the harness binaries, and lists the mutants |
| `eval/survey.sh` | container | Runs every seed against every mutant (`harness/tf_survey.c`) |
| `eval/select.py` | either | Picks benchmark targets from a survey |
| `eval/trial.sh` | container | Kill-search trials per variant (libFuzzer with and without our parts, AFL++, AFL++ with CmpLog) |
| `eval/report.py` | either | Kills, medians, Vargha-Delaney A12 and Mann-Whitney U against a baseline |

Targets are described in `targets/` (see `targets/README.md`).

## Running

Fuzzing runs in the Tier 3 sandbox. `sbx vault` mounts only this repository, so the targets are
staged into `build/eval` first, and results are written to `results/`, which `--harvest` brings
back.

```sh
containers/build.sh                       # once; image targeted-fuzzing-dev:latest
sh eval/stage.sh pulsec                   # host
sbx vault --image targeted-fuzzing-dev:latest --cpus 8 --memory 16G --harvest -- \
  sh -c 'sh eval/build.sh pulsec lf afl cmplog && sh eval/survey.sh pulsec'
python3 eval/select.py results/pulsec/survey-compiler.tsv killable 20 > results/pulsec/b1-killable.tsv
sbx vault --image targeted-fuzzing-dev:latest --cpus 8 --memory 16G --harvest -- \
  sh eval/trial.sh pulsec compiler results/pulsec/b1-killable.tsv b1-killable
python3 eval/report.py results/pulsec/b1-killable/trials.tsv lf_plain
```

## Notes

- 検出件数は試行の結果から数える。検出した試行の実行回数が`?`または空欄の場合、その変異・方式の実行回数の中央値と基準方式との比較を`n/a`と表示する。検出までの秒数を使うには`report.py <trials.tsv> <baseline> seconds`を実行する。A12とWilcoxon検定の全体集計には、選んだ指標で比較できた変異を使う。
- Site IDs come from the order in which `eval/build.sh` compiles the instrumented sources; every
  flavor compiles them in the same order and the script checks that the site tables agree.
  Each source's first ID is recorded in `results/<target>/site-bases.tsv` (it comes back with
  `--harvest`; `build/` does not). With a record that matches the tmt-cc commit, the flags and the
  sources, the sources compile in parallel, each from its recorded ID, and the result is checked
  against the record; on a difference the flavor is compiled again one source after another.
  Measured on 2026-12-10 (8 CPUs, busy host): pulsec lf+afl 263 s to 124 s, fireemu-fstar lf 286 s
  to 162 s, with identical site tables and mutant lists.
- The kill search keeps the inputs it ran in `history.bin` (harness/tf_history.c); `eval/trial.sh`
  replays them to classify a kill that depends on earlier inputs as `stateful`.
- Mutants are TMT-C's own list (`tmtc list`) joined with the site table by file, line and column
  (`eval/mutants.py`). Only probe-eligible mutants are used.
- The killable set is chosen from mutants that the target's own seeds kill. This favours
  libFuzzer-like baselines, whose corpora resemble those seeds, so it is a conservative test of
  our parts.
