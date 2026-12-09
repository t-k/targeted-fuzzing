# Targets

Each directory describes one target repository for the evaluation (docs/design.md, section 7).
`target.sh` is sourced by `eval/stage.sh` on the host and by `eval/build.sh` in the campaign
container, from the staged source tree.

| Variable | Meaning |
|---|---|
| `TF_REPO` | Host path of the repository (staging only) |
| `TF_COMMIT` | Pinned commit; staging exports `TF_PATHS` at this commit with `git archive` |
| `TF_CPPFLAGS`, `TF_CFLAGS`, `TF_LDLIBS` | Flags for every compile and link |
| `TF_INSTRUMENT` | Sources compiled with TMT-C probes (the mutation targets) |
| `TF_HARNESSES` | Harness names; `tf_harness_<name>` sets `H_SRC`, `H_DEFS`, `H_EXTRA` (extra sources in the harness's link) and `H_SEEDS` (seed globs) |
| `tf_prepare` | Generates sources and seeds inside the container; may set more variables |
| `tf_lib_srcs` | Prints the library sources shared by every harness, after `tf_prepare` |

An optional `observe.c` defines `tf_target_observe` (harness/tf_harness.h) to report outputs
that the target's harness only checks for properties.
