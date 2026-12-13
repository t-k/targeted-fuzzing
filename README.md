# targeted-fuzzing

libFuzzerからの移行を目指す研究開発プロジェクトです。現時点では互換性、速度と検出性能の優位性、長時間の安定性を実証していません。本番での置き換えは推奨していません。

## 現在分かっていること

- **スタンドアロン互換エンジン（`libtf_fuzzer`、`engine/tf_fuzzer.c`）**: `-fsanitize=fuzzer-no-link`＋`libtf_fuzzer.a` で既存の `LLVMFuzzerTestOneInput` / `LLVMFuzzerInitialize` / `LLVMFuzzerCustomMutator` / `LLVMFuzzerMutate` を無改変リンクでき、`-merge=1`・`-minimize_crash=1`・単体再生・単調時計ナノ秒サマリに対応しています。
- **2026年12月13日の同条件比較（`sbx vault` / Linux arm64 / Clang + ASan + UBSan）**:
  - 合成ベンチマーク（[eval/bench_compare.py](eval/bench_compare.py)）: スループット 1,368,755 vs 639,860 exec/s（**2.14倍**）、検出 20/25 vs 13/25。
  - 実プロジェクト `pulsetok`（`vocab`、10対象×10試行×20秒、エラー0件）: `lf_plain` 2/100 に対し `tf_plain` **9/100**（A12=0.89, p=0.002、悪化0件）。
  - 実プロジェクト `pulsec`（`compiler`、10対象×10試行×15秒、エラー0件）: `lf_plain` 4/10対象・22/100試行に対し `tf_plain` **6/10対象・37/100試行**（秒数 mean A12=0.630, Wilcoxon p=0.031 / 実行回数 mean A12=0.597, p=0.031、悪化0件）。
- 2026年12月11日のpulsecの保存結果（b1-infection-v2-20261211）では、20対象を各10回測定し、lf_plainは1対象で1回、lf_dist_i2sは3対象で15回の検出を記録しました。
- 独立アーカイブ化したB1+B2フルセットでの自動判定（[eval/replacement.py](eval/replacement.py)）と長時間安定性・全互換項目の版別証跡は未完了のため、正式リリース判定は保留です。

## 資料

- [製品の目標](docs/vision.md)と[設計](docs/design.md)
- [集計と証跡の保存](docs/evaluation.md)
- [互換性](docs/compatibility.md)と[移行・切り戻し](docs/migration.md)
- [信頼性](docs/reliability.md)と[リリース判定](docs/release-criteria.md)

保存結果の集計はPythonの標準ライブラリだけで行えます。リポジトリのルートで次を実行します。

```sh
python3 -B -m unittest discover -s test
python3 -B -m eval.report /path/to/trials.tsv lf_plain seconds
```

ライセンスは未指定です。配布条件の確定は公開前の課題です。
