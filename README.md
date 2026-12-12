# targeted-fuzzing

libFuzzerからの移行を目指す研究開発プロジェクトです。現時点では互換性、速度と検出性能の優位性、長時間の安定性を実証していません。本番での置き換えは推奨していません。

## 現在分かっていること

2026年12月11日のpulsecの保存結果（b1-infection-v2-20261211）では、20対象を各10回測定しました。lf_plainは1対象で1回、lf_dist_i2sは3対象で15回の検出を記録しました。単一の評価セットでの観測です。独立した製品の比較結果には使えません。旧形式の記録には実行の終了理由がなく、後から正常終了を証明できません。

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
