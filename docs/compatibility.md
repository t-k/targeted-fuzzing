# 互換性の確認表

以下は Linux 6.18.56 (aarch64) / Ubuntu clang 22.1.8 環境で、比較元 `libFuzzer`（`-fsanitize=fuzzer`）から移行先 `libtf_fuzzer`（`engine/tf_fuzzer.c`）への互換性を [eval/verify_product.py](../eval/verify_product.py) で自動検証した結果である（確認日: 2026-12-13、証跡: [2026-12-13-linux-arm64.json](evidence/2026-12-13-linux-arm64.json)）。

| 項目 | 合格条件 | 現状（Linux aarch64 / Clang 22.1.8 / 2026-12-13） |
|---|---|---|
| 公開APIとリンク | 既存の利用コードを変更せずビルドできる | 検証済み（`LLVMFuzzerTestOneInput` / `LLVMFuzzerInitialize` / `LLVMFuzzerCustomMutator` / `LLVMFuzzerMutate`、実プロジェクト `pulsetok`・`pulsec` ビルド確認） |
| コマンドライン | 対応する引数の意味、既定値、誤指定の扱いが一致する | 検証済み（`-runs`, `-max_total_time`, `-max_len`, `-seed`, `-timeout`, `-rss_limit_mb`, `-artifact_prefix`, `-exact_artifact_path`, `-print_final_stats`, `-only_ascii`, `-use_value_profile`, `-dict`, `-merge=1`, `-minimize_crash=1`, `-help=1`、未対応オプションは終了コード2で拒否） |
| 保存データ | 既存データが読めて原本を変更しない | 検証済み（既存シードのSHA-256完全一致、既存成果物・既存サマリーの上書きを`O_EXCL\|O_NOFOLLOW`で拒否） |
| 終了状態 | 成功、異常、中断の区別を既存CIが保持する | 検証済み（正常0、設定エラー2、クラッシュ/タイムアウト77、`SIGTERM`中断130） |
| 出力 | 既存のログ集計と成果物の収集が成功する | 検証済み（`stat::number_of_executed_units` / `average_exec_per_sec` / `peak_rss_mb`出力、成果物保存、UTF-8対応JSONサマリー） |
| 切り戻し | 移行前の版と原本で元の運用を復元できる | 検証済み（`libtf_fuzzer`のコーパス・クラッシュ成果物を`libFuzzer`で読み込み・再現確認、128.1ms、原本無傷） |

### 現時点の未対応項目（黙殺せず終了コード2で拒否）

- `-fork=N` / `-jobs=N` / `-workers=N`（並列マルチプロセス駆動）
- `-ignore_crashes=1` / `-ignore_timeouts=1` / `-ignore_ooms=1`
- `-merge_control_file=PATH` / `-cleanse_crash=1` / `-entropic=0` 等の詳細チューニングフラグ
- Windows / Linux x86_64 での実機検証（現在は Linux aarch64 と macOS arm64 のみ検証済み）
