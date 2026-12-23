# 互換性の確認表

以下は Linux 6.18.56 (aarch64) / Ubuntu clang 22.1.8 および macOS arm64 / Apple Clang 環境で、比較元 `libFuzzer`（`-fsanitize=fuzzer`）から移行先 `libtf_fuzzer`（`engine/tf_fuzzer.c`）への互換性を [eval/verify_product.py](../eval/verify_product.py) および `test/test_fuzzer_reliability.sh` で自動検証した結果である（初回確認日: 2026-12-13、証跡: [2026-12-13-linux-arm64.json](evidence/2026-12-13-linux-arm64.json)、v0.3.0 追補: 2026-12-23）。

| 項目 | 合格条件 | 現状（Linux aarch64・macOS arm64 / 2026-12-23） |
|---|---|---|
| 公開APIとリンク | 既存の利用コードを変更せずビルドできる | 検証済み（`LLVMFuzzerTestOneInput` / `LLVMFuzzerInitialize` / `LLVMFuzzerCustomMutator` / `LLVMFuzzerCustomCrossOver` / `LLVMFuzzerMutate`、実OSS `cJSON`・`fmt`・`lz4`・`pugixml` ビルド確認、`tf-cc`/`tf-cxx` で利用者 `main()` 上書きをリンク後検出） |
| コマンドライン | 対応する引数の意味、既定値、誤指定の扱いが一致する | 検証済み（`-runs`, `-max_total_time`, `-max_len`, `-seed`, `-timeout`, `-rss_limit_mb`, `-artifact_prefix`, `-exact_artifact_path`, `-print_final_stats`, `-only_ascii`, `-use_value_profile`, `-detect_leaks`, `-dict`, `-merge=1`, `-minimize_crash=1`, `-cleanse_crash=1`, `-fork=N`, `-ignore_crashes=1`, `-version=1`, `-help=1`/`-h`、未対応オプションは終了コード2＋代替案付きで拒否） |
| 入力長・メモリ整列 | リプレイ・コーパス・最小化・マージで黙殺切り詰めせず、UBSan 整列要件を満たす | 検証済み（`-max_len` 未指定時のコーパス読み込みは最大シード長に合わせ 1 MiB まで自動拡張、リプレイ・`-minimize_crash`・`-cleanse_crash` は既定 64 MiB まで許容、`-merge=1` は切り詰めファイルを生成せず `-max_len` 明示超過はスキップ、非 ASan ガードバッファは 16 バイト整列。判定関数は `engine/tf_policy.h` で PAL 証明済み） |
| 異常検知・診断保持 | スタック溢れ・ASan/LSan 診断・ハング中断・OOM・クラッシュ隔離が破綻しない | 検証済み（`sigaltstack` + `SA_ONSTACK` で無限再帰捕捉、ASan 既存ハンドラ温存、`abort()` 等の同期クラッシュで `__sanitizer_print_stack_trace` 出力、Linux LSan で入力単位リーク検出＋`leak-*` 保存＋`summary.json` 整合、ハング中 `SIGINT`/`SIGTERM` 即時 exit 130、`-merge=1` 子プロセス隔離、`-fork -ignore_crashes=1` クラッシュシード共有スキップ＋`crash_limit` exit 77、20ms 周期 RSS 監視＋`oom-*` 保存） |
| 保存データ | 既存データが読めて原本を変更しない | 検証済み（既存シードの SHA-256 完全一致、`-tf_summary`/明示 `-artifact_prefix`/`-exact_artifact_path` の起動時 preflight 検査、`O_EXCL\|O_NOFOLLOW` と `(st_dev, st_ino)` 照合、`umask` 尊重、`-fork` コーパス未指定時の一時共有コーパス自動作成・削除） |
| 終了状態 | 成功、異常、中断の区別を既存CIが保持する | 検証済み（正常0、設定/辞書/preflight エラー2、クラッシュ/タイムアウト/OOM/リーク/再起動上限77、`SIGINT`/`SIGTERM` 中断130） |
| 出力 | 既存のログ集計と成果物の収集が成功する | 検証済み（`INITED`/`PULSE`/`DONE cov: <edges> ft: <features>`、`-fork` 親の重複なし `cov`/`ft`・`corpus_size`・子プロセス込み `max_rss_kb`・合算 `stat::`、成果物保存、UTF-8 対応 JSON サマリー） |
| 切り戻し | 移行前の版と原本で元の運用を復元できる | 検証済み（`libtf_fuzzer` のコーパス・クラッシュ成果物を `libFuzzer` で読み込み・再現確認、128.1ms、原本無傷） |

### 現時点の未対応項目（黙殺せず終了コード2で拒否）

- `-jobs=N` / `-workers=N`（並列マルチプロセス駆動は `-fork=N` で提供）
- `-ignore_timeouts=1` / `-ignore_ooms=1`（クラッシュ継続は `-ignore_crashes=1` で提供）
- `-merge_control_file=PATH` / `-entropic=0` 等の詳細チューニングフラグ
- Windows での実機検証（現在は Linux x86_64 / Linux aarch64 と macOS arm64 で検証済み）
