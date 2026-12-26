# 互換性の確認表

以下は Linux 6.18.56 (aarch64) / Ubuntu clang 22.1.8 および macOS arm64 / Apple Clang 環境で、比較元 `libFuzzer`（`-fsanitize=fuzzer`）から移行先 `libtf_fuzzer`（`engine/tf_fuzzer.c`）への互換性を [eval/verify_product.py](../eval/verify_product.py)、`test/test_fuzzer_reliability.sh`、および19の実世界OSSリポジトリに対する隔離Dogfoodingで検証した結果である（初回確認日: 2026-12-13、証跡: [2026-12-13-linux-arm64.json](evidence/2026-12-13-linux-arm64.json)、v0.4.0 追補: 2026-12-26）。

| 項目 | 合格条件 | 現状（Linux aarch64・macOS arm64 / 2026-12-26） |
|---|---|---|
| 公開APIとリンク | 既存の利用コードを変更せずビルドできる | 検証済み（`LLVMFuzzerTestOneInput` / `LLVMFuzzerInitialize` / `LLVMFuzzerCustomMutator` / `LLVMFuzzerCustomCrossOver` / `LLVMFuzzerMutate`、静的アーカイブ内ハーネスのリンク互換、19実OSSビルド確認、`tf-cc`/`tf-cxx` で利用者 `main()` 上書き検出および未計測 `counters=0` 警告） |
| コマンドライン | 対応する引数の意味、既定値、誤指定の扱いが一致する | 検証済み（`-runs` は初期シード込み総数、`-max_total_time`, `-max_len`, `-seed`（`0`は乱数）, `-timeout`, `-reload`（既定1秒）, `-rss_limit_mb`, `-malloc_limit_mb`（既定は`-rss_limit_mb`）, `-create_missing_dirs`, `-artifact_prefix`, `-exact_artifact_path`, `-print_final_stats`, `-only_ascii`, `-use_value_profile`（既定Adaptive VP）, `-strict_flags=0\|1`, `-detect_leaks`, `-dict`, `-merge=1`, `-minimize_crash=1`, `-cleanse_crash=1`, `-fork=N`, `-ignore_crashes=1`, `-version=1`, `-help=1`/`-h`。無害な互換チューニングフラグは1行集約警告で受理し `-strict_flags=1` で拒否、未知オプションや空値パスは終了コード2で拒否） |
| 入力長・メモリ整列 | リプレイ・コーパス・最小化・マージで黙殺切り詰めせず、UBSan 整列要件を満たす | 検証済み（再帰コーパス読み込み・マージ・自動 `max_len` 拡張、リプレイ・`-minimize_crash`・`-cleanse_crash` は既定 64 MiB まで許容、単一/複数ファイル再生は明示指定時のみ成果物保存、非 ASan ガードバッファは 16 バイト整列、MSan 向け `__msan_unpoison` 対応。判定関数は `engine/tf_policy.h` で PAL 証明済み） |
| 異常検知・診断保持 | スタック溢れ・ASan/LSan 診断・ハング中断・OOM・クラッシュ隔離が破綻しない | 検証済み（`sigaltstack` + `SA_ONSTACK`、ASan 既存ハンドラ温存、`SIGPIPE` 捕捉・`-fork` `SIGKILL` の共有メモリ入力回収、256B以下のクラッシュ入力16進/Base64ダンプ、watchdogフック隔離＋指数バックオフ＋終了時フォールバックリングによるLSan確実帰属、`-minimize_crash`/`-cleanse_crash` のLSanリーク対応と36〜53倍高速化＋`SIGINT`部分保存、`-fork -ignore_crashes=1` の成果物上限 `TF_MAX_ARTIFACTS`） |
| 保存データ | 既存データが読めて原本を変更しない | 検証済み（一時ファイル→`link()`→`unlink()` 原子的公開、既存シードの SHA-256 完全一致、`-tf_summary`/明示 `-artifact_prefix`/`-exact_artifact_path` の起動時 preflight 検査、`O_EXCL\|O_NOFOLLOW` と `(st_dev, st_ino)` 照合、`umask` 尊重、`-fork` コーパス未指定時の一時共有コーパス自動作成・削除） |
| 終了状態 | 成功、異常、中断の区別を既存CIが保持する | 検証済み（正常0、設定/辞書/preflight/`counters=0`＋`-strict_flags=1`エラー2、クラッシュ/タイムアウト/OOM/リーク/再起動上限77、`SIGINT`/`SIGTERM` 中断130、対象外`SIGPIPE` 141＋`interrupted` summary） |
| 出力 | 既存のログ集計と成果物の収集が成功する | 検証済み（`INITED`（シード数・総バイト数付き）/`PULSE`/`DONE cov: <edges> ft: <features>`、`FORK-DONE`（`artifact=`付き）、`REPLAY-OK`、コーパススキップ理由別内訳、全終了経路の `stat::`、UTF-8 対応 JSON サマリー（`cov`, `average_exec_per_sec`, `new_units_added`, `seed_str`）） |
| 切り戻し | 移行前の版と原本で元の運用を復元できる | 検証済み（`libtf_fuzzer` のコーパス・クラッシュ成果物を `libFuzzer` で読み込み・再現確認、128.1ms、原本無傷） |

### 現時点の未対応項目（黙殺せず終了コード2で拒否）

- `-jobs=N` / `-workers=N`（並列マルチプロセス駆動は `-fork=N` で提供）
- `LLVMFuzzerInitialize` 内で常駐バックグラウンドスレッドを生成し、その応答を待つターゲットに対する fork 系モード（`-fork` / `-merge` / `-minimize_crash` / `-cleanse_crash`）は `fork()` 後に子へスレッドが引き継がれないためハングし得る（起動時にマルチスレッド検出警告を出力）
- `-ignore_timeouts=1` / `-ignore_ooms=1`（クラッシュ継続は `-ignore_crashes=1` で提供）
- `-merge_control_file=PATH` や意味が変わる詳細オプション（無害なチューニングフラグ14種は既定で警告受理、`-strict_flags=1` で拒否）
- Windows での実機検証（現在は Linux x86_64 / Linux aarch64 と macOS arm64 で検証済み）
