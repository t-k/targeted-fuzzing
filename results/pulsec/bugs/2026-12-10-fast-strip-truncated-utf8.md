# pulsec: fast-stripが型注釈を消すとき、途中で切れたUTF-8の後ろの改行を上書きする

- 対象: pulsec `a4c1fd6`（v0.4.8、現在のHEAD）、`native/compiler/fast-strip.c`の型注釈の空白化（458〜488行）
- 見つけ方: targeted-fuzzingの試行バイナリ（出力アダプタ込み、元のコードだけ実行）をlibFuzzerで20分・8ワーカー（約1100万実行）。プローブなしの`plain_compiler`も同じ入力で落ちる。
- 最小の入力（21バイト、`2026-12-10-fast-strip-truncated-utf8.input`）: `\nexport const a://\xE3\nx`
- 症状: `tmt_fast_strip_module(source, width, 0, ...)`の出力が入力と同じ長さで、18バイト目の改行（0x0A）が0x80になる。`native/compiler/fuzz.c`の`check_projection`（改行は変えてはならない）が`__builtin_trap()`で止まる。
- 原因: 空白化のループは先頭バイトだけを見て、`(c & 0xf0) == 0xe0`かつ`i + 3 <= last`なら3バイトをU+2002（`e2 80 82`）で上書きする。後続の2バイトが続きのバイト（`10xxxxxx`）かを確かめないので、型注釈`: //\xE3\nx`の中で`\xE3`の後ろの改行と`x`を巻き込む。2バイト（0xC2〜0xDF）と4バイト（0xF0〜0xF4）の分岐も同じ形。
- 直し方の案: 続きのバイトを確かめ、満たさなければ`p->failed = true`で断る（不正なUTF-8を含む消去範囲は扱わない）。SIMDの高速経路`tmt_erase_type_run`が同じ範囲をどう扱うかも確かめる。
- 回帰シード: 上の入力を`native/compiler`のファズコーパスに足す。
- 補足: B1の試行（変異を狙ったlibFuzzer、600試行）では9試行が「元のコードが失敗する入力」を見つけていた。入力を残していなかったので同じ不具合かは未確認（今は残すように直した）。プローブなしのlibFuzzerは20分・約2400万実行で見つけなかった。
