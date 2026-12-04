# tdb-linux-c 開発ガイド

このリポジトリは、Linux x86-64 上で動作する学習・検証用のミニマルな
ソースレベルデバッガ `tdb` です。デバッグ対象は主に `gcc -g` で生成した
ELF/DWARF 付きの C 実行ファイルです。

プロジェクト／リポジトリ名は `tdb-linux-c`、リポジトリURLは
`https://github.com/ftsujikawa/tdb-linux-c` です。実行コマンドは `tdb` です。
Debianパッケージの構成と文書のインストール先は `packaging/build_deb.py` と
README.mdの「Debianパッケージでのインストール」を参照してください。
パッケージ名は `tdb-linux-c`、文書は `/usr/share/doc/tdb-linux-c/` に配置します。

## ライセンス管理

- 独自コード・ドキュメント・パッケージ作成処理はMIT。ルートの `LICENSE` が原文です。
- 著作権表示は `Copyright (c) 2026 Fumihito TSUJIKAWA`。
- libelf/libdwと生成パーサの条件は `THIRD_PARTY_NOTICES.md` と `licenses/` に保存します。第三者コードの表示はMITへ書き換えないでください。
- `.deb` には `LICENSE`、`packaging/copyright`、第三者告知・原文を同梱します。依存ライブラリや生成ツールを更新した場合は告知も確認してください。

## 現在の機能

- `ptrace(2)` を使った `run`、継続、命令/ソース行ステップ、step over、関数からの復帰、`kill`
- INT3 ソフトウェアブレークポイント。アドレス、シンボル、`file:line` で指定でき、最大32個
- 引数付き `run`（引用符・エスケープ、プログラム名込み64引数）、`condition`、`enable`/`disable`、`tbreak`、`ignore`、命中数表示
- `b`/`break`/`tbreak <loc> [if <expr>]` による停止条件の同時指定（共通の `ui.c` で解析）
- `x/<count><format><size> <expr>` によるメモリ表示（1〜1024要素、1/2/4/8バイト）
- x86 の DR0--DR3 を使うハードウェアウォッチポイント。書き込み監視、読み書き監視（`watch /r`）、1/2/4/8バイト指定に対応し、最大4個
- C風の式評価と代入。変数、`$`付きレジスタ、`*`、`&`、配列添字、`.`/`->`、算術・比較・論理・ビット演算に対応
- 10進、16進、8進、2進、char、文字列、ポインタなどの表示形式、および pretty/array/elements/output-radix 等の表示設定
- 汎用レジスタ、セグメント、フラグ、x87、SSE レジスタの表示。対応するレジスタへの `set` も可能
- libelf/GElf によるELFシンボル・PLT、libdwによるDWARF型・変数・行番号の読み込み、PIEロードベース変換
- `list` によるソース表示、`dis` による `objdump` 連携の逆アセンブル、`regs`/`tb`/`syms`/`x` による状態確認
- `PTRACE_O_TRACECLONE` によるスレッド追跡と、`PTRACE_O_TRACEFORK`/`TRACEVFORK` による子プロセス追跡。オールストップ、`threads`/`thread`、`lock`/`unlock` に対応
- `malloc`/`free`/`calloc`/`realloc` のブレークポイント型フックによるヒープ追跡とリーク表示
- Ctrl+C の SIGINT 転送、エラー時も継続する REPL

## 構成

- `dbg.h`, `dbg_globals.c`: 共通型、固定上限、グローバルなデバッガ状態
- `exec.c`: 対象起動、ptrace wait/continue、スレッド/プロセス管理、ブレークポイント、ウォッチポイント、step制御
- `memory.c`: 対象メモリの読み書き
- `elf_image.c`, `elf_image.h`: libelfハンドルとファイルの取得・解放
- `sym.c`: libelf/GElfによるELFシンボル・PLT、PIEロードベース、アドレス変換
- `dwarf.c`: libdwによる複数CUのDIE・型・変数・行番号の取得と検索。ハンドルは次のrunまたは終了まで保持
- `expr.c`: 式評価、値の整形、`print`/`set`/`show locals` 等。Bison版では `expr_eval_ast.c` が評価本体
- `expr_ast.c`, `expr_parse.c`, `expr_parser.y`, `expr_lexer.l`: 式ASTと任意生成パーサ
- `cmd.c`, `cmd_bison.c`, `cmd_parser.y`, `cmd_lexer.l`: コマンド解析。Bison/Flexが無い場合は `cmd.c` にフォールバック
- `heap.c`, `heap.h`: ヒープフック、確保履歴、リーク検出
- `ui.c`: REPL、コマンドディスパッチ、ソース/逆アセンブル/レジスタ/バックトレース表示
- `util.c`: ファイル名、アドレス変換などの共通処理
- `target.c`, `leak_target.c`, `thread_target.c`, `fork_target.c`: 手動確認用デバッグ対象
- `tests/`: Python標準ライブラリの対話テスト。`tests/fixtures/` は上限・argv・条件・メモリ表示の検証用

## ビルドとテスト

elfutils 0.171以上のlibelf/libdw開発パッケージとpkg-configが必須です。
Ubuntu: `sudo apt-get install libelf-dev libdw-dev pkg-config`。検証環境は0.190。
導入から検出・リンク確認までの手順は、README.mdの
「libelf／libdwの導入（Debian／Ubuntu）」と「ビルドと確認」を参照してください。

```sh
make
python3 tests/run.py
python3 tests/run.py 08a 08b
python3 tests/run.py 14 15 16
MAKEFLAGS='HAVE_BISON= HAVE_FLEX=' python3 tests/run.py
make -B  # 構成切替後は通常構成へ戻す
make clean
```

`bison` と `flex` が両方見つかる場合、Makefile は生成ソースをビルドし、
見つからない場合は手書きの `cmd.c` と `expr.c` のパーサを使います。生成物
（`cmd_parser.c`、`cmd_lexer.c`、`expr_parser.c` 等）はソース管理対象ではなく、
`make clean` で削除されます。

デバッグ対象は通常 `gcc -g` でビルドしてください。スレッド対象には
`-pthread` が必要です。`dis` の表示には実行時に `objdump` が必要です。
テストランナーは最初に `make -B` を実行します。2026-12-04のコード
`a75a202` の検証では、両構成ともsetupを含む全205件が成功しました。
elfutils移行ではセクション16を追加し、生成パーサ・手書きパーサ両構成で
全221件（setupを含む）が成功しています。
`.o` はGit追跡対象外です。生成パーサとビルド済みバイナリはコミット対象を
明示して除外し、ユーザーの生成物を無断で削除・復元しないでください。

## コマンドの入口

コマンド入力は `ui.c:handle()` から各サブシステムへ振り分けられます。
代表的な操作は `run`, `b`/`break`, `c`, `si`, `s`, `n`, `up`, `p`/`print`,
`tbreak`, `condition`, `enable`, `disable`, `ignore`, `set`, `watch`,
`threads`, `thread`, `lock`, `unlock`, `regs`, `tb`, `syms`,
`x`, `list`, `dis`, `dbg`, `lines`, `show`, `kill`, `q` です。完全な仕様は
`README.md` と `docs/01_要件定義書.md`--`docs/04_テスト仕様書.md`を参照してください。

## 実装上の重要事項

- アドレスは、ELF/DWARF内のデバッグアドレスと実行時アドレスを `to_debug_addr()` / `to_runtime_addr()` で変換します。PIE対応コードを変更する場合はこの境界を壊さないでください。
- `dbg.current_tid` は現在選択中のスレッドです。`dbg.pid` は `run` で起動した元プロセスのPIDであり、fork後の操作では対象TIDと所属TGIDを区別する必要があります。
- ブレークポイント命中時は元命令を復元してRIPを戻します。次の継続時にstep overして再アームするため、削除やウォッチポイント設定との順序に注意してください。
- 同時INT3は `thread_t.pending_breakpoint` に保持して通常の条件判定へ回します。同期処理内で無条件に通過させないでください。再アームの所有TIDと現在選択中TIDも区別してください。
- 条件は命中スコープで評価し、無視回数消費が先です。`p` の形式指定は両構成で使える `p /x expr` を例示してください。
- スレッド/プロセス停止時はオールストップを維持します。scheduler lock中は指定TIDだけを再開し、対象終了時にロックを解除して他を再開します。
- heap-traceはメインプロセス/メインスレッドを前提とした実装で、マルチスレッドからのallocator呼び出しは完全対応ではありません。
- `fork`/`vfork` の子が後で `execve` して別の実行ファイルになるケースは追跡対象外です。
- 固定上限は `dbg.h` と `heap.c` に定義されています。主なものはスレッド/プロセス64、ブレークポイント32、ウォッチポイント4、シンボル1024、変数256、行エントリ4096、ヒープ記録4096です。上限超過時はエラーまたは記録打ち切りになります。

## 変更時の進め方

1. 仕様変更なら、まず `docs/01_要件定義書.md` と関連する設計・テスト仕様を確認する。
2. 状態管理を追加する場合は `dbg.h` の構造体・上限・グローバル状態との整合性を確認する。
3. ptrace操作を変更した場合は、単一プロセス、スレッド、fork、ブレークポイント命中後の再開をそれぞれ確認する。
4. 式/DWARFを変更した場合は `target` と `tests/fixtures/` を使い、通常型、構造体、配列、ポインタ、PIEを確認する。
5. `make` と関連テストを実行し、REPLの出力文言を変更した場合はテストの期待値も更新する。

## 既知の制約

- 対応環境は Linux x86-64 のみ。リモートデバッグは未対応。
- libdwが形式を解釈しても、値評価の位置式は単独のDW_OP_fbreg／DW_OP_addrのみ。rbp+16をフレーム基準にするため-O0・フレームポインタが必要です。
- 1次元配列のみ。ビットフィールド、位置リスト、分離デバッグ・別ファイルの型参照、CFI巻き戻しは未対応。実DIEオフセットは0xf0000000未満、型キャッシュ128件です。
- 固定長配列による上限があり、大規模なシンボル、型メンバ、ヒープ記録は切り捨てられます。
- ヒープフックは対象プログラムのシンボル/PLT解決に依存します。
