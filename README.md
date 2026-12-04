# tdb-linux-c

Linux x86-64向けの、学習・検証用ミニマルソースレベルデバッガです。
`ptrace(2)`によるプロセス制御と、elfutils の `libelf`／`libdw` による
ELFシンボル・DWARFデバッグ情報（行番号・変数・型）の読み込みを実装しています。

リポジトリ: https://github.com/ftsujikawa/tdb-linux-c
プロジェクト名は `tdb-linux-c`、実行コマンドは `tdb`、
Debianパッケージ名は `tdb-linux-c` です。

## ライセンス

本プロジェクトの独自ソースコード、ドキュメント、パッケージ作成処理は
[MIT License](LICENSE) で公開します。著作権表示は
`Copyright (c) 2026 Fumihito TSUJIKAWA` です。
利用・改変・再配布時はライセンス本文と著作権表示を保持してください。

libelf／libdwにはLGPL-3.0-or-laterの条件が適用されます。
生成パーサ等を含む第三者の条件は
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) と [licenses/](licenses/) を参照してください。

## 主な機能

- ブレークポイント（アドレス/シンボル名/`file:line`指定）、ステップ実行
  （命令単位/ソース行単位/ステップオーバー/関数リターンまで実行）
- `b`/`break`/`tbreak <loc> [if <expr>]` による条件同時指定、条件の変更・解除、
  停止点の有効切替、一時停止点、無視回数・命中回数の管理
- 引数付き起動（引用符・空引数・エスケープ対応）と、個数・形式・サイズを
  指定できるメモリ表示（`x/32xb &buffer` など）
- ハードウェアウォッチポイント（値変化検知、読み書きアクセス監視）
- 変数・式評価（構造体/配列/ポインタ、メンバアクセス、`p /x`等の書式指定）
- レジスタ表示・代入（汎用レジスタ、x87/SSE浮動小数点レジスタ含む）
- マルチスレッド対応（`threads`/`thread`、スレッドごとのブレークポイント/
  ウォッチポイント伝播、オールストップ同期）
- スケジューラロック（`lock <tid>`/`unlock`）による単一スレッド実行制御
- マルチプロセス対応（`fork`/`vfork`で生成された子プロセスの自動追跡）
- ヒープトレース／メモリリーク検出（`malloc`/`free`/`calloc`/`realloc`）
- ソース表示・逆アセンブル（`objdump`連携）、DWARF情報の直接参照（`dbg`系）
- PIE/非PIE両対応、SIGINTのデバッギーへの転送

コマンド解析・式評価は`bison`/`flex`が利用可能な環境ではそれらで生成した
パーサを使用し、無い環境では自前実装のパーサへ自動的にフォールバックし
ます。両構成で使える書式として、表示形式は `p /x x` のように空白で
区切って指定してください。Bison版では `p/x x` は受け付けません。

## ビルド

```sh
git clone https://github.com/ftsujikawa/tdb-linux-c.git
cd tdb-linux-c
```

必要なツールは `gcc`、`make`、`pkg-config`、開発ライブラリは
elfutils 0.171以上の `libelf` と `libdw` です（検証環境: 0.190）。
ライブラリは必須で、未導入ならMakefileがエラーを表示します。逆アセンブルには `objdump`、自動テスト
には Python 3 を使用します。Bison/Flexは任意で、両方が揃った場合にのみ
生成パーサを使用し、どちらか一方でも欠ける場合は手書き版になります。

### libelf／libdwの導入（Debian／Ubuntu）

リポジトリのルートでビルドする前に、開発用ヘッダーとリンク用ライブラリを
インストールしてください。実行用パッケージだけではビルドできません。

```sh
sudo apt-get update
sudo apt-get install -y build-essential libelf-dev libdw-dev pkg-config binutils python3
# 生成パーサを使用する場合（任意）
sudo apt-get install -y bison flex
```

`libelf-dev` はELF読み込み、`libdw-dev` はDWARF読み込みに必要です。
`pkg-config` はMakefileがヘッダーとリンクオプションを取得するために使用します。
`binutils` は逆アセンブルおよび統合テストの `objdump`／`objcopy`／`strip` を提供します。

次のコマンドで両ライブラリの検出とバージョンを確認できます。
`--exists` は成功時に何も表示せず、終了コード0を返します。

```sh
pkg-config --exists 'libelf >= 0.171' 'libdw >= 0.171'
pkg-config --modversion libelf libdw
pkg-config --cflags --libs libdw libelf
```

検証環境では両方とも `0.190`、リンクオプションには `-ldw -lelf` が含まれます。
検出に失敗した場合は開発パッケージと `pkg-config` のインストールを確認してください。
標準以外の場所へ導入した場合は、その `.pc` ファイルのディレクトリを
`PKG_CONFIG_PATH` に追加し、実行時にも共有ライブラリを検索できるよう設定してください。

### ビルドと確認

```sh
make -B
ldd ./tdb  # libdw.so.1 と libelf.so.1 が解決されていることを確認
python3 tests/run.py 16  # ELF／DWARFライブラリ統合テスト
```

`tdb`本体と、動作確認用のサンプルデバッギー（`target`/`leak_target`/
`thread_target`/`fork_target`）が生成されます。`bison`/`flex`が入って
いれば自動検出して利用し、無ければ内蔵パーサにフォールバックします。

```sh
make clean   # 生成物一式を削除
```

対象プログラムはデバッグ情報付き・最適化なしでビルドするのが基本です。
現在のバックトレースはフレームポインタに依存します。

```sh
gcc -g -O0 -fno-omit-frame-pointer program.c -o program
```

別の環境から取得した同梱バイナリを使う場合や、パーサ構成を切り替えた場合は
`make -B` で再ビルドしてください。生成パーサの `.c`/`.h` は生成物です。

## 使い方

### Debianパッケージでのインストール

Ubuntu 24.04 amd64向けのパッケージをローカルで作成できます。
ビルドには前述の開発パッケージに加え、`dpkg-dev` が必要です。

```sh
sudo apt-get install -y dpkg-dev
python3 packaging/build_deb.py --version 0.1.0-1
sudo apt install ./dist/tdb-linux-c_0.1.0-1_amd64.deb
tdb
```

作成スクリプトは一時ディレクトリにソースをコピーして再ビルドします。
既存のバイナリ・オブジェクト・生成パーサは再利用しません。
出力は `dist/`、実行ファイルは `/usr/bin/tdb`、文書は
`/usr/share/doc/tdb-linux-c/` に配置します。バージョン指定は
`python3 packaging/build_deb.py --version 0.1.0-1` のように行います。

共有ライブラリの実行時依存は `dpkg-shlibdeps` で実バイナリから自動算出します。
検出できないライブラリがある場合は作成を中止します。Ubuntu 24.04での依存は
`libc6 (>= 2.34)`、`libdw1t64 (>= 0.171)`、`libelf1t64 (>= 0.142)` と
`binutils` です。圧縮ライブラリ等の間接依存はAPTが各ライブラリの依存に従って解決します。
インストール先に `libelf-dev`／`libdw-dev`、gcc、Bison/Flexは不要です。
ビルド時の最低バージョンと、使用シンボルから計算する実行時の最低バージョンは異なります。

`sudo dpkg -i` のみでは依存パッケージを取得できないため、`sudo apt install ./...deb`
を使用してください。他のDebian／Ubuntuリリースでは、その環境でパッケージを
再作成してください。パッケージ名やglibc等の互換性を考慮し、他リリースでの動作は保証しません。

```sh
dpkg-deb -f dist/tdb-linux-c_0.1.0-1_amd64.deb Package Version Architecture Depends
apt-get -s install ./dist/tdb-linux-c_0.1.0-1_amd64.deb  # インストール前の依存解決確認
sudo apt remove tdb-linux-c
```

旧パッケージ `mini-gdb` がインストール済みの場合も、上記のAPTによる
インストールで `tdb-linux-c` に置き換えます。同じ `/usr/bin/tdb` を所有するため、
Debianの [Conflicts／Replaces](https://www.debian.org/doc/debian-policy/ch-relationships.html)
を設定してファイル競合を防ぎます。

既存の `/usr/bin/tdb` がある環境では、ファイルの競合を事前に確認してください。
本体のMITライセンス、第三者ライセンスの告知と原文をパッケージに同梱します。
インストール後は `/usr/share/doc/tdb-linux-c/` の `LICENSE`、`copyright`、
`THIRD_PARTY_NOTICES.md`、`licenses/` で確認できます。
依存関係の算出方法は [Debianのdpkg-shlibdepsマニュアル](https://manpages.debian.org/bookworm/dpkg-dev/dpkg-shlibdeps.1.en.html) を参照してください。

### 対話操作

```sh
./tdb
(tdb) run target
(tdb) b add
(tdb) c
(tdb) p a
(tdb) p /x b
(tdb) regs
(tdb) tb
(tdb) kill
(tdb) q
```

`add` 内では引数 `a`/`b` を参照できます。呼び出し元 `main` のローカル変数
`x`/`y` はこの停止位置のスコープ外です。対象を終了する場合は `kill` を実行
してから `q` でデバッガを終了してください。

対応コマンドの一覧は`(tdb) help`で確認できます。主なものの例:

| コマンド | 例 | 概要 |
|---|---|---|
| `run` | `run <program> [args...]` | 引数付きデバッギー起動（引用符・エスケープ対応） |
| `b` / `break` | `b add if a == 10` / `b file.c:10` / `b 0x401000` | ブレークポイント設置（条件は任意） |
| `condition` | `condition 1 a == 10` / `condition 1` | 停止条件の設定・解除 |
| `enable` / `disable` | `disable 1` / `enable 1` | 停止点の無効化・再有効化 |
| `tbreak` / `ignore` | `tbreak add` / `ignore 1 3` | 一時停止点・次の指定回数の命中を無視 |
| `x` | `x/32xb &buffer` / `x/4dw &values` | 個数・表示形式・要素サイズを指定したメモリ表示 |
| `c` / `s` / `si` / `n` / `up` | | 継続 / 行ステップイン / 命令ステップ / 行ステップオーバー / リターンまで実行 |
| `p` / `print` | `p a` / `p /x a` | 現在のスコープで式評価・表示 |
| `set` | `set x = 1` / `set $rax = 0` | 変数・レジスタへの代入 |
| `watch` | `watch x` / `watch /r expr` | ハードウェアウォッチポイント設置 |
| `threads` / `thread` | `thread 2` | スレッド一覧・切替 |
| `lock` / `unlock` | `lock <tid>` | 指定スレッドのみ実行するロック |
| `regs` / `tb` / `syms` | | レジスタ・バックトレース・シンボル一覧表示 |
| `show` | `show bp` / `show locals` / `show leaks` | 各種状態表示 |
| `dis` / `l` / `list` | `dis add` / `list add` | 逆アセンブル・ソース表示 |
| `kill` / `q` | | デバッギー強制終了 / `tdb`終了 |

マルチスレッド（`thread_target.c`）・マルチプロセス（`fork_target.c`）
確認用のサンプルは、それぞれのソースコード先頭コメントに具体的な操作例
を記載しています。

### 追加コマンドの仕様

`run target "two words" ''` のように、空白を含む引数と空引数を渡せます。
プログラム名を含め最大64引数です。シェルは起動せず、変数展開・ワイルド
カード展開・リダイレクトは行いません。不正な引用符や引数超過は起動前に
拒否し、既存プロセスを維持します。新しい `run` は停止点を初期化します。

`b <loc> if <expr>` / `break <loc> if <expr>` で位置と停止条件を同時に
指定できます。例: `b add if a == 10 && b > 0`。位置はシンボル・アドレス・
`file:line` に対応し、`tbreak` でも同じ記法を使えます。`if` は独立した
単語として指定し、後ろには空でない条件式が必要です。重複する停止点の
条件は変更されません。変更・解除は `condition` を使います。

`condition <num> <expr>` は命中時のスレッド・スコープで整数式を評価し、
0なら継続、非0なら停止します。評価できない場合は診断して停止します。
`ignore <num> <count>` は条件評価に先立って次の指定回数の命中を無視します。
`show bp` は命中回数、残り無視回数、条件、一時停止点フラグも表示します。
`tbreak` は実際に停止した際に削除されます。番号は削除時に詰め直されます。
`if` 以降の式は設定時には評価しません。変数は対象の停止位置で有効である
必要があり、無視回数が残っている間は条件評価自体を行いません。

```text
(tdb) run target
(tdb) b add if a == 10 && b > 0
(tdb) show bp
(tdb) ignore 1 2
(tdb) c
(tdb) p a
(tdb) condition 1
(tdb) disable 1
(tdb) enable 1
(tdb) kill
(tdb) q
```

メモリ表示は `x/<count><format><size> <address-expression>` です。
個数は1〜1024、形式は `x`（16進）/`d`（符号付き10進）/`u`（符号なし）/
`o`（8進）/`t`（2進）/`c`（文字）、サイズは `b`/`h`/`w`/`g`
（1/2/4/8バイト）です。既定は1個・16進・8バイトで、文字形式のサイズ省略時
は1バイトです。アドレスには `&variable` やレジスタを使えます。

## テスト

`docs/04_テスト仕様書.md`に対応する自動テストスイートが`tests/`にあり
ます（サードパーティ依存なし、Python標準ライブラリのみ）。

```sh
python3 tests/run.py            # 全テストを実行
python3 tests/run.py 08a 08b    # 指定した章のみ実行
python3 tests/run.py 14 15      # 追加機能と条件同時指定
MAKEFLAGS='HAVE_BISON= HAVE_FLEX=' python3 tests/run.py  # 手書き版で全件
```

テスト開始時に `make -B` で再ビルドします。直近の検証では、追加12件を
含む全205件がBison/Flex構成・手書き構成の双方で成功しています
（2026-12-04、コード `a75a202`。件数はsetupを含むランナー集計）。
手書き版の検証後に通常構成へ戻す場合は `make -B` を実行してください。

詳細は[tests/README.md](tests/README.md)を参照してください。

## ドキュメント

`docs/`配下に要件定義書・基本設計書・詳細設計書・テスト仕様書を用意して
います。

- [01_要件定義書.md](docs/01_要件定義書.md) — 機能要件・非機能要件・制約事項
- [02_基本設計書.md](docs/02_基本設計書.md) — モジュール構成・コマンド仕様・処理方式
- [03_詳細設計書.md](docs/03_詳細設計書.md) — 関数単位の処理内容・処理フロー
- [04_テスト仕様書.md](docs/04_テスト仕様書.md) — テストケース一覧

## 制約・既知の限界

- 対応OS/アーキテクチャはLinux x86-64のみ
- `fork`/`vfork`した子プロセスは元と同一の実行ファイルを実行し続けること
  を前提とする（子プロセスによる`execve`での別プログラムへの切り替えは
  追跡対象外）
- ヒープトレースはメインスレッド／元プロセスのみを対象とする
- 条件式は命中時のスレッド・スコープで評価する。スタックフレーム選択、
  環境変数・作業ディレクトリの個別設定、ローカルattach/detachは未対応
- `tb` は `rbp` チェーン依存。デバッグ情報中のソースパスが別環境のものなら
  再ビルドが必要で、ソースパス置換コマンドは未対応
- 対話入力は改行込み255バイト以内。長いコマンドは分割される場合がある
- リモートデバッグ（別ホスト上のプロセスへのアタッチ）には対応しない
- ブレークポイント最大32個、ウォッチポイント最大4個（x86デバッグ
  レジスタDR0-DR3の制約）、シンボル最大1024個、同時追跡スレッド/プロセス
  最大64個などの固定上限あり

詳細は[01_要件定義書.md](docs/01_要件定義書.md)の「制約事項・前提条件」
「スコープ外事項」を参照してください。

## ELF／DWARFライブラリ

`elf_image.c` がファイルとlibelfハンドルを管理し、`sym.c` はGElf APIで
シンボルとPLTを読み込みます。`dwarf.c` はlibdwで複数コンパイル単位のDIE、
型、変数位置、行番号を取得し、既存の式評価・停止点モデルへ変換します。
型の遅延参照のため、DWARFハンドルは次回の `run` または終了まで保持します。

DWARF 4／5、DWARF64形式、PIE／非PIE、zlib／GNU形式の圧縮デバッグ情報を
統合テストで検証します。デバッグ情報がなくてもシンボルによる停止を利用でき、
`.symtab` がない場合は `.dynsym` に残る公開シンボルを使用します。

値評価は引き続き `-O0 -fno-omit-frame-pointer` を前提とし、変数位置は
単独の `DW_OP_fbreg`／`DW_OP_addr`、配列は1次元、構造体メンバは最大16個です。
ビットフィールド、複合位置式・位置リスト、別ファイルの型参照は未対応です。
型IDは32ビットで、実DIEオフセットは `0xf0000000` 未満に限ります。
CFIによる巻き戻し、共有ライブラリ全体の追跡、分離デバッグ情報の検索は未実装です。

ライブラリ統合の検証: `python3 tests/run.py 16`（gcc・objcopy・stripが必要）。
