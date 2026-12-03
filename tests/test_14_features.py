"""Argument passing, conditional/managed breakpoints and formatted memory."""
import os
import re
import subprocess
import shutil
import tempfile

from harness import ROOT, check, check_contains, check_not_contains, check_regex, run_scenario

PROGRAM = "tests/fixtures/features"


def _start(s, args=""):
    check_contains(s.cmd("run " + PROGRAM + args), "process started", "run")


def _break(s, temporary=False):
    _start(s)
    check_contains(s.cmd(("tbreak" if temporary else "b") + " probe"),
                   "breakpoint set", "break")


def _iteration(s, number):
    check_contains(s.cmd("p iteration"), "iteration = %d" % number, "iteration")


def _argv(s):
    _start(s, ' plain "two words" \'single words\' "" escaped\\ space "$HOME;*" tail\\ ')
    out = s.cmd("c")
    for expected in ("argc=8", "argv[1]=<plain>", "argv[2]=<two words>",
                     "argv[3]=<single words>", "argv[4]=<>",
                     "argv[5]=<escaped space>", "argv[6]=<$HOME;*>",
                     "argv[7]=<tail >", "total=15"):
        check_contains(out, expected, "argv")


def _bad_run(s):
    _break(s)
    check_contains(s.cmd('run "unterminated'), "unclosed quote", "quote")
    check_contains(s.cmd("c"), "breakpoint hit", "old process retained")
    _iteration(s, 0)


def _argc_limit(s):
    _start(s, " a" * 63)
    check_contains(s.cmd("c"), "argc=64", "max argc")
    check_contains(s.cmd("run " + PROGRAM + " a" * 64),
                   "too many run arguments", "argc overflow")


def _quoted_program(s):
    with tempfile.TemporaryDirectory(prefix="tdb argv ") as directory:
        path = os.path.join(directory, "program with spaces")
        shutil.copy2(os.path.join(ROOT, PROGRAM), path)
        check_contains(s.cmd('run "' + path + '" "hello world"'),
                       "process started", "quoted program")
        check_contains(s.cmd("c"), "argv[1]=<hello world>", "quoted program argv")


def _condition(s):
    _break(s)
    s.cmd("condition 1 iteration >= 3")
    check_contains(s.cmd("c"), "breakpoint hit", "conditional stop")
    _iteration(s, 3)
    check_contains(s.cmd("show bp"), "hits=4", "hit count")


def _false(s):
    _break(s)
    s.cmd("condition 1 0")
    out = s.cmd("c")
    check_contains(out, "total=15", "false condition")
    check_contains(out, "process exited", "false condition exit")
    check_not_contains(out, "breakpoint hit", "no visible stop")


def _clear(s):
    _break(s)
    s.cmd("condition 1 0")
    check_contains(s.cmd("condition 1"), "cleared", "clear")
    s.cmd("c")
    _iteration(s, 0)


def _bad_condition(s):
    _break(s)
    s.cmd("condition 1 missing_variable")
    check_contains(s.cmd("c"), "condition evaluation failed; stopping", "fail closed")
    _iteration(s, 0)


def _ignore(s):
    _break(s)
    s.cmd("ignore 1 2")
    s.cmd("c")
    _iteration(s, 2)
    check_contains(s.cmd("show bp"), "hits=3 ignore=0", "ignored hits")


def _disable(s):
    _break(s)
    s.cmd("disable 1")
    check_regex(s.cmd("show bp"), r"1\s+n\s+0x", "disabled flag")
    out = s.cmd("c")
    check_contains(out, "total=15", "disabled program completes")
    check_not_contains(out, "breakpoint hit", "disabled no stop")


def _enable(s):
    _break(s)
    s.cmd("disable 1")
    s.cmd("enable 1")
    s.cmd("c")
    _iteration(s, 0)
    s.cmd("disable 1")
    s.cmd("enable 1")
    s.cmd("c")
    _iteration(s, 1)


def _temporary(s):
    _break(s, temporary=True)
    check_contains(s.cmd("show bp"), "temporary", "temporary flag")
    s.cmd("c")
    _iteration(s, 0)
    check_contains(s.cmd("show bp"), "no breakpoints", "auto delete")
    out = s.cmd("c")
    check_contains(out, "total=15", "temporary continue")
    check_not_contains(out, "breakpoint hit", "no second stop")


def _restart(s):
    _break(s)
    s.cmd("condition 1 0")
    _start(s)
    check_contains(s.cmd("show bp"), "no breakpoints", "restart resets breakpoints")
    s.cmd("b probe")
    s.cmd("c")
    _iteration(s, 0)


def _bad_management(s):
    _break(s)
    for command in ("enable 0", "disable 2", "condition -1 x", "ignore 999 0"):
        check_contains(s.cmd(command), "invalid breakpoint number", command)
    for command in ("ignore 1 -1", "ignore 1 nope", "enable 1 extra"):
        check_contains(s.cmd(command), "usage", command)
    s.cmd("c")
    _iteration(s, 0)


def _parallel_condition(s, program, expression, expected, location="worker"):
    s.cmd("run " + program)
    check_contains(s.cmd("b " + location), "breakpoint set", "parallel breakpoint")
    s.cmd("condition 1 " + expression)
    check_contains(s.cmd("c"), "breakpoint hit", "parallel condition")
    check_contains(s.cmd("p " + expression), " = 1", "selected matching worker")
    s.cmd("del 1")
    out = s.cmd("c", timeout=15)
    check_contains(out, expected, "parallel completion")
    check_not_contains(out, "signal=11", "parallel no crash")


def _temporary_condition(s):
    _break(s, temporary=True)
    s.cmd("condition 1 iteration == 4")
    s.cmd("ignore 1 1")
    s.cmd("c")
    _iteration(s, 4)
    check_contains(s.cmd("show bp"), "no breakpoints", "conditional temporary deleted")
    check_contains(s.cmd("c"), "total=15", "complete")


def _memory(s, command, values):
    _break(s)
    s.cmd("c")
    out = s.cmd(command)
    actual = re.findall(r"(?m)^0x[0-9a-f]+ : (.+?)\r?$", out)
    check(actual == values, "%s: expected %r, got %r" % (command, values, actual))


def _bad_memory(s):
    _break(s)
    s.cmd("c")
    for command in ("x/0xb &bytes", "x/1025xb &bytes", "x/2zb &bytes", "x/2xx &bytes"):
        check_contains(s.cmd(command), "usage", command)
    check_contains(s.cmd("x/2xg 0xffffffffffffffff"), "range overflow", "address overflow")
    check_contains(s.cmd("x/1xb 0x1"), "memory read error", "unmapped")
    _iteration(s, 0)


def run(r):
    subprocess.run(["gcc", "-g", "-O0", os.path.join(ROOT, PROGRAM + ".c"),
                    "-o", os.path.join(ROOT, PROGRAM)], check=True)
    cases = [
        ("ARGV-01", "引用符・空引数・エスケープ・シェル非展開", _argv),
        ("ARGV-02", "不正な引用符は既存プロセスを保持", _bad_run),
        ("ARGV-03", "引数64個と上限超過", _argc_limit),
        ("ARGV-04", "空白を含む実行ファイルパス", _quoted_program),
        ("BP-01", "条件成立まで継続・ヒット数", _condition),
        ("BP-02", "条件不成立で最後まで継続", _false),
        ("BP-03", "条件解除", _clear),
        ("BP-04", "評価失敗時は停止", _bad_condition),
        ("BP-05", "指定回数のヒット無視", _ignore),
        ("BP-06", "停止点無効化", _disable),
        ("BP-07", "停止点再有効化・命中後の切替", _enable),
        ("BP-08", "一時停止点の自動削除", _temporary),
        ("BP-09", "再起動時の停止点初期化", _restart),
        ("BP-10", "不正な番号・無視回数", _bad_management),
        ("BP-11", "fork先の条件判定と継続", lambda s: _parallel_condition(s, "fork_target", "id == 2", "all children done")),
        ("BP-12", "スレッドの条件判定と継続", lambda s: _parallel_condition(s, "thread_target", "id == 2", "all workers done", "thread_target.c:40")),
        ("BP-13", "条件・無視回数付き一時停止点", _temporary_condition),
        ("MEM-01", "4バイトの16進表示", lambda s: _memory(s, "x/4xb &bytes", ["0x00", "0x01", "0x7f", "0x80"])),
        ("MEM-02", "符号付き32bit表示", lambda s: _memory(s, "x/4dw &numbers", ["-1", "-2147483648", "42", "2147483647"])),
        ("MEM-03", "符号なし32bit表示", lambda s: _memory(s, "x/1uw &numbers", ["4294967295"])),
        ("MEM-04", "2進表示", lambda s: _memory(s, "x/1tb &bytes[2]", ["0b01111111"])),
        ("MEM-05", "文字表示", lambda s: _memory(s, "x/3cb &bytes[5]", ["'A'", "'B'", "'C'"])),
        ("MEM-06", "不正書式・範囲・未マップメモリ", _bad_memory),
        ("MEM-07", "16bit要素とリトルエンディアン", lambda s: _memory(s, "x/2xh &bytes", ["0x0100", "0x807f"])),
        ("MEM-08", "最大1024要素の表示", lambda s: _memory(s, "x/1024xb &block", ["0x00"] * 1024)),
        ("MEM-09", "書式省略の互換性", lambda s: _memory(s, "x &numbers", ["0x80000000ffffffff"])),
    ]
    for tid, description, case in cases:
        run_scenario(r, [(tid, description, case)])
