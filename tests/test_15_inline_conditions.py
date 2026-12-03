"""Inline breakpoint conditions, shared by both command parser builds."""
import os
import subprocess

from harness import ROOT, check_contains, check_not_contains, extract, run_scenario
from test_14_features import PROGRAM, _start, _iteration


def _inline(s, command, expected):
    check_contains(s.cmd(command), "breakpoint set", command)
    check_contains(s.cmd("show bp"), "if ", "stored condition")
    check_contains(s.cmd("c"), "breakpoint hit", "conditional hit")
    _iteration(s, expected)


def _symbol(s):
    _start(s)
    _inline(s, "b probe if iteration == 2", 2)


def _formal(s):
    _start(s)
    _inline(s, "break probe\tif\t(iteration >= 2) && (iteration < 4)", 2)
    s.cmd("c")
    _iteration(s, 3)
    check_contains(s.cmd("c"), "total=15", "after matching iterations")


def _file_line(s):
    _start(s)
    with open(os.path.join(ROOT, PROGRAM + ".c")) as source:
        line = next(i for i, text in enumerate(source, 1)
                    if "int result = iteration + 1;" in text)
    _inline(s, "break features.c:%d if iteration == 4" % line, 4)


def _address(s):
    _start(s)
    address = extract(s.cmd("b probe"), r"breakpoint set at (0x[0-9a-f]+)")
    s.cmd("del 1")
    _inline(s, "b " + address + " if iteration == 1", 1)


def _missing(s):
    _start(s)
    for command in ("b probe if", "break probe if\t ", "b if iteration == 1"):
        check_contains(s.cmd(command), "usage", command)
        check_contains(s.cmd("show bp"), "no breakpoints", "no partial creation")


def _bad_location(s):
    _start(s)
    check_contains(s.cmd("b missing_function if iteration == 1"),
                   "unknown symbol: missing_function", "invalid symbol")
    check_contains(s.cmd("b missing.c:999 if iteration == 1"),
                   "no line info", "invalid line")
    check_contains(s.cmd("show bp"), "no breakpoints", "no partial creation")


def _duplicate(s):
    _start(s)
    s.cmd("b probe if iteration == 4")
    check_contains(s.cmd("break probe if iteration == 0"),
                   "breakpoint already exists", "duplicate")
    out = s.cmd("show bp")
    check_contains(out, "if iteration == 4", "original preserved")
    check_not_contains(out, "if iteration == 0", "no implicit update")
    s.cmd("c")
    _iteration(s, 4)


def _false(s):
    _start(s)
    s.cmd("b probe if 0")
    out = s.cmd("c")
    check_contains(out, "total=15", "false condition finishes")
    check_not_contains(out, "breakpoint hit", "false condition does not stop")


def _temporary(s):
    _start(s)
    _inline(s, "tbreak probe if iteration == 3", 3)
    check_contains(s.cmd("show bp"), "no breakpoints", "temporary deleted")
    check_contains(s.cmd("c"), "total=15", "remaining iteration completes")


def _clear(s):
    _start(s)
    s.cmd("b probe if 0")
    check_contains(s.cmd("condition 1"), "cleared", "clear inline condition")
    s.cmd("c")
    _iteration(s, 0)


def _keyword_boundary(s):
    _start(s)
    check_contains(s.cmd("b notify_missing"), "unknown symbol: notify_missing",
                   "embedded if is not a separator")
    check_contains(s.cmd("show bp"), "no breakpoints", "invalid location unchanged")


def _bad_expression(s):
    _start(s)
    s.cmd("break probe if missing_if_variable")
    check_contains(s.cmd("show bp"), "if missing_if_variable", "full expression retained")
    check_contains(s.cmd("c"), "condition evaluation failed; stopping", "evaluation failure")
    _iteration(s, 0)


def run(r):
    subprocess.run(["gcc", "-g", "-O0", os.path.join(ROOT, PROGRAM + ".c"),
                    "-o", os.path.join(ROOT, PROGRAM)], check=True)
    cases = [
        ("IC-01", "bでシンボルと条件を同時指定", _symbol),
        ("IC-02", "break・タブ区切り・複合条件・継続", _formal),
        ("IC-03", "file:lineと条件", _file_line),
        ("IC-04", "実行時アドレスと条件", _address),
        ("IC-05", "条件・停止位置の欠落は追加せず拒否", _missing),
        ("IC-06", "不正な位置は追加せず拒否", _bad_location),
        ("IC-07", "重複停止点の条件を維持", _duplicate),
        ("IC-08", "偽の条件で終了まで継続", _false),
        ("IC-09", "条件付きtbreak", _temporary),
        ("IC-10", "conditionコマンドによる解除", _clear),
        ("IC-11", "識別子中のifを区切らない", _keyword_boundary),
        ("IC-12", "条件評価エラーで停止", _bad_expression),
    ]
    for tid, description, case in cases:
        run_scenario(r, [(tid, description, case)])
