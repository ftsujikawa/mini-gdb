"""Additional functional, invalid-input and boundary coverage (10 each).

Each case uses a fresh process so failure cannot suppress later cases or
leak debugger settings into another test.
"""
import re

from harness import check_contains, check_not_contains, check_regex, run_scenario


def _setup(s):
    s.cmd("run target")
    s.cmd("b target.c:28")
    check_contains(s.cmd("c"), "target.c:28", "setup")


def _value(s, expression, expected):
    out = s.cmd("p " + expression)
    # Match a complete result line, not the terminal's echoed command.
    check_regex(out, r"(?m)^" + re.escape(expression) + r" = "
                + re.escape(str(expected)) + r"\r?$", expression)


def _expr(expression, expected):
    return lambda s: _value(s, expression, expected)


def _assign(s, assignment, expression, expected):
    s.cmd("set " + assignment)
    _value(s, expression, expected)


NORMAL = [
    ("演算子の優先順位", _expr("x + y * 2", 50)),
    ("括弧による優先順位", _expr("(x + y) * 2", 60)),
    ("比較と論理積", _expr("(x < y) && (y == 20)", 1)),
    ("ビット演算の組合せ", _expr("(x | y) ^ 3", 29)),
    ("シフトと加算", _expr("(x << 2) + (y >> 1)", 50)),
    ("剰余演算", _expr("y % 3", 2)),
    ("アドレス取得と間接参照", _expr("*(&x)", 10)),
    ("ポインタ経由のメンバ代入",
     lambda s: _assign(s, "ts_ptr->b = 42", "ts.b", 42)),
    ("配列メンバの代入",
     lambda s: _assign(s, "sa[1].c = 17", "sa_ptr[1].c", 17)),
    ("変数を使った式の代入",
     lambda s: _assign(s, "x = y * 3 + 1", "x", 61)),
]


def _invalid(command, diagnostic):
    def case(s):
        check_contains(s.cmd(command), diagnostic, command)
        # Invalid input must leave both the REPL and debuggee usable.
        _value(s, "x", 10)
    return case


ERRORS = [
    ("ゼロ除算", _invalid("p x / 0", "division by zero")),
    ("ゼロによる剰余", _invalid("p x % 0", "division by zero")),
    ("閉じ括弧の欠落", _invalid("p (x + y", "expected ')'")),
    ("存在しないメンバ", _invalid("p ts.missing", "member")),
    ("存在しないレジスタ参照", _invalid("p $missing", "unknown register")),
    ("非対応言語", _invalid("set language rust", "unknown language")),
    ("非対応基数", _invalid("set output-radix 3", "unknown output radix")),
    ("不正な表示形式", _invalid("set print format missing", "unknown print format")),
    ("不正なpretty設定", _invalid("set print pretty maybe", "usage")),
    ("負の表示要素数", _invalid("set print elements -1", "usage")),
]


def _int_boundary(value):
    return lambda s: _assign(s, "x = " + str(value), "x", value)


def _one_element(s):
    s.cmd("set sa[0].a = 11")
    s.cmd("set sa[1].a = 22")
    s.cmd("set print elements 1")
    out = s.cmd("p sa")
    check_contains(out, "a = 11", "first element")
    check_not_contains(out, "a = 22", "second element hidden")
    s.cmd("set print elements 0")
    check_contains(s.cmd("p sa"), "a = 22", "zero means unlimited")


BOUNDARIES = [
    ("整数ゼロ", _int_boundary(0)),
    ("整数-1", _int_boundary(-1)),
    ("符号付き32bit最大値", _int_boundary(2147483647)),
    ("符号付き32bit最小値", _int_boundary(-2147483648)),
    ("符号なし64bit最大値",
     lambda s: check_contains(s.cmd("p /u 0xffffffffffffffff"),
                             "= 18446744073709551615", "UINT64_MAX")),
    ("シフト幅0", _expr("1 << 0", 1)),
    ("64bitの最大有効シフト幅63", _expr("1 << 63", -9223372036854775808)),
    ("配列の先頭要素",
     lambda s: _assign(s, "sa[0].a = 31", "sa_ptr[0].a", 31)),
    ("配列の末尾要素",
     lambda s: _assign(s, "sa[2].c = 47", "sa_ptr[2].c", 47)),
    ("表示要素数1と0の境界", _one_element),
]


def run(r):
    for prefix, cases in (("N", NORMAL), ("E", ERRORS), ("B", BOUNDARIES)):
        for index, (description, case) in enumerate(cases, 1):
            def execute(s, case=case):
                _setup(s)
                case(s)
            run_scenario(r, [("EXT-%s%02d" % (prefix, index), description, execute)])
