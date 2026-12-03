"""End-to-end coverage for the elfutils backend (no Python dependencies)."""
import os
import shutil
import subprocess
import tempfile

from harness import ROOT, check_contains, check_regex, run_scenario


def _value(s, expression, expected):
    check_regex(s.cmd("p " + expression), r"=\s*%d\b" % expected, expression)


def _stop(s, path):
    s.cmd("run " + path)
    check_contains(s.cmd("b library_worker.c:6"), "breakpoint set")
    check_contains(s.cmd("c"), "breakpoint hit")


def _values(s, path):
    _stop(s, path)
    for expression, expected in (("record->value", 7), ("record->items[2]", 33),
                                 ("record->next->value", 9), ("input", 5),
                                 ("same", 6), ("qualified", 19),
                                 ("signed_byte", -5), ("*(&qualified)", 19)):
        _value(s, expression, expected)
    check_contains(s.cmd("c"), "library total=35 main=10 qualified=19 signed=-5")


def _symbols(s, path):
    s.cmd("run " + path)
    check_contains(s.cmd("b inspect_record"), "breakpoint set")
    check_contains(s.cmd("c"), "breakpoint hit")
    check_contains(s.cmd("c"), "library total=35")


def run(r):
    with tempfile.TemporaryDirectory(prefix="tdb-libraries-") as temp:
        paths = {}

        def build():
            sources = [os.path.join(ROOT, "tests/fixtures/library_" + name + ".c")
                       for name in ("main", "worker")]
            for name, flags in (("dwarf4", ["-gdwarf-4"]),
                                ("dwarf5", ["-gdwarf-5"]),
                                ("dwarf64", ["-gdwarf-5", "-gdwarf64"]),
                                ("nonpie", ["-gdwarf-5", "-fno-pie", "-no-pie"]),
                                ("exported", ["-gdwarf-5", "-rdynamic"])):
                paths[name] = os.path.join(temp, name)
                subprocess.run(["gcc", "-g", "-O0", "-fno-omit-frame-pointer"] +
                               flags + sources + ["-o", paths[name]], check=True)
            for name, option in (("zlib", "--compress-debug-sections=zlib"),
                                 ("zgnu", "--compress-debug-sections=zlib-gnu"),
                                 ("nodebug", "--strip-debug")):
                paths[name] = os.path.join(temp, name)
                subprocess.run(["objcopy", option, paths["dwarf5"], paths[name]], check=True)
            paths["stripped"] = os.path.join(temp, "stripped")
            shutil.copyfile(paths["exported"], paths["stripped"])
            os.chmod(paths["stripped"], 0o755)
            subprocess.run(["strip", "--strip-all", paths["stripped"]], check=True)
            with open(paths["dwarf5"], "rb") as source:
                image = source.read()
            wrong_machine = bytearray(image)
            wrong_machine[18:20] = (183).to_bytes(2, "little")
            for name, data in (("empty", b""), ("text", b"not an ELF file\n"),
                               ("truncated", image[:32]), ("machine", wrong_machine)):
                paths[name] = os.path.join(temp, name)
                with open(paths[name], "wb") as output:
                    output.write(data)
                os.chmod(paths[name], 0o755)

        r.step("LIB-00", "DWARF・圧縮・strip検証用バイナリ作成", build)
        for index, name in enumerate(("dwarf4", "dwarf5", "dwarf64", "nonpie", "zlib", "zgnu"), 1):
            run_scenario(r, [("LIB-%02d" % index, name + ": 複数CU・型・変数・行番号",
                              lambda s, name=name: _values(s, paths[name]))])
        for index, name in enumerate(("nodebug", "stripped"), 7):
            run_scenario(r, [("LIB-%02d" % index, name + ": DWARFなしのシンボル停止",
                              lambda s, name=name: _symbols(s, paths[name]))])

        def rerun(s):
            _stop(s, paths["dwarf4"])
            _value(s, "same", 6)
            s.cmd("kill")
            _values(s, paths["zlib"])

        def caller(s):
            _stop(s, paths["dwarf5"])
            _value(s, "same", 6)
            s.cmd("del 1")
            check_contains(s.cmd("b library_main.c:13"), "breakpoint set")
            check_contains(s.cmd("c"), "breakpoint hit")
            _value(s, "same", 10)

        def recursive(s):
            _stop(s, paths["dwarf5"])
            check_contains(s.cmd("dbg var root"), "root")
            _value(s, "root.next->value", 9)

        for tid, desc, case in (("LIB-09", "再起動時のDIE・型キャッシュ更新", rerun),
                                ("LIB-10", "CU間の同名ローカル変数を区別", caller),
                                ("LIB-11", "再帰構造体の表示と継続評価", recursive)):
            run_scenario(r, [(tid, desc, case)])

        for index, name in enumerate(("empty", "text", "truncated", "machine"), 12):
            def rejected(s, name=name):
                check_contains(s.cmd("run " + paths[name]), "failed to load target")
                check_contains(s.cmd("regs"), "no process")
                _values(s, paths["dwarf5"])
            run_scenario(r, [("LIB-%02d" % index, name + ": 拒否後に正常な対象を再起動", rejected)])
