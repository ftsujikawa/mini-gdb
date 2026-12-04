#!/usr/bin/env python3
"""Build a native amd64 binary package in isolation; infer runtime dependencies."""
import argparse
from email.utils import formatdate
import gzip
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def output(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", help="Debian package version")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    for tool in ("gcc", "make", "pkg-config", "dpkg-deb", "dpkg-shlibdeps",
                 "dpkg-architecture", "strip"):
        if not shutil.which(tool):
            parser.error("missing build tool: " + tool)
    arch = output("dpkg-architecture", "-qDEB_HOST_ARCH")
    if arch != "amd64":
        parser.error("tdb currently supports native Linux amd64 only")
    version = args.version
    if not version:
        revision = output("git", "log", "-1", "--format=%cd.%h", "--date=format:%Y%m%d", cwd=ROOT)
        version = "0~git" + revision + "-1"
    subprocess.run(["dpkg", "--validate-version", version], check=True)
    destination = args.output_dir.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.setdefault("SOURCE_DATE_EPOCH", output("git", "log", "-1", "--format=%ct", cwd=ROOT))
    # Never reuse tracked binaries, stale objects, or generated parsers.
    generated = {"cmd_parser.c", "cmd_parser.h", "cmd_lexer.c",
                 "expr_parser.c", "expr_parser.h", "expr_lexer.c"}
    with tempfile.TemporaryDirectory(prefix="tdb-linux-c-deb-") as temporary:
        work = Path(temporary)
        for path in ROOT.iterdir():
            if path.is_file() and (path.suffix in (".c", ".h", ".y", ".l") or path.name == "Makefile"):
                if path.name not in generated:
                    shutil.copy2(path, work / path.name)
        subprocess.run(["make", "-B", "tdb"], cwd=work, env=env, check=True)
        stage = work / "debian/tdb-linux-c"
        control = stage / "DEBIAN"
        control.mkdir(parents=True)
        binary = stage / "usr/bin/tdb"
        binary.parent.mkdir(parents=True)
        shutil.copy2(work / "tdb", binary)
        binary.chmod(0o755)
        subprocess.run(["strip", "--strip-unneeded", str(binary)], check=True)
        # dpkg-shlibdeps consults installed symbols/shlibs metadata. Fail on
        # unknown libraries rather than silently shipping incomplete Depends.
        debian = work / "debian"
        debian.mkdir(exist_ok=True)
        (debian / "control").write_text(
            "Source: tdb-linux-c\nSection: devel\nPriority: optional\n"
            "Maintainer: tdb-linux-c contributors <noreply@github.com>\n"
            "Build-Depends: libelf-dev (>= 0.171), libdw-dev (>= 0.171)\n\n"
            "Package: tdb-linux-c\nArchitecture: amd64\nDescription: Minimal Linux debugger\n")
        substitutions = output("dpkg-shlibdeps", "-O", "-e" + str(binary.relative_to(work)), cwd=work)
        dependencies = next(line.split("=", 1)[1] for line in substitutions.splitlines()
                            if line.startswith("shlibs:Depends="))
        docs = stage / "usr/share/doc/tdb-linux-c"
        docs.mkdir(parents=True)
        shutil.copy2(ROOT / "README.md", docs / "README.md")
        for source in (ROOT / "docs").glob("*.md"):
            shutil.copy2(source, docs / source.name)
        shutil.copy2(ROOT / "packaging/copyright", docs / "copyright")
        for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
            shutil.copy2(ROOT / name, docs / name)
        shutil.copytree(ROOT / "licenses", docs / "licenses")
        changelog = ("tdb-linux-c (" + version + ") unstable; urgency=medium\n\n"
                     "  * Local binary package with automatically inferred\n"
                     "    shared-library dependencies.\n\n"
                     " -- tdb-linux-c contributors <noreply@github.com>  " +
                     formatdate(int(env["SOURCE_DATE_EPOCH"])) + "\n")
        (docs / "changelog.Debian.gz").write_bytes(gzip.compress(changelog.encode(), mtime=0))
        manual = stage / "usr/share/man/man1/tdb.1.gz"
        manual.parent.mkdir(parents=True)
        manual.write_bytes(gzip.compress((ROOT / "packaging/tdb.1").read_bytes(), mtime=0))
        manual.chmod(0o644)
        size = sum(p.stat().st_size for p in (stage / "usr").rglob("*") if p.is_file())
        (control / "control").write_text(
            "Package: tdb-linux-c\nVersion: " + version + "\nArchitecture: " + arch + "\n"
            "Section: devel\nPriority: optional\n"
            "Maintainer: tdb-linux-c contributors <noreply@github.com>\n"
            "Homepage: https://github.com/ftsujikawa/tdb-linux-c\n"
            "Installed-Size: " + str((size + 1023) // 1024) + "\n"
            "Depends: " + dependencies + ", binutils\n"
            "Conflicts: mini-gdb\n"
            "Replaces: mini-gdb\n"
            "Description: Minimal source-level debugger for Linux x86-64\n"
            " A ptrace debugger using elfutils libelf and libdw, with breakpoints,\n"
            " expression evaluation, thread tracking and heap tracing.\n")
        files = sorted(p for p in (stage / "usr").rglob("*") if p.is_file())
        (control / "md5sums").write_text("".join(
            hashlib.md5(p.read_bytes()).hexdigest() + "  " + str(p.relative_to(stage)) + "\n"
            for p in files))
        for directory in [stage] + [p for p in stage.rglob("*") if p.is_dir()]:
            directory.chmod(0o755)
        for path in docs.rglob("*"):
            if path.is_file():
                path.chmod(0o644)
        for path in control.iterdir():
            path.chmod(0o644)
        artifact = destination / ("tdb-linux-c_" + version + "_" + arch + ".deb")
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(stage), str(artifact)],
                       env=env, check=True)
        print("Depends: " + dependencies + ", binutils")
        print(artifact)


if __name__ == "__main__":
    main()
