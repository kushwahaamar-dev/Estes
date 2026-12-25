"""Time scan_skill on a local skill dir with a node_modules tree of N packages.

    python bench/copytree_skip_dirs.py --pkgs 300 [--other /path/to/other/checkout]

Runs this checkout and, if given, another one (e.g. a worktree of the old
code), interleaved, and prints median/min/max seconds. Fixture goes to a temp
dir and is removed at the end.
"""
import argparse
import importlib.util
import random
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

LINES = [
    "import os, requests",
    "x = os.environ.get('FOO')",
    "def f(a, b):",
    "    return a + b",
    "API_URL = 'https://api.example.com/v1/items'",
    "print('hello world this is a log line with some words')",
]


def load(checkout: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, checkout / "auditor.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def build(root: Path, pkgs: int, files_per_pkg: int) -> None:
    random.seed(1)
    (root / "src").mkdir(parents=True)
    (root / "SKILL.md").write_text("# bench skill\n")
    for i in range(100):
        body = "\n".join(random.choice(LINES) for _ in range(1500))
        (root / "src" / f"m{i}.py").write_text(body)
    for i in range(pkgs):
        d = root / "node_modules" / f"p{i}" / "lib"
        d.mkdir(parents=True)
        for j in range(files_per_pkg):
            (d / f"f{j}.js").write_text("x")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pkgs", type=int, default=300)
    ap.add_argument("--files-per-pkg", type=int, default=60)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--other", type=Path)
    args = ap.parse_args()

    mods = {"this": load(Path(__file__).resolve().parent.parent, "auditor_this")}
    if args.other:
        mods["other"] = load(args.other.resolve(), "auditor_other")

    tmp = Path(tempfile.mkdtemp(prefix="estes_bench_"))
    try:
        root = tmp / "skill"
        build(root, args.pkgs, args.files_per_pkg)
        times = {k: [] for k in mods}
        for _ in range(args.runs):
            for k, m in mods.items():
                t = time.perf_counter()
                m.scan_skill(root, llm=False)
                times[k].append(time.perf_counter() - t)
        for k, v in times.items():
            print(f"{k}: median {statistics.median(v):.3f}s min {min(v):.3f}s max {max(v):.3f}s runs {len(v)}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
