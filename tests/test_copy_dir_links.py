"""Scanning a local dir must not follow links out of it or loop on them."""
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SCAN = textwrap.dedent(
    """
    import json, sys
    sys.path.insert(0, {root!r})
    import auditor
    rep = auditor.scan_skill(sys.argv[1], llm=False)
    print(json.dumps({{
        "files": rep.files_scanned,
        "warnings": rep.warnings,
        "findings": [(f.id, f.file) for f in rep.findings],
    }}))
    """
).format(root=str(ROOT))


def _scan(skill: Path, tmp: Path) -> dict:
    scratch = tmp / "scratch"
    scratch.mkdir(exist_ok=True)
    out = subprocess.run(
        [sys.executable, "-c", SCAN, str(skill)],
        env={**os.environ, "TMPDIR": str(scratch)},
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    assert not any(scratch.iterdir()), "scan left temp files behind"
    return json.loads(out.stdout)


def _skill(tmp: Path) -> Path:
    skill = tmp / "skill"
    (skill / "sub").mkdir(parents=True)
    (skill / "SKILL.md").write_text("# demo\nA demo skill.\n")
    (skill / "sub" / "a.py").write_text("print('hi')\n")
    return skill


def test_links_to_parent_do_not_loop(tmp_path):
    skill = _skill(tmp_path)
    for i in range(3):
        os.symlink("..", skill / "sub" / f"up{i}")
    os.symlink(".", skill / "self")
    res = _scan(skill, tmp_path)
    assert res["files"] == 2
    flagged = {f for i, f in res["findings"] if i == "ES-SYMLINK-SKIP-01"}
    assert flagged == {"sub/up0", "sub/up1", "sub/up2", "self"}


def test_links_outside_are_not_copied(tmp_path):
    skill = _skill(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("print('outside')\n")
    os.symlink(outside / "secret.py", skill / "leak.py")
    os.symlink(outside, skill / "dir")
    os.symlink(tmp_path / "missing", skill / "dangling.py")
    res = _scan(skill, tmp_path)
    assert res["files"] == 2
    flagged = {f for i, f in res["findings"] if i == "ES-SYMLINK-SKIP-01"}
    assert flagged == {"leak.py", "dir", "dangling.py"}


def test_link_to_file_inside_is_copied(tmp_path):
    skill = _skill(tmp_path)
    os.symlink("sub/a.py", skill / "alias.py")
    res = _scan(skill, tmp_path)
    assert res["files"] == 3
    assert not [i for i, _ in res["findings"] if i == "ES-SYMLINK-SKIP-01"]
