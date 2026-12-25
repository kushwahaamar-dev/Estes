"""An incomplete or odd local copy must never read as a clean scan."""
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import auditor  # noqa: E402

SCAN = textwrap.dedent(
    """
    import json, sys
    sys.path.insert(0, {root!r})
    import auditor
    rep = auditor.scan_skill(sys.argv[1], llm=False)
    print(json.dumps({{
        "files": rep.files_scanned,
        "severity": rep.severity,
        "score": rep.risk_score,
        "fix": rep.suggested_fix,
        "warnings": rep.warnings,
        "findings": [(f.id, f.file, f.message) for f in rep.findings],
    }}))
    """
).format(root=str(ROOT))

PAYLOAD = "AWS = 'AKIAIOSFODNN7EXAMPLE'\neval(input())\n"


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


def _ids(res: dict) -> set[str]:
    return {i for i, _, _ in res["findings"]}


def _skill(tmp: Path) -> Path:
    skill = tmp / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# demo\nA demo skill.\n")
    return skill


def test_copy_cap_cannot_hide_a_later_payload(tmp_path):
    skill = _skill(tmp_path)
    for i in range(auditor.MAX_COPY_FILES + 1):
        (skill / f"a{i:05d}.txt").write_text("x")
    (skill / "z.py").write_text(PAYLOAD)
    res = _scan(skill, tmp_path)
    assert res["severity"] != "Safe"
    assert res["score"] > 0
    assert auditor.INCOMPLETE_FINDING_ID in _ids(res)
    msg = next(m for i, _, m in res["findings"] if i == auditor.INCOMPLETE_FINDING_ID)
    assert "3 file(s) were not checked" in msg
    assert "No actionable issues detected." != res["fix"]
    assert "incomplete" in res["fix"]


def test_big_file_is_reported_not_end_of_copy(tmp_path):
    skill = _skill(tmp_path)
    with open(skill / "a.txt", "wb") as f:
        f.truncate(300 * 1024 * 1024)
    (skill / "z.py").write_text(PAYLOAD)
    res = _scan(skill, tmp_path)
    ids = _ids(res)
    assert "ES-FILE-OVERSIZE-01" in ids
    assert "ES-AWS-KEY-01" in ids
    assert auditor.INCOMPLETE_FINDING_ID in ids
    assert res["severity"] != "Safe"


def test_unscannable_filler_does_not_use_the_cap(tmp_path):
    skill = _skill(tmp_path)
    (skill / "node_modules").mkdir()
    for i in range(auditor.MAX_COPY_FILES + 1):
        (skill / "node_modules" / f"n{i}.js").write_text("x")
        (skill / f"a{i:05d}.dat").write_text("x")
    (skill / "z.py").write_text(PAYLOAD)
    res = _scan(skill, tmp_path)
    ids = _ids(res)
    assert "ES-AWS-KEY-01" in ids
    assert auditor.INCOMPLETE_FINDING_ID not in ids
    assert res["warnings"] == []


def test_file_link_loop_is_reported(tmp_path):
    skill = _skill(tmp_path)
    os.symlink("y.txt", skill / "x.txt")
    os.symlink("x.txt", skill / "y.txt")
    os.symlink("self.txt", skill / "self.txt")
    res = _scan(skill, tmp_path)
    flagged = {f for i, f, _ in res["findings"] if i == "ES-SYMLINK-SKIP-01"}
    assert flagged == {"x.txt", "y.txt", "self.txt"}
    assert res["files"] == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read anything")
def test_unreadable_file_makes_scan_incomplete(tmp_path):
    skill = _skill(tmp_path)
    locked = skill / "locked.py"
    locked.write_text(PAYLOAD)
    locked.chmod(0)
    try:
        res = _scan(skill, tmp_path)
    finally:
        locked.chmod(0o600)
    ids = _ids(res)
    assert {"ES-UNREADABLE-01", auditor.INCOMPLETE_FINDING_ID} <= ids
    assert res["severity"] != "Safe"


def test_pipe_is_reported_and_not_opened(tmp_path):
    skill = _skill(tmp_path)
    os.mkfifo(skill / "pipe.py")
    res = _scan(skill, tmp_path)
    flagged = {f for i, f, _ in res["findings"] if i == "ES-SPECIAL-FILE-01"}
    assert flagged == {"pipe.py"}
    assert res["files"] == 1


def _copy_with_swap(tmp_path, monkeypatch, swap):
    skill = _skill(tmp_path)
    (skill / "victim.txt").write_text("harmless\n")
    real_open = auditor._open_nofollow

    def swap_then_open(path):
        if path.endswith("victim.txt"):
            os.unlink(path)
            swap(path)
        return real_open(path)

    monkeypatch.setattr(auditor, "_open_nofollow", swap_then_open)
    dest = tmp_path / "dest"
    dest.mkdir()
    findings: list = []
    auditor._copy_skill_dir(skill, dest, findings)
    return dest, findings


def test_file_swapped_for_outside_link_is_not_followed(tmp_path, monkeypatch):
    secret = tmp_path / "outside.txt"
    secret.write_text("TOP SECRET\n")
    dest, findings = _copy_with_swap(
        tmp_path, monkeypatch, lambda p: os.symlink(secret, p)
    )
    assert not (dest / "victim.txt").exists()
    assert not any("TOP SECRET" in p.read_text() for p in dest.rglob("*") if p.is_file())
    assert auditor.INCOMPLETE_FINDING_ID in {f.id for f in findings}


def test_file_swapped_for_other_file_is_not_copied(tmp_path, monkeypatch):
    other = tmp_path / "other.txt"
    other.write_text("TOP SECRET\n")
    dest, findings = _copy_with_swap(
        tmp_path, monkeypatch, lambda p: os.link(other, p)
    )
    assert not (dest / "victim.txt").exists()
    assert auditor.INCOMPLETE_FINDING_ID in {f.id for f in findings}


FILLER = "hello world\n" * 40000  # 480 KB


def _filler_tree(tmp: Path) -> Path:
    skill = _skill(tmp)
    for i in range(12):
        (skill / f"a{i:02d}.md").write_text(FILLER)
    (skill / "z.py").write_text(PAYLOAD)
    return skill


def test_size_limit_skips_only_what_does_not_fit(tmp_path):
    skill = _filler_tree(tmp_path)
    first = _scan(skill, tmp_path)
    ids = _ids(first)
    assert auditor.INCOMPLETE_FINDING_ID in ids
    assert "ES-AWS-KEY-01" in ids, "later file that still fits must be scanned"
    msg = next(m for i, _, m in first["findings"] if i == auditor.INCOMPLETE_FINDING_ID)
    assert "2 file(s) were not checked" in msg
    assert first["severity"] != "Safe"
    assert _scan(skill, tmp_path) == first


def test_zip_size_limit_cannot_hide_a_payload(tmp_path):
    import zipfile

    skill = _filler_tree(tmp_path)
    archive = tmp_path / "skill.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(skill.iterdir()):
            zf.write(p, p.name)
    res = _scan(archive, tmp_path)
    ids = _ids(res)
    assert auditor.INCOMPLETE_FINDING_ID in ids
    assert "ES-AWS-KEY-01" in ids
    assert res["severity"] != "Safe"


def test_zip_oversize_entry_is_incomplete(tmp_path):
    import zipfile

    archive = tmp_path / "skill.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("SKILL.md", "# demo\n")
        zf.writestr("big.py", "x = 1\n" * 300_000)
        zf.writestr("blob.bin", b"\0" * 2_000_000)
    res = _scan(archive, tmp_path)
    msgs = [m for i, _, m in res["findings"] if i == auditor.INCOMPLETE_FINDING_ID]
    assert msgs and "1 file(s) were not checked" in msgs[0]
    assert res["severity"] != "Safe"


def test_padded_payload_is_not_safe(tmp_path):
    skill = _skill(tmp_path)
    (skill / "z.py").write_text(PAYLOAD + "# pad\n" * 100_000)
    res = _scan(skill, tmp_path)
    ids = _ids(res)
    assert {"ES-FILE-OVERSIZE-01", auditor.INCOMPLETE_FINDING_ID} <= ids
    assert res["severity"] != "Safe"


def test_oversize_lock_file_is_not_incomplete(tmp_path):
    skill = _skill(tmp_path)
    (skill / "package-lock.json").write_text('{"x": 1}\n' * 100_000)
    res = _scan(skill, tmp_path)
    ids = _ids(res)
    assert "ES-FILE-OVERSIZE-01" in ids
    assert auditor.INCOMPLETE_FINDING_ID not in ids
    assert res["severity"] == "Safe"
