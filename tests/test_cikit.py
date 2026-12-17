"""Break a tiny repository on purpose and check that each check stops it (and passes again once fixed)."""
import json
import shutil
import subprocess

import pytest

from cikit import main as m
from cikit.detect import detect

needs_ruff = pytest.mark.skipif(not shutil.which("ruff"), reason="ruff が無い")


def git(root, *args):
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True,
                   env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@example.com", "PATH": __import__("os").environ["PATH"], "HOME": str(root)})


def head(root):
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "r"
    root.mkdir()
    (root / "pyproject.toml").write_text("[project]\nname='x'\nversion='0'\n[tool.ruff.lint]\nselect=['F']\n")
    (root / "app.py").write_text("import os\n\n\ndef f():\n    return 1\n")      # 前からある指摘（F401）
    (root / "tests").mkdir()
    (root / "tests" / "test_app.py").write_text("import sys\nsys.path.insert(0, '.')\nfrom app import f\n\n\ndef test_f():\n    assert f() == 1\n")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "base")
    return root


def run_ci(root, base, level=1):
    out = root.parent / "out"
    rc = m.main(["--root", str(root), "--base", base, "--level", str(level), "--out", str(out)])
    return rc, json.loads((out / "ci-result.json").read_text(encoding="utf-8"))


def change(root, path, text, msg="change"):
    (root / path).write_text(text)
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", msg)


def test_detect(repo):
    assert detect(repo) == ["python"]


@needs_ruff
def test_clean_change_passes_and_old_findings_do_not_count(repo):
    base = head(repo)
    change(repo, "README.md", "hello\n")
    rc, data = run_ci(repo, base)
    assert rc == 0 and data["ok"]
    assert data["checks"]["lint"]["findings"] and not data["checks"]["lint"]["new"]   # F401 は前から


@needs_ruff
def test_new_lint_finding_fails_then_fix_passes(repo):
    base = head(repo)
    change(repo, "b.py", "import json\n")
    rc, data = run_ci(repo, base)
    assert rc == 1 and data["checks"]["lint"]["status"] == "fail"
    change(repo, "b.py", "X = 1\n")
    assert run_ci(repo, base)[0] == 0


def test_failing_test_fails(repo):
    base = head(repo)
    change(repo, "app.py", "import os\n\n\ndef f():\n    return 2\n")
    rc, data = run_ci(repo, base)
    assert rc == 1 and data["checks"]["unit"]["status"] == "fail"


def test_secret_fails_even_at_level_0_and_value_is_not_written(repo):
    base = head(repo)
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    change(repo, "conf.py", f"K = '{key}'\n")
    rc, data = run_ci(repo, base, level=0)
    assert rc == 1 and data["checks"]["secrets"]["status"] == "fail"
    out = (repo.parent / "out")
    assert key not in (out / "ci-result.json").read_text() and key not in (out / "summary.ja.md").read_text()


def test_broken_json_fails(repo):
    base = head(repo)
    change(repo, "data.json", "{broken")
    rc, data = run_ci(repo, base)
    assert rc == 1 and data["checks"]["lint"]["status"] == "fail"


def test_level_0_only_records_lint(repo):
    base = head(repo)
    change(repo, "data.json", "{broken")
    rc, data = run_ci(repo, base, level=0)
    assert rc == 0 and data["checks"]["lint"]["status"] == "warn"


def test_summary_is_short(repo):
    base = head(repo)
    change(repo, "data.json", "{broken")
    run_ci(repo, base)
    assert len((repo.parent / "out" / "summary.ja.md").read_text(encoding="utf-8")) <= m.SUMMARY_MAX + 1
