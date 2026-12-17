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


def run_ci(root, base, level=1, extra=()):
    out = root.parent / "out"
    args = ["--root", str(root), "--base", base, "--out", str(out), *extra]
    if level is not None:
        args += ["--level", str(level)]
    rc = m.main(args)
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


@needs_ruff
def test_one_more_of_the_same_finding_is_new(repo):
    change(repo, "c.py", "def g():\n    return x\n")            # F821 が 1 件
    base = head(repo)
    change(repo, "c.py", "def g():\n    return x\n\n\ndef h():\n    return x\n")   # 同じ指摘が 2 件に
    rc, data = run_ci(repo, base)
    assert rc == 1 and len(data["checks"]["lint"]["new"]) == 1


def test_missing_base_fails(repo):
    change(repo, "README.md", "x\n")
    rc, data = run_ci(repo, "0123456789abcdef0123456789abcdef01234567")
    assert rc == 1 and all(v["status"] == "fail" for v in data["checks"].values())


def test_change_cannot_lower_its_level(repo):
    change(repo, ".ci.yml", "level: 1\n")
    base = head(repo)
    (repo / ".ci.yml").write_text("level: 0\n")
    change(repo, "app.py", "import os\n\n\ndef f():\n    return 2\n")    # テストを落とす
    rc, data = run_ci(repo, base, level=None)
    assert rc == 1 and data["level"] == 1


def test_secret_on_a_line_starting_with_plus_plus(repo):
    base = head(repo)
    change(repo, "notes.txt", "++" + "AKIA" + "ABCDEFGHIJKLMNOP" + "\n")
    rc, data = run_ci(repo, base, level=0)
    assert rc == 1 and data["checks"]["secrets"]["new"]


def test_tests_in_a_subdirectory_are_found(repo):
    base = head(repo)
    (repo / "src" / "tests").mkdir(parents=True)
    change(repo, "src/tests/test_more.py", "def test_bad():\n    assert False\n")
    rc, data = run_ci(repo, base)
    assert rc == 1 and data["checks"]["unit"]["status"] == "fail"


def test_key_in_a_failing_test_message_is_not_written(repo):
    base = head(repo)
    key = "AKIA" + "QRSTUVWXYZABCDEF"
    change(repo, "tests/test_leak.py", f"def test_leak():\n    assert '{key}' == ''\n")
    run_ci(repo, base, level=0, extra=["--group", "exec"])
    out = repo.parent / "out"
    assert key not in (out / "ci-result.json").read_text() and key not in (out / "summary.ja.md").read_text()


def test_missing_tool_fails(repo, monkeypatch):
    base = head(repo)
    change(repo, "README.md", "x\n")
    monkeypatch.setattr(m.c, "tool", lambda name: None)
    rc, data = run_ci(repo, base, level=0, extra=["--group", "static"])
    assert rc == 1 and data["checks"]["lint"]["status"] == "fail"


def test_broken_json_with_a_japanese_name(repo):
    base = head(repo)
    change(repo, "設定.json", "{broken")
    rc, data = run_ci(repo, base)
    assert rc == 1 and data["checks"]["lint"]["new"]


def test_combine_fails_when_a_result_is_missing(tmp_path, repo):
    base = head(repo)
    change(repo, "README.md", "x\n")
    run_ci(repo, base)
    good = repo.parent / "out" / "ci-result.json"
    assert m.main(["--combine", str(good), "--out", str(tmp_path / "c1")]) == 0
    assert m.main(["--combine", str(good), str(tmp_path / "nothing.json"), "--out", str(tmp_path / "c2")]) == 1


def test_combine_rejects_incomplete_or_inconsistent_results(tmp_path, repo):
    base = head(repo)
    change(repo, "README.md", "x\n")
    run_ci(repo, base, extra=["--group", "static"])
    static = repo.parent / "out" / "ci-result.json"
    assert m.main(["--combine", str(static), "--out", str(tmp_path / "c1")]) == 1      # exec の結果が無い
    d = json.loads(static.read_text(encoding="utf-8"))
    d["checks"]["deps"] = {"status": "fail", "new": []}
    d["checks"]["unit"] = {"status": "pass", "new": []}
    d["ok"] = True                                                                      # ok と言っていても fail があれば止める
    p = tmp_path / "fake.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    assert m.main(["--combine", str(p), "--out", str(tmp_path / "c2")]) == 1


def test_key_after_an_underscore_is_found(repo):
    base = head(repo)
    change(repo, "conf.py", "K = 'x_" + "AKIA" + "ABCDEFGHIJKLMNOP" + "'\n")
    rc, data = run_ci(repo, base, level=0)
    assert rc == 1 and data["checks"]["secrets"]["new"]


@needs_ruff
def test_failed_base_comparison_fails_at_level_0(repo, monkeypatch):
    base = head(repo)
    change(repo, "README.md", "x\n")

    def boom(root, b):
        raise m.c.CheckError("比べる元（base）を取り出せない")
    monkeypatch.setattr(m, "_base_worktree", boom)
    rc, data = run_ci(repo, base, level=0)
    assert rc == 1 and data["checks"]["lint"]["broken"]


def test_key_followed_by_an_underscore_is_found():
    from cikit import checks
    assert checks.redact("x_" + "AKIA" + "ABCDEFGHIJKLMNOP" + "_y") == "x_[aws-access-key]_y"


def test_private_key_block_is_removed_as_a_whole():
    from cikit import checks
    head, tail = "-----BEGIN " + "PRIVATE KEY-----", "-----END " + "PRIVATE KEY-----"   # 文字列を分けて書く（鍵の見張りに掛からないように）
    block = f"{head}\nMIIEabc\n{tail}"
    assert checks.redact("a " + block + " b") == "a [private-key] b"


def test_secret_after_a_vertical_tab_is_found(repo):
    base = head(repo)
    change(repo, "notes.txt", "text\v" + "AKIA" + "ABCDEFGHIJKLMNOP" + "\n")
    rc, data = run_ci(repo, base, level=0)
    assert rc == 1 and data["checks"]["secrets"]["new"]
