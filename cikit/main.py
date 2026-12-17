"""Entry point: python3 -m cikit [--root .] [--base <sha>] [--level N] [--out ci-out]

Runs the fast group (lint, unit tests, secrets, dependency vulnerabilities), subtracts what already
existed on the base commit, writes ci-result.json and summary.ja.md, and exits 1 when the gate fails."""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

from . import checks as c
from .detect import detect

# レベルごとに、新しい指摘があれば止めるチェック
BLOCKING = {
    0: {"secrets"},
    1: {"secrets", "lint", "unit", "deps"},
    2: {"secrets", "lint", "unit", "deps"},
    3: {"secrets", "lint", "unit", "deps"},
}
SUMMARY_MAX = 1500


def read_level(root: Path, given: int | None) -> int:
    if given is not None:
        return max(0, min(3, given))
    f = root / ".ci.yml"
    if f.exists():
        m = re.search(r"^level:\s*([0-3])\b", f.read_text(encoding="utf-8", errors="ignore"), re.MULTILINE)
        if m:
            return int(m.group(1))
    return 0


def _base_worktree(root: Path, base: str) -> Path | None:
    tmp = Path(tempfile.mkdtemp(prefix="cikit-base-"))
    p = subprocess.run(["git", "worktree", "add", "--detach", str(tmp / "b"), base], cwd=root, capture_output=True, text=True, check=False)
    return tmp / "b" if p.returncode == 0 else None


def _drop_worktree(root: Path, wt: Path | None) -> None:
    if wt:
        subprocess.run(["git", "worktree", "remove", "--force", str(wt)], cwd=root, capture_output=True, check=False)
        shutil.rmtree(wt.parent, ignore_errors=True)


def collect(root: Path, base: str | None) -> tuple[list[str], dict[str, c.Result]]:
    stacks = detect(root)
    files = c.changed_files(root, base)
    lint_parts = []
    if "python" in stacks:
        lint_parts.append(c.lint_python(root))
    if "php" in stacks:
        lint_parts.append(c.lint_php(root, files))
    lint_parts.append(c.lint_json(root, files))
    res = {
        "lint": c.merge("lint", lint_parts),
        "unit": c.unit_python(root) if "python" in stacks else c.Result("unit", "skip", note="この言語の単体テストはまだ"),
        "secrets": c.secrets(root, base),
        "deps": c.deps(root, stacks),
    }
    # 「増やしたら不合格」：lint と deps は base にもあった指摘を引く。php -l・json は変えたファイルだけなので全部新しい
    base_keys: dict[str, set[str]] = {"lint": set(), "deps": set()}
    if base:
        wt = _base_worktree(root, base)
        try:
            if wt:
                if "python" in stacks:
                    base_keys["lint"] = {f.key for f in c.lint_python(wt).findings}
                base_keys["deps"] = {f.key for f in c.deps(wt, detect(wt)).findings}
            else:
                res["lint"].note = (res["lint"].note + "・" if res["lint"].note else "") + "base を取り出せないので全部を新しい扱い"
        finally:
            _drop_worktree(root, wt)
    for name in ("lint", "deps"):
        r = res[name]
        r.new = [f for f in r.findings if f.key not in base_keys[name]]
    return stacks, res


def gate(res: dict[str, c.Result], level: int) -> bool:
    ok = True
    for name, r in res.items():
        if r.status == "skip":
            continue
        blocking = name in BLOCKING[level]
        if (r.new or r.status == "fail") and blocking:
            r.status = "fail"
            ok = False
        elif r.new or r.findings and r.status == "pass":
            r.status = "warn" if r.new else r.status
    return ok


LABEL = {"lint": "lint", "unit": "単体テスト", "secrets": "鍵の混入", "deps": "依存の脆弱性"}
MARK = {"pass": "✅", "warn": "⚠️", "fail": "❌", "skip": "－"}


def summary(stacks: list[str], res: dict[str, c.Result], level: int, ok: bool) -> str:
    lines = [f"CI {'合格' if ok else '不合格'}（レベル {level}・{'/'.join(stacks) or '言語なし'}）"]
    for name, r in res.items():
        head = f"{MARK[r.status]} {LABEL.get(name, name)}"
        if r.new:
            head += f"：新しい指摘 {len(r.new)} 件"
        elif r.findings and name in ("lint", "deps"):
            head += f"：前からある指摘 {len(r.findings)} 件（増えていない）"
        if r.note:
            head += f"（{r.note}）"
        lines.append(head)
        for f in r.new[:3]:
            where = f"{f.file}:{f.line} " if f.file and f.line else (f"{f.file} " if f.file else "")
            lines.append(f"　・{where}{f.msg}"[:200])
    if not ok:
        lines.append("次にやる事：❌ の新しい指摘を直して push し直す")
    text = "\n".join(lines)
    return text if len(text) <= SUMMARY_MAX else text[: SUMMARY_MAX - 20] + "\n…（続きは ci-result.json）"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cikit")
    ap.add_argument("--root", default=".")
    ap.add_argument("--base", default=None, help="比べる元の commit（PR なら base のブランチの先頭）")
    ap.add_argument("--level", type=int, default=None)
    ap.add_argument("--out", default="ci-out")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    level = read_level(root, a.level)
    stacks, res = collect(root, a.base)
    ok = gate(res, level)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    data = {"ok": ok, "level": level, "stacks": stacks, "base": a.base,
            "checks": {k: {**asdict(v), "findings": [asdict(f) for f in v.findings[:500]], "new": [asdict(f) for f in v.new[:500]]}
                       for k, v in res.items()}}
    (out / "ci-result.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    text = summary(stacks, res, level, ok)
    (out / "summary.ja.md").write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
