"""Entry point.

  python3 -m cikit --root <repo> [--base <sha>] [--group static|exec|all] [--level N] [--out <dir>]
  python3 -m cikit --combine <result.json> [<result.json> ...] [--out <dir>]

Runs the checks of a group, subtracts what already existed on the base commit, writes ci-result.json and
summary.ja.md, and exits 1 when the gate fails. --combine merges the results of separate jobs into one gate.
Run it from outside the checked repository (run.sh and the workflow do this) so that the repository cannot
replace the cikit package."""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from . import checks as c
from .detect import detect

GROUPS = {"static": ["secrets", "lint"], "exec": ["deps", "unit"]}
GROUPS["all"] = GROUPS["static"] + GROUPS["exec"]
# レベルごとに、新しい指摘があれば止めるチェック（道具が動かない・結果が読めない時は、どのレベルでも止める）
BLOCKING = {
    0: {"secrets"},
    1: {"secrets", "lint", "unit", "deps"},
    2: {"secrets", "lint", "unit", "deps"},
    3: {"secrets", "lint", "unit", "deps"},
}
SUMMARY_MAX = 1500
LABEL = {"lint": "lint", "unit": "単体テスト", "secrets": "鍵の混入", "deps": "依存の脆弱性"}
MARK = {"pass": "✅", "warn": "⚠️", "fail": "❌", "skip": "－"}


def _level_in(text: str) -> int | None:
    m = re.search(r"^level:\s*([0-3])\b", text or "", re.MULTILINE)
    return int(m.group(1)) if m else None


def read_level(root: Path, base: str | None, given: int | None) -> int:
    """The caller's fixed level wins. Otherwise the stricter of the base commit's and this commit's .ci.yml, so a
    change cannot lower the level it is judged by."""
    if given is not None:
        return max(0, min(3, given))
    head = _level_in((root / ".ci.yml").read_text(encoding="utf-8", errors="ignore")) if (root / ".ci.yml").exists() else None
    old = None
    if base:
        rc, out, _ = c.run(["git", "show", f"{base}:.ci.yml"], root)
        old = _level_in(out) if rc == 0 else None
    levels = [x for x in (head, old) if x is not None]
    return max(levels) if levels else 0


def _base_worktree(root: Path, base: str) -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="cikit-base-"))
    p = subprocess.run(["git", "worktree", "add", "--detach", str(tmp / "b"), base], cwd=root, capture_output=True, text=True, check=False)
    if p.returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        raise c.CheckError("比べる元（base）を取り出せない")
    return tmp / "b"


def _drop_worktree(root: Path, wt: Path | None) -> None:
    if wt:
        subprocess.run(["git", "worktree", "remove", "--force", str(wt)], cwd=root, capture_output=True, check=False)
        shutil.rmtree(wt.parent, ignore_errors=True)


def _guard(name: str, fn, *args) -> c.Result:
    try:
        return fn(*args)
    except c.CheckError as e:
        return c.Result(name, "fail", note=str(e), broken=True)
    except Exception as e:  # noqa: BLE001  道具の思わぬ失敗も「通った」にはしない
        return c.Result(name, "fail", note=f"検査が止まった（{type(e).__name__}）", broken=True)


def _subtract(head: list[c.Finding], base: list[c.Finding]) -> list[c.Finding]:
    """Findings beyond what the base already had, counted per key (one more of the same finding is new)."""
    left = Counter(f.key for f in base)
    new = []
    for f in head:
        if left[f.key] > 0:
            left[f.key] -= 1
        else:
            new.append(f)
    return new


def _lint(root: Path, stacks: list[str], files: list[str]) -> c.Result:
    parts = []
    if "python" in stacks:
        parts.append(c.lint_python(root))
    if "php" in stacks:
        parts.append(c.lint_php(root, files))
    parts.append(c.lint_json(root, files))
    return c.merge("lint", parts)


def collect(root: Path, base: str | None, group: str) -> tuple[list[str], dict[str, c.Result]]:
    stacks = detect(root)
    names = GROUPS[group]
    if base and not c.git_ok(root, base):
        return stacks, {n: c.Result(n, "fail", note="比べる元（base）の commit が無い", broken=True) for n in names}
    res: dict[str, c.Result] = {}
    files: list[str] = []
    if "lint" in names:
        try:
            files = c.changed_files(root, base)
        except c.CheckError as e:
            res["lint"] = c.Result("lint", "fail", note=str(e), broken=True)
    for n in names:
        if n in res:
            continue
        if n == "secrets":
            res[n] = _guard(n, c.secrets, root, base)
        elif n == "lint":
            res[n] = _guard(n, _lint, root, stacks, files)
        elif n == "deps":
            res[n] = _guard(n, c.deps, root, stacks)
        elif n == "unit":
            res[n] = (_guard(n, c.unit_python, root) if "python" in stacks
                      else c.Result("unit", "skip", note="この言語の単体テストはまだ"))
    # 「増やしたら不合格」：lint（ruff）と deps は base にもあった指摘を、同じ物の数ごとに引く
    subtract = [n for n in ("lint", "deps") if n in res and res[n].status != "fail"]
    if subtract:
        if base:
            wt = None
            try:
                wt = _base_worktree(root, base)
                for n in subtract:
                    if n == "lint":
                        old = c.lint_python(wt).findings if "python" in stacks else []
                        ruff_new = _subtract([f for f in res[n].findings if f.key.startswith("ruff|")], old)
                        res[n].new = ruff_new + [f for f in res[n].new if not f.key.startswith("ruff|")]
                    else:
                        res[n].new = _subtract(res[n].findings, c.deps(wt, detect(wt)).findings)
            except Exception as e:  # noqa: BLE001
                for n in subtract:
                    res[n].status, res[n].broken = "fail", True
                    res[n].note = f"base と比べられない（{e if isinstance(e, c.CheckError) else type(e).__name__}）"
            finally:
                _drop_worktree(root, wt)
        else:
            for n in subtract:
                res[n].new = [f for f in res[n].findings if f not in res[n].new] + res[n].new
    return stacks, res


def gate(res: dict[str, c.Result], level: int) -> bool:
    ok = True
    for name, r in res.items():
        if r.status == "skip":
            continue
        if r.broken or (r.status == "fail" and not r.findings and not r.new):   # 道具が動かない・読めない・比べられない：レベルによらず止める
            ok = False
            continue
        if (r.new or r.status == "fail") and name in BLOCKING[level]:
            r.status = "fail"
            ok = False
        elif r.new or r.status == "fail":
            r.status = "warn"
    return ok


def _clean(f: c.Finding) -> dict:
    return {k: c.redact(v) if isinstance(v, str) else v for k, v in asdict(f).items()}


def to_json(stacks, res, level, ok, base) -> dict:
    return {"ok": ok, "level": level, "stacks": stacks, "base": base,
            "checks": {k: {"name": v.name, "status": v.status, "note": c.redact(v.note), "count": v.count, "broken": v.broken,
                           "findings": [_clean(f) for f in v.findings[:500]], "new": [_clean(f) for f in v.new[:500]]}
                       for k, v in res.items()}}


def summary(data: dict) -> str:
    lines = [f"CI {'合格' if data['ok'] else '不合格'}（レベル {data['level']}・{'/'.join(data['stacks']) or '言語なし'}）"]
    for name, r in data["checks"].items():
        head = f"{MARK[r['status']]} {LABEL.get(name, name)}"
        if r["new"]:
            head += f"：新しい指摘 {len(r['new'])} 件"
        elif r["findings"] and name in ("lint", "deps"):
            head += f"：前からある指摘 {len(r['findings'])} 件（増えていない）"
        if r["note"]:
            head += f"（{r['note']}）"
        lines.append(head)
        for f in r["new"][:3]:
            where = f"{f['file']}:{f['line']} " if f["file"] and f["line"] else (f"{f['file']} " if f["file"] else "")
            lines.append(f"　・{where}{f['msg']}"[:200])
    if not data["ok"]:
        lines.append("次にやる事：❌ の所を直して push し直す")
    text = c.redact("\n".join(lines))
    return text if len(text) <= SUMMARY_MAX else text[: SUMMARY_MAX - 20] + "\n…（続きは ci-result.json）"


def write(out: Path, data: dict) -> str:
    out.mkdir(parents=True, exist_ok=True)
    (out / "ci-result.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    text = summary(data)
    (out / "summary.ja.md").write_text(text + "\n", encoding="utf-8")
    return text


NEEDED = set(GROUPS["all"])
STATUSES = {"pass", "warn", "fail", "skip"}


def _redact_obj(o):
    if isinstance(o, str):
        return c.redact(o)
    if isinstance(o, list):
        return [_redact_obj(x) for x in o]
    if isinstance(o, dict):
        return {k: _redact_obj(v) for k, v in o.items()}
    return o


def combine(paths: list[str]) -> dict:
    """Merge the results of separate jobs. A missing, unreadable or incomplete result fails the gate, and the
    gate is recomputed from the statuses (a result cannot claim ok while a check failed)."""
    data = {"ok": True, "level": 0, "stacks": [], "base": None, "checks": {}}
    for p in paths:
        try:
            d = json.loads(Path(p).read_text(encoding="utf-8"))
            checks = d["checks"]
            ok = bool(d["ok"])
        except (OSError, ValueError, KeyError, TypeError):
            data["ok"] = False
            data["checks"][f"result:{Path(p).parent.name}"] = {"name": "result", "status": "fail", "note": "結果が無い・読めない",
                                                               "count": None, "findings": [], "new": []}
            continue
        data["ok"] = data["ok"] and ok
        data["level"] = max(data["level"], int(d.get("level", 0)))
        data["stacks"] = sorted(set(data["stacks"]) | set(d.get("stacks", [])))
        data["base"] = data["base"] or d.get("base")
        for k, v in checks.items():
            if not isinstance(v, dict) or v.get("status") not in STATUSES or not isinstance(v.get("new", []), list):
                data["ok"] = False
                v = {"name": k, "status": "fail", "note": "結果の形が違う", "count": None, "findings": [], "new": []}
            v = {"name": k, "note": "", "count": None, "findings": [], "new": [], **v}
            data["checks"][k] = _redact_obj(v)
    missing = NEEDED - set(data["checks"])
    if missing:
        data["ok"] = False
        data["checks"]["result:missing"] = {"name": "result", "status": "fail", "note": "結果が足りない：" + "・".join(sorted(missing)),
                                            "count": None, "findings": [], "new": []}
    if any(v.get("status") == "fail" for v in data["checks"].values()):
        data["ok"] = False
    return data


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cikit")
    ap.add_argument("--root", default=".")
    ap.add_argument("--base", default=None, help="比べる元の commit（PR なら base の先頭）")
    ap.add_argument("--group", choices=sorted(GROUPS), default="all")
    ap.add_argument("--level", type=int, default=None)
    ap.add_argument("--out", default="ci-out")
    ap.add_argument("--combine", nargs="+", default=None)
    a = ap.parse_args(argv)
    if a.combine:
        data = combine(a.combine)
    else:
        root = Path(a.root).resolve()
        level = read_level(root, a.base, a.level)
        stacks, res = collect(root, a.base, a.group)
        ok = gate(res, level)
        data = to_json(stacks, res, level, ok, a.base)
    print(write(Path(a.out), data))
    return 0 if data["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
