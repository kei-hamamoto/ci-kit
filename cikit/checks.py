"""The checks. Each check returns a Result; findings carry a stable key (no line numbers) so that
a run on the base commit can be subtracted ("only new findings fail")."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Finding:
    key: str
    file: str = ""
    line: int = 0
    msg: str = ""


@dataclass
class Result:
    name: str
    status: str = "pass"          # pass / fail / warn / skip
    findings: list[Finding] = field(default_factory=list)
    new: list[Finding] = field(default_factory=list)
    note: str = ""
    count: int | None = None      # e.g. number of tests run


def run(cmd: list[str], cwd: Path, timeout: int = 1800) -> tuple[int, str, str]:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)
    return p.returncode, p.stdout, p.stderr


def tool(name: str) -> str | None:
    return shutil.which(name)


def changed_files(root: Path, base: str | None) -> list[str]:
    """Files changed between base and HEAD (or all tracked files when there is no base)."""
    if base:
        rc, out, _ = run(["git", "diff", "--name-only", "--diff-filter=ACMR", f"{base}...HEAD"], root)
    else:
        rc, out, _ = run(["git", "ls-files"], root)
    return [f for f in out.splitlines() if f.strip()] if rc == 0 else []


# ---------------------------------------------------------------- 1 lint

def lint_python(root: Path) -> Result:
    r = Result("lint")
    ruff = tool("ruff")
    if not ruff:
        return Result("lint", "skip", note="ruff が無い")
    _rc, out, err = run([ruff, "check", "--output-format", "json", "--exit-zero", "."], root)
    try:
        items = json.loads(out or "[]")
    except json.JSONDecodeError:
        return Result("lint", "fail", note=f"ruff の結果が読めない：{(err or out)[:200]}")
    for it in items:
        f = str(Path(it.get("filename", "")).resolve().relative_to(root.resolve())) if it.get("filename") else ""
        code = it.get("code") or "E999"
        msg = it.get("message", "")
        r.findings.append(Finding(f"ruff|{code}|{f}|{msg}", f, (it.get("location") or {}).get("row", 0), f"{code} {msg}"))
    return r


def lint_php(root: Path, files: list[str]) -> Result:
    php = tool("php")
    targets = [f for f in files if f.endswith(".php") and (root / f).exists()]
    if not targets:
        return Result("lint", "pass", note="変えた PHP のファイルなし")
    if not php:
        return Result("lint", "skip", note="php が無い")
    r = Result("lint")
    for f in targets:
        rc, out, err = run([php, "-l", f], root, timeout=60)
        if rc != 0:
            # 構文エラーは毎回新しい扱い（直したファイルにしか出ない）
            r.findings.append(Finding(f"php-l|{f}|{(out + err).strip()[:200]}", f, 0, (out + err).strip()[:200]))
    return r


def lint_json(root: Path, files: list[str]) -> Result:
    r = Result("lint")
    for f in files:
        if f.endswith(".json") and (root / f).exists():
            try:
                json.loads((root / f).read_text(encoding="utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as e:
                r.findings.append(Finding(f"json|{f}|{type(e).__name__}", f, getattr(e, "lineno", 0), f"JSON が読めない：{e}"[:200]))
    return r


# ---------------------------------------------------------------- 2 unit tests

_PYTEST_SUMMARY = re.compile(r"(\d+) (passed|failed|error|errors)")


def unit_python(root: Path) -> Result:
    has_tests = (root / "tests").is_dir() or any(root.glob("test_*.py")) or any(root.glob("*_test.py"))
    if not has_tests:
        return Result("unit", "warn", note="テスト 0 件", count=0)
    rc, out, err = run(["python3", "-m", "pytest", "-q", "-p", "no:cacheprovider"], root)
    counts: dict[str, int] = {}
    for n, kind in _PYTEST_SUMMARY.findall(out):
        counts[kind] = counts.get(kind, 0) + int(n)
    total = sum(counts.values())
    if rc in (0, 5):
        return Result("unit", "pass" if rc == 0 else "warn", note=f"{counts.get('passed', 0)} 件通過" if rc == 0 else "テスト 0 件", count=total)
    fails = [ln for ln in out.splitlines() if ln.startswith(("FAILED", "ERROR"))]
    r = Result("unit", "fail", note=f"失敗 {counts.get('failed', 0) + counts.get('error', 0) + counts.get('errors', 0)} 件", count=total)
    r.findings = [Finding(f"pytest|{ln}", "", 0, ln[:200]) for ln in fails[:50]] or [Finding("pytest|rc", "", 0, (out + err)[-300:])]
    r.new = list(r.findings)   # 落ちたテストは今の版の問題として扱う
    return r


# ---------------------------------------------------------------- 5 secrets (keys must never be committed)

SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("openai-like-key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("discord-bot-token", re.compile(r"\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b")),
]


def secrets(root: Path, base: str | None) -> Result:
    """Look for keys in the lines this change adds (or in every tracked file when there is no base)."""
    r = Result("secrets")
    if base:
        _rc, out, _ = run(["git", "diff", "--unified=0", "--no-color", f"{base}...HEAD"], root)
        cur, lines = "", []
        for ln in out.splitlines():
            if ln.startswith("+++ b/"):
                cur = ln[6:]
            elif ln.startswith("+") and not ln.startswith("+++"):
                lines.append((cur, ln[1:]))
    else:
        lines = []
        for f in changed_files(root, None):
            p = root / f
            try:
                if p.is_file() and p.stat().st_size < 2_000_000:
                    lines += [(f, t) for t in p.read_text(encoding="utf-8", errors="ignore").splitlines()]
            except OSError:
                continue
    for f, text in lines:
        for name, pat in SECRET_PATTERNS:
            if pat.search(text):
                r.findings.append(Finding(f"secret|{name}|{f}", f, 0, f"鍵らしい文字列（{name}）"))   # 値はどこにも出さない
    r.new = list(r.findings)
    return r


# ---------------------------------------------------------------- 6 dependency vulnerabilities

def deps(root: Path, stacks: list[str]) -> Result:
    r = Result("deps")
    notes = []
    if "python" in stacks:
        reqs = sorted(p.name for p in root.glob("requirements*.txt"))
        pa = tool("pip-audit")
        if reqs and pa:
            for req in reqs:
                _rc, out, _err = run([pa, "--format", "json", "--progress-spinner", "off", "-r", req], root)
                try:
                    data = json.loads(out or "{}")
                except json.JSONDecodeError:
                    notes.append(f"pip-audit が読めない（{req}）")
                    continue
                for d in data.get("dependencies", []):
                    for v in d.get("vulns", []):
                        r.findings.append(Finding(f"py|{d.get('name')}|{v.get('id')}", req, 0, f"{d.get('name')} {d.get('version')}：{v.get('id')}"))
        elif reqs:
            notes.append("pip-audit が無い")
        else:
            notes.append("Python の依存の宣言なし（requirements*.txt）")
    if "php" in stacks and (root / "composer.lock").exists():
        comp = tool("composer")
        if comp:
            _rc, out, _err = run([comp, "audit", "--format=json", "--locked", "--no-interaction"], root)
            try:
                data = json.loads(out or "{}")
                for pkg, advs in (data.get("advisories") or {}).items():
                    for a in (advs.values() if isinstance(advs, dict) else advs):
                        r.findings.append(Finding(f"php|{pkg}|{a.get('advisoryId') or a.get('cve')}", "composer.lock", 0,
                                                  f"{pkg}：{a.get('title', '')[:80]}"))
            except json.JSONDecodeError:
                notes.append("composer audit が読めない")
        else:
            notes.append("composer が無い")
    if "node" in stacks and (root / "package-lock.json").exists():
        npm = tool("npm")
        if npm:
            _rc, out, _err = run([npm, "audit", "--json", "--omit=dev"], root)
            try:
                for name, v in (json.loads(out or "{}").get("vulnerabilities") or {}).items():
                    if v.get("severity") in ("high", "critical"):
                        r.findings.append(Finding(f"node|{name}|{v.get('severity')}", "package-lock.json", 0, f"{name}（{v.get('severity')}）"))
            except json.JSONDecodeError:
                notes.append("npm audit が読めない")
        else:
            notes.append("npm が無い")
    r.note = "・".join(notes)
    return r


def merge(name: str, parts: list[Result]) -> Result:
    out = Result(name)
    out.findings = [f for p in parts for f in p.findings]
    out.new = [f for p in parts for f in p.new]
    notes = [p.note for p in parts if p.note]
    out.note = "・".join(notes)
    if any(p.status == "fail" for p in parts):
        out.status = "fail"
    elif parts and all(p.status == "skip" for p in parts):
        out.status = "skip"
    return out
