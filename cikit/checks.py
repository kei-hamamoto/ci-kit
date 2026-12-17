"""The checks. Each check returns a Result; findings carry a stable key (no line numbers) so that
a run on the base commit can be subtracted ("only new findings fail").

Two groups, meant to run in separate jobs:
- static (secrets, lint): never runs code from the checked repository
- exec (deps, unit): installs and runs the repository's code; its result can only affect itself
"""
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
    broken: bool = False          # the check itself could not run: fails at every level


class CheckError(RuntimeError):
    """A check could not run (tool missing for files that need it, bad output, git failure)."""


def run(cmd: list[str], cwd: Path, timeout: int = 1800) -> tuple[int, str, str]:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
    return p.returncode, p.stdout, p.stderr


def tool(name: str) -> str | None:
    return shutil.which(name)


def git_ok(root: Path, base: str) -> bool:
    return run(["git", "cat-file", "-e", f"{base}^{{commit}}"], root)[0] == 0


def changed_files(root: Path, base: str | None) -> list[str]:
    """Files changed between base and HEAD (or all tracked files when there is no base). NUL-separated so
    that non-ASCII names are not quoted."""
    cmd = (["git", "diff", "-z", "--name-only", "--diff-filter=ACMR", f"{base}...HEAD"] if base else ["git", "ls-files", "-z"])
    rc, out, _err = run(cmd, root)
    if rc != 0:
        raise CheckError(f"変えたファイルの一覧が取れない（git {rc}）")
    return [f for f in out.split("\0") if f]


# ---------------------------------------------------------------- secrets (static)

SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("github-token", re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{36}(?![A-Za-z0-9])|(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{60,}(?![A-Za-z0-9])")),
    ("openai-like-key", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}(?![A-Za-z0-9])")),
    ("slack-token", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("discord-bot-token", re.compile(r"(?<![A-Za-z0-9])[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}(?![A-Za-z0-9])")),
    ("google-api-key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9])")),
    ("stripe-key", re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_live_[0-9A-Za-z]{24,}(?![A-Za-z0-9])")),
]


_PRIVATE_BLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL)


def redact(text: str) -> str:
    """Remove anything that looks like a key from text that will be written out (a private key block as a whole)."""
    text = _PRIVATE_BLOCK.sub("[private-key]", text)
    for name, pat in SECRET_PATTERNS:
        text = pat.sub(f"[{name}]", text)
    return text


def _added_lines(diff: str):
    """Added lines of a unified diff, by file. Headers are only recognised outside hunks, so a content line
    that starts with '++' is still checked."""
    cur, in_hunk = "", False
    for ln in diff.split("\n"):   # 改行だけで分ける（splitlines は垂直タブなどでも分けてしまう）
        ln = ln.removesuffix("\r")
        if ln.startswith("diff --git "):
            in_hunk = False
            continue
        if not in_hunk:
            if ln.startswith("+++ "):
                cur = ln[6:] if ln.startswith("+++ b/") else ln[4:]
            elif ln.startswith("@@"):
                in_hunk = True
            continue
        if ln.startswith("@@"):
            continue
        if ln.startswith("+"):
            yield cur, ln[1:]


def secrets(root: Path, base: str | None) -> Result:
    """Look for keys in the lines this change adds (or in every tracked file when there is no base)."""
    r = Result("secrets")
    if base:
        rc, out, _ = run(["git", "diff", "--text", "--unified=0", "--no-color", "--no-ext-diff", f"{base}...HEAD"], root)
        if rc != 0:
            raise CheckError(f"差分が取れない（git {rc}）")
        lines = list(_added_lines(out))
    else:
        lines, binary = [], 0
        for f in changed_files(root, None):
            p = root / f
            try:
                if not p.is_file():
                    continue
                raw = p.read_bytes()
            except OSError:
                continue
            if b"\0" in raw[:8192]:
                binary += 1
                continue
            lines += [(f, t) for t in raw.decode("utf-8", errors="ignore").split("\n")]
        if binary:
            r.note = f"中身が文字でないファイル {binary} 件は見ていない"
    for f, text in lines:
        for name, pat in SECRET_PATTERNS:
            if pat.search(text):
                r.findings.append(Finding(f"secret|{name}|{f}", f, 0, f"鍵らしい文字列（{name}）"))   # 値はどこにも出さない
    r.new = list(r.findings)
    return r


# ---------------------------------------------------------------- lint (static)

def lint_python(root: Path) -> Result:
    ruff = tool("ruff")
    if not ruff:
        raise CheckError("ruff が無い")
    rc, out, err = run([ruff, "check", "--output-format", "json", "--exit-zero", "--no-cache", "."], root)
    if rc != 0:
        raise CheckError(f"ruff が止まった（{rc}）：{redact(err.strip())[:160]}")
    try:
        items = json.loads(out)
        if not isinstance(items, list):
            raise TypeError
    except (ValueError, TypeError) as e:
        raise CheckError("ruff の結果が読めない") from e
    r = Result("lint")
    for it in items:
        try:
            f = str(Path(it.get("filename", "")).resolve().relative_to(root.resolve())) if it.get("filename") else ""
        except ValueError:
            f = ""
        code = it.get("code") or "E999"
        msg = it.get("message", "")
        r.findings.append(Finding(f"ruff|{code}|{f}|{msg}", f, (it.get("location") or {}).get("row", 0), f"{code} {msg}"))
    return r


def lint_php(root: Path, files: list[str]) -> Result:
    targets = [f for f in files if f.endswith(".php") and (root / f).is_file()]
    if not targets:
        return Result("lint", note="変えた PHP のファイルなし")
    php = tool("php")
    if not php:
        raise CheckError("PHP のファイルがあるのに php が無い")
    r = Result("lint")
    for f in targets:
        rc, out, err = run([php, "-l", f], root, timeout=60)
        if rc != 0:
            m = re.search(r"on line (\d+)", out + err)
            r.findings.append(Finding(f"php-l|{f}|{len(r.findings)}", f, int(m.group(1)) if m else 0, "PHP の構文エラー"))
    r.new = list(r.findings)   # 変えたファイルだけを見るので全部新しい
    return r


def lint_json(root: Path, files: list[str]) -> Result:
    r = Result("lint")
    for f in files:
        if f.endswith(".json") and (root / f).is_file():
            try:
                json.loads((root / f).read_text(encoding="utf-8"))
            except (ValueError, UnicodeDecodeError) as e:
                r.findings.append(Finding(f"json|{f}|{type(e).__name__}", f, getattr(e, "lineno", 0), "JSON が読めない"))
    r.new = list(r.findings)
    return r


# ---------------------------------------------------------------- unit tests (exec)

_PYTEST_SUMMARY = re.compile(r"(\d+) (passed|failed|errors?)\b")


def unit_python(root: Path) -> Result:
    """Let pytest find the tests. Exit code 5 (no tests) is a warning, anything else that is not 0 fails."""
    rc, out, err = run(["python3", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-o", "addopts="], root)
    if "No module named pytest" in err:
        raise CheckError("pytest が無い")
    counts: dict[str, int] = {}
    for n, kind in _PYTEST_SUMMARY.findall(out):
        counts[kind.rstrip("s") if kind.startswith("error") else kind] = counts.get(kind, 0) + int(n)
    total = sum(counts.values())
    if rc == 0:
        return Result("unit", "pass", note=f"{counts.get('passed', 0)} 件通過", count=total)
    if rc == 5:
        return Result("unit", "warn", note="テスト 0 件", count=0)
    # 落ちたテストの名前だけを残す（メッセージは鍵などを含むことがあるので出さない）
    names = [ln.split(" - ", 1)[0] for ln in out.splitlines() if ln.startswith(("FAILED ", "ERROR "))]
    r = Result("unit", "fail", note=f"失敗 {counts.get('failed', 0) + counts.get('error', 0)} 件（pytest {rc}）", count=total)
    r.findings = [Finding(f"pytest|{n}", "", 0, n[:200]) for n in names[:50]] or [Finding("pytest|rc", "", 0, f"pytest が {rc} で終わった")]
    r.new = list(r.findings)
    return r


# ---------------------------------------------------------------- dependency vulnerabilities (exec)

def deps(root: Path, stacks: list[str]) -> Result:
    r = Result("deps")
    notes = []
    if "python" in stacks:
        reqs = sorted(p.name for p in root.glob("requirements*.txt"))
        if reqs:
            pa = tool("pip-audit")
            if not pa:
                raise CheckError("requirements があるのに pip-audit が無い")
            for req in reqs:
                rc, out, _err = run([pa, "--format", "json", "--progress-spinner", "off", "-r", req], root)
                try:
                    data = json.loads(out)
                    items = data["dependencies"]
                except (ValueError, KeyError, TypeError) as e:
                    raise CheckError(f"pip-audit が読めない（{req}・{rc}）") from e
                found = sum(len(d.get("vulns", [])) for d in items)
                if rc not in (0, 1) or (rc == 1) != (found > 0):   # 1 は「見つかった」。それ以外の失敗・食い違いは止める
                    raise CheckError(f"pip-audit が正しく終わらない（{req}・{rc}）")
                for d in items:
                    for v in d.get("vulns", []):
                        r.findings.append(Finding(f"py|{req}|{d.get('name')}|{v.get('id')}", req, 0, f"{d.get('name')} {d.get('version')}：{v.get('id')}"))
        else:
            notes.append("Python の依存の宣言なし（requirements*.txt）")
    if "php" in stacks and (root / "composer.lock").exists():
        comp = tool("composer")
        if not comp:
            raise CheckError("composer.lock があるのに composer が無い")
        rc, out, _err = run([comp, "audit", "--format=json", "--locked", "--no-interaction"], root)
        try:
            advs_all = json.loads(out)["advisories"]
        except (ValueError, KeyError, TypeError) as e:
            raise CheckError(f"composer audit が読めない（{rc}）") from e
        if rc not in (0, 1, 2, 3):   # 1 = 脆弱性あり・2 = 放棄されたパッケージあり（ビットの組み合わせ）
            raise CheckError(f"composer audit が正しく終わらない（{rc}）")
        for pkg, advs in (advs_all or {}).items():
            for a in (advs.values() if isinstance(advs, dict) else advs):
                r.findings.append(Finding(f"php|{pkg}|{a.get('advisoryId') or a.get('cve')}", "composer.lock", 0, f"{pkg}：{a.get('advisoryId') or a.get('cve')}"))
    if "node" in stacks and (root / "package-lock.json").exists():
        npm = tool("npm")
        if not npm:
            raise CheckError("package-lock.json があるのに npm が無い")
        rc, out, _err = run([npm, "audit", "--json", "--omit=dev"], root)
        try:
            vulns = json.loads(out)["vulnerabilities"]
        except (ValueError, KeyError, TypeError) as e:
            raise CheckError(f"npm audit が読めない（{rc}）") from e
        if rc not in (0, 1) or (rc == 1 and not vulns):
            raise CheckError(f"npm audit が正しく終わらない（{rc}）")
        for name, v in (vulns or {}).items():
            if v.get("severity") not in ("high", "critical"):
                continue
            ids = [str(x.get("source") or x.get("url")) for x in v.get("via", []) if isinstance(x, dict)] or [str(v.get("severity"))]
            for i in ids:
                r.findings.append(Finding(f"node|{name}|{i}", "package-lock.json", 0, f"{name}（{v.get('severity')}）"))
    r.note = "・".join(notes)
    return r


def merge(name: str, parts: list[Result]) -> Result:
    out = Result(name)
    out.findings = [f for p in parts for f in p.findings]
    out.new = [f for p in parts for f in p.new]
    out.note = "・".join(p.note for p in parts if p.note)
    if any(p.status == "fail" for p in parts):
        out.status = "fail"
    out.broken = any(p.broken for p in parts)
    return out
