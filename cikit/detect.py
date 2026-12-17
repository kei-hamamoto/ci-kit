"""Decide which stacks a repository contains from the files in it."""
from __future__ import annotations

import os
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}


def _walk(root: Path, limit: int = 20000):
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in filenames:
            n += 1
            if n > limit:
                return
            yield Path(dirpath) / f


def detect(root: str | Path = ".") -> list[str]:
    """Return the stacks found, in a fixed order: python, php, node, html, swift."""
    root = Path(root)
    found: set[str] = set()
    if any((root / f).exists() for f in ("pyproject.toml", "requirements.txt", "setup.py", "setup.cfg")):
        found.add("python")
    if (root / "composer.json").exists():
        found.add("php")
    if (root / "package.json").exists():
        found.add("node")
    if (root / "project.yml").exists() or any(root.glob("*.xcodeproj")) or (root / "Package.swift").exists():
        found.add("swift")
    for p in _walk(root):
        suf = p.suffix.lower()
        if suf == ".py":
            found.add("python")
        elif suf == ".php":
            found.add("php")
        elif suf in (".html", ".htm"):
            found.add("html")
        elif suf == ".swift":
            found.add("swift")
    return [s for s in ("python", "php", "node", "html", "swift") if s in found]
