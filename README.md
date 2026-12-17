# ci-kit

Shared CI checks for small repositories. The same command runs on GitHub Actions and on a developer machine.

## What it checks (fast group)

| Check | Python | PHP | Other |
|---|---|---|---|
| lint | ruff | `php -l` on changed files | JSON syntax |
| unit tests | pytest | – | – |
| leaked keys | lines added by the change | same | same |
| dependency vulnerabilities | pip-audit (`requirements*.txt`) | `composer audit` (`composer.lock`) | `npm audit` (high/critical) |

Only **new** findings fail: lint and dependency findings that already exist on the base commit are subtracted.
Leaked keys are reported by type and file only; the value is never written to the output.

## Levels (`.ci.yml`)

| level | stops the change on |
|---|---|
| 0 (default) | leaked keys |
| 1 | leaked keys, new lint findings, failing tests, new dependency findings |

## Use

In a repository, add `templates/ci.yml` as `.github/workflows/ci.yml` and, optionally, `templates/ci-config.yml` as `.ci.yml`.

On a developer machine (inside the repository):

```sh
/path/to/ci-kit/run.sh --base origin/main --out ci-out
```

The result is written to `ci-out/ci-result.json` and a short summary to `ci-out/summary.ja.md`. Exit code 1 means the gate failed.

## License

Apache-2.0
