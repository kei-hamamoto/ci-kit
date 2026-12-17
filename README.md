# ci-kit

Shared CI checks for small repositories. The same command runs on GitHub Actions and on a developer machine.

## What it checks (fast group)

| Check | Python | PHP | Other |
|---|---|---|---|
| lint | ruff | `php -l` on changed files | JSON syntax |
| unit tests | pytest | – | – |
| leaked keys | lines added by the change | same | same |
| dependency vulnerabilities | pip-audit (`requirements*.txt`) | `composer audit` (`composer.lock`) | `npm audit` (high/critical) |

Only **new** findings fail: lint and dependency findings that already exist on the base commit are subtracted
(counted per finding, so one more of the same finding is new). A check that cannot run (tool missing for files
that need it, unreadable output, base commit missing) fails at every level.

Anything that looks like a key is removed from every output; failing tests are reported by name only.

## Jobs

| job | checks | runs code from the repository |
|---|---|---|
| `checks (static)` | leaked keys, lint | no |
| `checks (exec)` | dependency vulnerabilities, unit tests | yes (installs `requirements*.txt`, runs pytest) |
| `ci-gate` | combines both results | no |

Require `ci-gate`. The level is fixed by the caller, or the stricter of the base commit's and this commit's
`.ci.yml`, so a change cannot lower the level it is judged by.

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
