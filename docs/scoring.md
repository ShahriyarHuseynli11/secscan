# Security score

Every completed scan gets a score from **0 (worst) to 100 (no findings)** and a letter grade.

```
raw      = Σ weight(severity) × confidence_factor        over all findings
penalty  = raw / clamp( √KLOC , 1 , 10 )                 KLOC = thousands of lines of code
score    = round( 100 − min(100, penalty) )
ceiling  = 79 if the scan has any CRITICAL,
           89 if it has any HIGH                         (otherwise none)
```

| Severity | Weight | | Confidence | Factor |
|---|---|---|---|---|
| Critical | 10 | | `LOW` | 0.5 (e.g. generic high-entropy strings) |
| High | 5 | | anything else | 1.0 |
| Medium | 2 | | | |
| Low | 0.5 | | | |

| Grade | Score |
|---|---|
| A | 90 – 100 |
| B | 80 – 89 |
| C | 65 – 79 |
| D | 50 – 64 |
| F | 0 – 49 |

## Why this shape

* **Weights** grow roughly with real-world impact, so one Critical outweighs many Lows.
* **Size normalisation (√KLOC, capped at 10)** stops large codebases from always scoring 0, while
  still letting a tiny repository with several issues score badly. The cap keeps a 1 M-line repo from
  becoming impossible to penalise.
* **Ceilings** prevent a single remote-code-execution bug in a huge repository from hiding behind a
  "98/100". Any Critical finding means the score cannot exceed 79 (grade C).
* **Confidence factor** makes noisy, low-confidence heuristics count less. Context tags (below) feed into it.

## Severity vs. confidence, and context tags

* **Severity** = the impact *if the issue is real*. It is never changed by context.
* **Confidence** (`HIGH` / `MEDIUM` / `LOW`) = how likely the finding is real **and relevant here**.

Parsers and analyzers attach *tags* describing where or how something was found. One function,
`normalizer/context.py::apply_context_adjustments`, turns tags into a lower confidence, once per scan,
before scoring. Nothing is deleted, and nothing is hidden unless a user filters on confidence.

| Tag | Set when | Effect on confidence |
|---|---|---|
| `dev-dependency` | dependency is only in `devDependencies`, a lockfile entry marked `dev`, or a `requirements-dev/test/ci/docs` file | capped at `LOW` |
| `import-only` | Bandit's "you imported X" rules (B401-B412, B415); **not** B413 | capped at `LOW` |
| `unpinned-range` | version inferred from a range because no lockfile was found | one step down |
| `test-code` | file is under `test/`, `tests/`, `fixtures/`, `mocks/`, `e2e/`, `cypress/`, or named `test_*`, `*_test.go`, `*.spec.ts`, ... | one step down |
| `example-code` | file is under `examples/`, `docs/`, `samples/`, or is `*.md`, `*.example`, `*.sample` | one step down |
| `corroborated` | two or more different tools reported the same issue (see `core/correlate.py`) | one step **up** |
| `taint-confirmed` | Semgrep traced input from a source to the sink | one step **up** |
| `transitive-dependency` | dependency pulled in by another package | none (informational) |

"One step" tags stack and net out: a raise cancels a step down, and a cap (`dev-dependency`, `import-only`) always wins. (`HIGH` → `MEDIUM` → `LOW`). Findings with no confidence are treated as
`MEDIUM`. A package counts as dev-only only if **every** use of it is dev.

Because only `LOW` confidence halves a finding's weight, a single "one step down" tag on a `HIGH`
finding changes what you *see and can filter* but not the score; two signals, or a cap, reach `LOW`
and halve the weight. On NodeGoat, 4 of 8 secrets findings sit in `test/` fixtures and are lowered
to `LOW`, but the score stays 79 because the committed private key triggers the Critical ceiling.

Known blind spot: the path rules are name-based. A repository whose production code lives in a
directory called `docs/` or `examples/` gets its findings lowered one step.

## Triage and the score

Findings an analyst marked as a false positive or an accepted risk (see `docs/auth-and-triage.md`) are
**excluded from the score and from the open counts**. Each scan reports `score` (open findings) and `raw_score` (as
detected, nothing suppressed); the severity ceilings above apply to *open* findings, so triaging the only Critical lifts
the 79 ceiling. Accepted risks expire and reopen, which brings them back into the score.

## Severity mapping per tool

| Tool | Rule |
|---|---|
| Bandit | HIGH severity **and** HIGH confidence → Critical; otherwise HIGH / MEDIUM / LOW as reported |
| Semgrep | `ERROR` → High, `WARNING` → Medium, `INFO` → Low; an `ERROR` rule whose metadata says impact **and** likelihood are HIGH → Critical |
| OSV | GitHub-advisory severity when present, otherwise the CVSS v3 base score computed from the vector (≥ 9 Critical, ≥ 7 High, ≥ 4 Medium, else Low); advisories without any rating default to Medium |
| Secrets | Per rule: provider tokens / private keys → Critical or High, hard-coded passwords → High or Medium (by entropy), JWTs → Medium, generic high-entropy strings → Low |

## Worked examples

(Generated from `core/scoring.py`.)

| Scenario | Score | Grade |
|---|---|---|
| Clean repository | 100 | A |
| 5 KLOC, 3 Low | 99 | A |
| 5 KLOC, 10 Medium | 91 | A |
| 5 KLOC, 1 High | 89 | B |
| 5 KLOC, 1 Critical | 79 | C |
| 5 KLOC, 2 Critical + 5 High + 10 Medium | 71 | C |
| 100 KLOC, 40 Medium + 120 Low | 86 | B |
| 100 KLOC, 3 Critical | 79 | C |
| 0.1 KLOC, 2 Critical + 2 High | 70 | C |
| OWASP NodeGoat, secrets analyzer only (1 Critical, 2 High, 5 Medium; 6 KLOC) | 79 | C |

## Limits of the score

It is a **relative triage signal**, not a certification. It only reflects what the enabled analyzers
found: a failed analyzer (shown prominently in the UI) means missing findings and an optimistic score,
and static analysis cannot find logic or design flaws.
