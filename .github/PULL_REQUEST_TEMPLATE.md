## What

<!-- One sentence describing the change -->

## Why

<!-- Link to issue, CVE, research paper, OWASP entry, or other motivation -->

Fixes #

## Test evidence

Paste the OUTPUT of all three suites against this branch.

<details>
<summary><code>pytest tests/</code> — 47+ expected</summary>

```
<!-- paste output here -->
```

</details>

<details>
<summary><code>python -X utf8 security_audit/owasp_asi_eval.py</code> — 51+ expected</summary>

```
<!-- paste output here -->
```

</details>

<details>
<summary><code>python -X utf8 stress_test.py</code> — 19+ expected</summary>

```
<!-- paste output here -->
```

</details>

## Checklist

- [ ] 47+ unit tests pass locally
- [ ] 51+ OWASP ASI checks pass locally
- [ ] 19+ stress tests pass locally
- [ ] Bandit clean on changed files (`python -m bandit -r src/ --severity-level high`)
- [ ] pip-audit clean (`python -m pip_audit --strict`)
- [ ] New code has tests (at least one positive, one negative)
- [ ] No new runtime dependency added (or I opened an issue first)
- [ ] Updated CHANGELOG.md under `## [Unreleased]`
- [ ] Updated README.md if user-facing behavior changed
- [ ] Docstrings on new public functions / tools

## IP gate

- [ ] No maintainer-internal names, paths, or identifiers added
- [ ] No API keys, tokens, or credentials in any file
- [ ] Demo outputs redacted if committing a new benchmark log

## Type of change

- [ ] Bug fix (non-breaking)
- [ ] New feature (non-breaking)
- [ ] Breaking change
- [ ] Documentation only
- [ ] CI / tooling only

## Screenshots / demo output

<!-- If the change is user-visible (new tool, new log line, new README element), include a before/after snippet -->
