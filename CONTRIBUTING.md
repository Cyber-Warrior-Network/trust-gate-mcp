# Contributing to trust-gate-mcp

Thanks for considering a contribution. `trust-gate-mcp` is infrastructure that other people's AI agents run through — that makes the bar for correctness higher than the typical OSS project.

Please read this whole document before your first PR.

## The Contract

Every merged commit keeps these invariants:

1. **47+ unit tests pass** (`pytest tests/` — no skips)
2. **51+ OWASP ASI checks pass** (`python -X utf8 security_audit/owasp_asi_eval.py`)
3. **19+ adversarial stress tests pass** (`python -X utf8 stress_test.py`)
4. **Bandit static analysis** — zero high-severity findings on changed files
5. **pip-audit** — zero CVEs in direct dependencies
6. **IP gate clean** — no maintainer-internal names, paths, or credentials in any file

CI enforces 1–5 automatically on every PR via GitHub Actions. 6 is manual review.

## Quick Start

```bash
git clone https://github.com/Cyber-Warrior-Network/trust-gate-mcp
cd trust-gate-mcp
pip install -e ".[dev]"

# Run the whole suite (takes ~2s)
pytest tests/
python -X utf8 security_audit/owasp_asi_eval.py
python -X utf8 stress_test.py
python -X utf8 demo_quantum_proof.py

# Before committing
python -m bandit -r src/ -q --severity-level high
python -m pip_audit --format json
```

## What Good Contributions Look Like

### Welcomed

- **New MCP tool or parameter** with test coverage ≥ existing ratio (4 tests per tool minimum)
- **New sanitization pattern** for a documented CVE or research disclosure — MUST include a unit test that fails before the fix and passes after
- **New OWASP ASI check** mapped to an ASI01–ASI06 category — MUST include the CVE/research reference in a comment
- **Documentation fixes and clarifications** — typos, ambiguities, broken links
- **Platform compatibility** — CI improvements, Python version bumps, Windows/Linux/macOS parity
- **Performance optimization** with benchmark delta (before/after µs per op) — see `demo_quantum_proof.py` for how to benchmark

### Please open an issue first

- Changing the sanitization regex (`_INJECTION_RE`, `_INVISIBLE_UNICODE_RE`) or field-length caps (`_MAX_LEN`)
- Adding a new runtime dependency (current budget: `mcp`, `httpx`, `dilithium-py` — three deps, audited, minimal)
- Changing the hybrid signing construction (Ed25519 + ML-DSA-65)
- Changing the offline verification path in `verify_receipt`
- Anything that touches the fail-closed guarantees

### Not welcomed

- Bypassing sanitization with `--no-verify` or an exception path
- Removing tests "because the behavior changed" — update them instead
- Adding a dependency to save a few lines
- Caching, batching, or async optimizations that weaken the fail-closed guarantee

## Issue Templates

- **Bug report** — use for unexpected behavior, including sanitization bypasses
- **Feature request** — use for new tools, new CVE coverage, new checks
- **Security advisory** — DO NOT open a public issue. See [SECURITY.md](SECURITY.md)

## Development Workflow

### Branching

- `main` — always green, always publishable
- `feat/<short-name>` — new features
- `fix/<short-name>` — bug fixes
- `docs/<short-name>` — documentation-only
- `sec/<short-name>` — security work (kept private until coordinated disclosure)

### Commits

Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`, `refactor:`). One logical change per commit. Commits on `main` are squash-merged from the PR title.

Example good commit message:

```
feat: add Class C pattern for tool-chain privilege escalation

Defends against a pattern documented in CVE-2025-99999 where an attacker
chains tool calls to escalate from READ to WRITE scope. Adds a new regex
to _INJECTION_RE and two test cases.

Refs: #42
```

### Pull Requests

Required sections in every PR description:

1. **What** — one sentence describing the change
2. **Why** — link to issue, CVE, or research reference
3. **Test evidence** — paste the `pytest`, OWASP, and stress test output (all three)
4. **IP gate** — confirm no internal names/paths added

CI runs automatically. A maintainer reviews within 3 business days.

## Code Style

- **Python 3.10+** (we test 3.10, 3.11, 3.12, 3.13)
- **Type hints on public API** — tool functions, client methods, public module exports
- **Docstrings on every tool and public method** — first line is a summary, body explains the threat model and what the tool defends against
- **Imports sorted** — standard library, third-party, local. Blank lines between groups.
- **Line length ≤ 100** — soft; readability beats line length

Formatter: Black (default config). Linter: Ruff (default config). If in doubt, match the surrounding code.

## Security-Conscious Coding

1. **Never interpolate user input into a query.** SQL, GraphQL, Lucene, any graph query language — all parameterized.
2. **Never log user input verbatim.** Always truncate and escape.
3. **Never use `eval`, `exec`, or dynamic imports.**
4. **Never add a new dependency casually.** Every import is a supply-chain vector.
5. **Fail closed.** Every `except Exception` returns `allow: false`, `risk_score: 1.0`, `receipt: null`. Never fail open.
6. **Respect `prefers-reduced-motion`** in any UI asset (see `docs/assets/*.svg`).

## Testing Conventions

- Unit tests live in `tests/`
- Test classes group by feature: `TestSanitizeFunction`, `TestAgenticDiffusionDefense`, `TestMlDsaFieldSizeLimits`
- One assert per behavior where practical
- Mocks via `unittest.mock.AsyncMock` and `patch`
- For new CVE coverage, the test docstring names the CVE/disclosure

## Reviewing Your Own PR Before Submit

```
- [ ] 47+ unit tests pass locally
- [ ] 51+ OWASP ASI checks pass locally
- [ ] 19+ stress tests pass locally
- [ ] Bandit clean on changed files
- [ ] pip-audit clean
- [ ] New code has tests (at least one positive, one negative)
- [ ] No new runtime dependency added without prior issue discussion
- [ ] No maintainer-internal names, paths, or identifiers added to any file
- [ ] Updated CHANGELOG.md under "Unreleased"
- [ ] Updated README.md if the user-facing behavior changed
```

## Releases

Maintainers cut releases by tagging `v0.X.Y` on `main`. GitHub Actions publishes to PyPI automatically. See `.github/workflows/release.yml`.

## Code of Conduct

Contributors are expected to follow the [Contributor Covenant](CODE_OF_CONDUCT.md). Harassment, name-calling, and personal attacks get a one-strike ban.

## Hall of Fame

Merged PR authors are credited in the CHANGELOG entry for the next release.

## Questions

Open a [Discussion](https://github.com/Cyber-Warrior-Network/trust-gate-mcp/discussions) for design questions, or an [Issue](https://github.com/Cyber-Warrior-Network/trust-gate-mcp/issues) for bugs or features.

_No Receipt. No Trust._
