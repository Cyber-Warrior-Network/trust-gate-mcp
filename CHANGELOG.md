# Changelog

All notable changes to `trust-gate-mcp` are documented here.

Format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] — 2026-04-15

First public release.

### Added

- **MCP server with 4 tools**: `gate_decision`, `verify_receipt`, `check_policy`, `health`. Each tool gates or verifies a step in an AI agent decision.
- **Hybrid cryptographic receipts** — every TrustAtom receipt is signed with both Ed25519 (classical, backward-compatible) and ML-DSA-65 (NIST FIPS 204, post-quantum, security level 3) over the same SHA-256 evidence hash. First production MCP server to implement FIPS 204.
- **Offline verification path** — the ML-DSA-65 public key is embedded in every receipt. `verify_receipt` with `ml_dsa_signature` + `ml_dsa_public_key` runs locally with no backend call and no server trust required. Quantum-resistant.
- **Class A input sanitization** — 13 prompt-injection patterns defanged (instruction override, identity hijack, role prefix, privilege escalation, memory wipe, etc.). References: CVE-2025-54794, CVE-2025-68664, OWASP MCP Top 10.
- **Class B input sanitization** — 4 agentic-diffusion exfiltration patterns defanged (direct exfiltration verbs, theft-verb + target-noun, encode-and-relay, embed-in-response relay). References: Simon Willison Lethal Trifecta (2025), OWASP LLM04, Trend Micro Agentic AI Exfil (2024), Palo Alto Unit 42 Agentic AI Attack Framework (2025).
- **Invisible Unicode stripping** — RTL override (U+202E), zero-width, BOM, C0/C1 control characters stripped before evaluation. References: Invariant Labs tool poisoning (April 2025), CVE-2026-25253.
- **Field-length caps** — per-field limits on every input with post-quantum-aware sizing (ML-DSA-65 public key 2604 base64 chars, signature 4412 base64 chars).
- **Environment allowlist** — `env` values coerced to a known set (SANDBOX, PRODUCTION, STAGING) defending CVE-2025-64106-style spoofing.
- **Fail-closed guarantee** — any backend failure, timeout, WAF block, or rate limit returns `allow: false`, `risk_score: 1.0`, `receipt: null`.
- **Security evaluation suite** — 47 unit tests, 51 OWASP ASI01–06 checks, 19 adversarial CVE-mapped stress tests. All passing.
- **Reproducible demo** — `demo_quantum_proof.py` mints a hybrid receipt, verifies it offline, demonstrates tamper detection, and benchmarks signing and verification in pure Python.

### Documentation

- `README.md` — positioning, quickstart, security model, CVE coverage table, quantum-resistant receipts, FAQ
- `SECURITY.md` — responsible disclosure policy with 72-hour ack, 30-day fix, 90-day public disclosure
- `CONTRIBUTING.md` — contributor workflow with the 47/51/19 test invariants
- `CODE_OF_CONDUCT.md` — Contributor Covenant v2.1
- `docs/WHITEPAPER.md` — 22-page technical paper on the hybrid construction (public-safe derivative of internal research)
- `docs/ARCHITECTURE.md` — component overview
- `docs/THREAT_MODEL.md` — threat classes, assumptions, and defenses
- `docs/assets/*.svg` — animated architecture and flow diagrams

### CI / Release

- GitHub Actions: `ci.yml` runs pytest, OWASP ASI eval, stress test, Bandit, pip-audit on every PR
- GitHub Actions: `release.yml` publishes to PyPI on tagged releases
- `dependabot.yml` — weekly Python dependency updates
- Issue templates (bug report, feature request) and PR template

### Compliance

- NIST FIPS 204 (August 14, 2024) — ML-DSA-65
- NSA CNSA 2.0 — post-quantum digital signature requirement (2027 acquisition, 2030–2031 full migration)
- EU AI Act Article 50 — transparency obligations (effective August 2, 2026) satisfied via tamper-evident hybrid-signed receipts
- NIST AI RMF — audit trail via receipt chain
- NIST SP 800-53 — AU-10 (non-repudiation), SC-12 / SC-13 (cryptographic key management)
- SOC 2 — CC7.2, CC7.3 (tamper-evident logging)

### Known Issues

- Pure-Python `dilithium-py` implementation is ~10–20× slower than optimized C implementations like `liboqs`. Acceptable for the current use case but a future release will add an optional C backend. Tracked as a performance enhancement, not a correctness issue.

[unreleased]: https://github.com/Cyber-Warrior-Network/trust-gate-mcp/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Cyber-Warrior-Network/trust-gate-mcp/releases/tag/v0.1.0
