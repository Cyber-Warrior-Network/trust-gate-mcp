# Architecture

![Architecture](assets/architecture.svg)

Three independent defense layers. An attack must defeat all three.

## Layers

### Layer 1 — Input sanitization

Every string argument is cleaned before any conditional logic or API call.

| Stage | Pattern | Coverage |
|---|---|---|
| Unicode strip | `_INVISIBLE_UNICODE_RE` | RTL override (U+202E), zero-width, BOM, C0/C1 control chars |
| Class A defang | `_INJECTION_RE` (patterns 1–13) | Policy-override injection (CVE-2025-54794 class) |
| Class B defang | `_INJECTION_RE` (patterns 14–17) | Agentic-diffusion exfiltration relay (OWASP LLM04) |
| Length cap | `_MAX_LEN` per field | Per-field limits with ML-DSA-65-aware sizing |
| Env allowlist | `_validate_env` | Coerces invalid env values to `SANDBOX` |

See [`assets/class-b-defense-flow.svg`](assets/class-b-defense-flow.svg).

### Layer 2 — Policy evaluation

The Trust Gate backend evaluates declarative policy rules against the sanitized input.

- Agent identity and authorization status
- Resource classification and sensitivity
- Action type and environment context
- Continuous risk score (0.0–1.0)

Unregistered agents receive an explicit deny — never a default allow.

### Layer 3 — Hybrid signing + fail-closed

- **Hybrid sign** (on ALLOW): Ed25519 (classical) + ML-DSA-65 (NIST FIPS 204) over the same SHA-256 evidence hash. See [`assets/hybrid-sign-flow.svg`](assets/hybrid-sign-flow.svg).
- **Offline verify** path: embedded ML-DSA-65 public key enables verification with no backend call. See [`assets/offline-verify-flow.svg`](assets/offline-verify-flow.svg).
- **Fail closed**: any failure (backend down, timeout, WAF block, rate limit, exception) returns `allow: false`, `risk_score: 1.0`, `receipt: null`. Never fails open.

## Tools

| Tool | Purpose | Side effects |
|---|---|---|
| `gate_decision` | Evaluate policy + mint hybrid receipt on allow | Backend call, receipt minted on allow |
| `verify_receipt` | Verify a receipt (classical, offline-PQ, or hybrid) | None in offline-PQ mode; backend call otherwise |
| `check_policy` | Dry-run policy evaluation without receipt | No state change |
| `health` | Backend connectivity + quantum capability | None |

## Module layout

```
src/trust_gate_mcp/
├── __init__.py         Package metadata
├── __main__.py         python -m trust_gate_mcp entry point
├── server.py           FastMCP server, 4 tools, sanitization layer
├── client.py           Async HTTP client to Trust Gate backend
└── config.py           Environment-variable-driven settings

tests/
└── test_server.py      47+ unit tests (sanitization, WAF, fail-closed)

security_audit/
└── owasp_asi_eval.py   51+ OWASP ASI01-06 checks

stress_test.py          19+ CVE-mapped adversarial inputs (3 iterations)
demo_quantum_proof.py   Reproducible hybrid-sign + offline-verify demo
```

## Data flow

```mermaid
flowchart LR
    A[AI Agent] -->|MCP stdio| B[trust-gate-mcp]
    B --> C[_sanitize<br/>Class A + Class B]
    C --> D[_validate_env<br/>allowlist]
    D --> E{empty<br/>required<br/>field?}
    E -->|yes| F[DENY<br/>missing_required_field]
    E -->|no| G[HTTP POST<br/>/api/mcp/gate]
    G -->|200 allow| H[Hybrid sign<br/>Ed25519 + ML-DSA-65]
    G -->|403 WAF| I[DENY<br/>blocked_by_waf]
    G -->|429| J[DENY<br/>rate_limited]
    G -->|timeout / error| K[DENY<br/>allow: false]
    H --> L[TrustAtom receipt<br/>with embedded ML-DSA-65 pk]
```

All deny paths return the same shape: `allow: false`, `risk_score: 1.0`, `receipt: null`.

## Extension points

- **New MCP tool**: add a `@mcp.tool()` function in `server.py`, import `_sanitize` + `_validate_env`, follow the empty-field-deny pattern. Add tests under `tests/`.
- **New sanitization pattern**: extend `_INJECTION_RE` in `server.py` (Class A or Class B), add 2+ tests (positive + negative), update `docs/THREAT_MODEL.md`.
- **New OWASP ASI check**: extend `security_audit/owasp_asi_eval.py` with the CVE reference in a comment.
- **New CVE defense**: add a row to the README CVE table and a stress-test case to `stress_test.py`.

## Performance budget

| Operation | Budget | Measured |
|---|---:|---:|
| Receipt mint (hybrid) | ≤ 100 ms | 71 ms |
| Ed25519 sign | ≤ 5 ms | 0.021 ms |
| Ed25519 verify | ≤ 5 ms | 1.7 ms |
| ML-DSA-65 sign (pure Py) | ≤ 100 ms | 37 ms |
| ML-DSA-65 verify (pure Py) | ≤ 20 ms | 6.9 ms |
| Sanitization | ≤ 1 ms | < 0.3 ms |
| End-to-end `gate_decision` | ≤ 250 ms | ~ 180 ms |

Measurements on commodity Windows 11 laptop, Python 3.12.10. A `liboqs` C backend would reduce ML-DSA timings by 10–20×.
