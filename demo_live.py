"""Live E2E demo of the 4 MCP tools against the deployed Trust Gate API.

Proof-of-work script: imports the real MCP server tools (not mocks),
invokes each one against https://cwn-trust-gate.onrender.com,
and prints the live JSON responses.

Run: python demo_live.py
"""

import asyncio
import json
import sys
import time

sys.path.insert(0, "src")

from trust_gate_mcp.server import (  # noqa: E402
    gate_decision,
    verify_receipt,
    check_policy,
    health,
)


def banner(n, name, endpoint):
    bar = "=" * 72
    print(f"\n{bar}\nTOOL #{n}: {name}   -->   {endpoint}\n{bar}")


async def main():
    print("LIVE E2E DEMO -- Trust Gate MCP Server")
    print(f"Backend: https://cwn-trust-gate.onrender.com")
    print(f"Started: {time.strftime('%Y-%m-%d %H:%M:%S')}")

    # ── Tool 1: health ───────────────────────────────────────────────────
    banner(1, "health()", "GET /health")
    t0 = time.time()
    result = await health()
    elapsed = (time.time() - t0) * 1000
    print(f"Latency: {elapsed:.0f} ms")
    print(result)

    # ── Tool 2: check_policy (dry-run, no receipt) ───────────────────────
    banner(2, "check_policy(action='GRAPH_READ', ...)", "POST /api/mcp/gate dry_run=true")
    t0 = time.time()
    result = await check_policy(
        action="GRAPH_READ",
        agent_id="demo-agent-001",
        resource_id="demo-loreatom-123",
        tenant_id="default",
        env="SANDBOX",
    )
    elapsed = (time.time() - t0) * 1000
    print(f"Latency: {elapsed:.0f} ms")
    print(result)

    # ── Tool 3: gate_decision (full gate + receipt) ──────────────────────
    banner(3, "gate_decision(action='DEPLOY', ...)", "POST /api/mcp/gate")
    t0 = time.time()
    result = await gate_decision(
        action="DEPLOY",
        agent_id="demo-agent-001",
        resource_id="demo-server-prod-01",
        tenant_id="default",
        env="SANDBOX",
        human_approved=True,
    )
    elapsed = (time.time() - t0) * 1000
    print(f"Latency: {elapsed:.0f} ms")
    print(result)

    # Extract receipt for next tool if present
    parsed = json.loads(result)
    receipt = parsed.get("receipt") or {}
    evidence_hash = receipt.get("evidence_hash", "")
    signature = receipt.get("signature_b64", "")

    # ── Tool 4: verify_receipt (against the receipt minted above) ────────
    banner(4, "verify_receipt(evidence_hash, signature)", "POST /api/trustatom/verify")
    if evidence_hash and signature:
        print(f"Verifying receipt just minted by Tool #3:")
        print(f"  evidence_hash: {evidence_hash[:32]}...")
        print(f"  signature:     {signature[:32]}...")
        t0 = time.time()
        result = await verify_receipt(
            evidence_hash=evidence_hash,
            signature=signature,
        )
        elapsed = (time.time() - t0) * 1000
        print(f"Latency: {elapsed:.0f} ms")
        print(result)
    else:
        print("No receipt returned by Tool #3 (low-risk actions skip receipts).")
        print("Running verify with a synthetic (invalid) receipt to show the path:")
        t0 = time.time()
        result = await verify_receipt(
            evidence_hash="0" * 64,
            signature="AA" * 32,
        )
        elapsed = (time.time() - t0) * 1000
        print(f"Latency: {elapsed:.0f} ms")
        print(result)

    print("\n" + "=" * 72)
    print("DEMO COMPLETE -- 4/4 tools exercised against live backend.")
    print("=" * 72)


if __name__ == "__main__":
    asyncio.run(main())
