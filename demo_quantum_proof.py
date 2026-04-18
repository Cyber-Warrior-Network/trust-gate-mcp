"""Quantum-Resistant Receipt Demo — Trust Gate MCP Server.

Self-contained proof-of-work. Demonstrates:

  1. Hybrid signing: Ed25519 (classical) + ML-DSA-65 (NIST FIPS 204) over
     the same evidence_hash. Same cryptographic commitment, two algorithms.
  2. Offline ML-DSA-65 verification: no network, no server, no trust
     required — just the receipt and the embedded public key.
  3. Timing: Ed25519 vs ML-DSA-65 vs hybrid on commodity hardware.
  4. Tamper detection: flipping one bit of the evidence invalidates both
     signatures.

Run: python -X utf8 demo_quantum_proof.py

Dependencies: cryptography (Ed25519), dilithium-py (ML-DSA-65 per FIPS 204).

Classification: SAFE FOR PUBLIC DISTRIBUTION.
No internal CWN paths, backend URLs, or proprietary details are referenced.
"""

import base64
import hashlib
import json
import sys
import time
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import ed25519
from dilithium_py.ml_dsa import ML_DSA_65


# ── Receipt schema (subset of production TrustAtom) ──────────────────────────


@dataclass
class HybridReceipt:
    """Ed25519 + ML-DSA-65 hybrid-signed decision receipt."""
    decision_id: str
    action: str
    agent_id: str
    resource_id: str
    decision: str
    timestamp_ms: int
    evidence_hash: str
    signature_b64: str           # Ed25519 (classical)
    ml_dsa_signature_b64: str    # ML-DSA-65 (post-quantum, NIST FIPS 204)
    ml_dsa_public_key_b64: str   # embedded for offline verification
    signature_alg: str = "Ed25519+ML-DSA-65"

    def to_json(self) -> str:
        return json.dumps(
            {k: v for k, v in self.__dict__.items()},
            indent=2,
        )


# ── Signing / verification primitives ────────────────────────────────────────


def mint_hybrid_receipt(payload: dict) -> tuple[HybridReceipt, ed25519.Ed25519PrivateKey, bytes]:
    """Sign the canonical payload with both Ed25519 and ML-DSA-65.

    Returns: (receipt, ed25519_private_key, ml_dsa_secret_key) — the private
    material is returned only so the demo can show the keys exist; a real
    deployment keeps them in an HSM.
    """
    # 1. Canonical JSON → SHA-256 → evidence_hash
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    evidence_hash = hashlib.sha256(canonical).hexdigest()
    evidence_bytes = evidence_hash.encode("utf-8")

    # 2. Ed25519 signing (classical)
    ed_key = ed25519.Ed25519PrivateKey.generate()
    ed_sig = ed_key.sign(evidence_bytes)
    ed_sig_b64 = base64.b64encode(ed_sig).decode("utf-8")

    # 3. ML-DSA-65 signing (post-quantum, NIST FIPS 204)
    ml_pk, ml_sk = ML_DSA_65.keygen()
    ml_sig = ML_DSA_65.sign(ml_sk, evidence_bytes)
    ml_sig_b64 = base64.b64encode(ml_sig).decode("utf-8")
    ml_pk_b64 = base64.b64encode(ml_pk).decode("utf-8")

    receipt = HybridReceipt(
        decision_id=payload["decision_id"],
        action=payload["action"],
        agent_id=payload["agent_id"],
        resource_id=payload["resource_id"],
        decision=payload["decision"],
        timestamp_ms=int(time.time() * 1000),
        evidence_hash=evidence_hash,
        signature_b64=ed_sig_b64,
        ml_dsa_signature_b64=ml_sig_b64,
        ml_dsa_public_key_b64=ml_pk_b64,
    )
    return receipt, ed_key, ml_sk


def verify_offline_ml_dsa(receipt: HybridReceipt) -> dict:
    """Verify the ML-DSA-65 signature using only data embedded in the receipt.

    No server. No network. No trust in the signer's infrastructure.
    Purely mathematical — quantum-resistant per NIST FIPS 204.
    """
    pk = base64.b64decode(receipt.ml_dsa_public_key_b64)
    sig = base64.b64decode(receipt.ml_dsa_signature_b64)
    evidence_bytes = receipt.evidence_hash.encode("utf-8")
    valid = ML_DSA_65.verify(pk, evidence_bytes, sig)
    return {
        "valid": valid,
        "algorithm": "ML-DSA-65 (NIST FIPS 204)",
        "security_level": "NIST Level 3 (~AES-192 equivalent)",
        "quantum_resistant": True,
        "offline": True,
        "network_required": False,
    }


def verify_ed25519(receipt: HybridReceipt, ed_key: ed25519.Ed25519PrivateKey) -> dict:
    """Verify the classical Ed25519 signature."""
    public_key = ed_key.public_key()
    try:
        public_key.verify(
            base64.b64decode(receipt.signature_b64),
            receipt.evidence_hash.encode("utf-8"),
        )
        return {
            "valid": True,
            "algorithm": "Ed25519",
            "quantum_resistant": False,
            "offline": True,
        }
    except Exception as e:
        return {"valid": False, "algorithm": "Ed25519", "reason": str(e)}


# ── Demo scenarios ────────────────────────────────────────────────────────────


def demo_hybrid_signing():
    print("=" * 72)
    print("DEMO 1 — Hybrid Signing (Ed25519 + ML-DSA-65)")
    print("=" * 72)

    payload = {
        "decision_id": "dec_demo_00001",
        "action": "DEPLOY",
        "agent_id": "ci-agent-alpha",
        "resource_id": "prod-cluster-01",
        "decision": "allow",
        "tenant_id": "acme",
        "env": "PRODUCTION",
        "human_approved": True,
        "policy_version": "v1",
    }
    print(f"Payload: {json.dumps(payload, indent=2)}\n")

    t0 = time.perf_counter()
    receipt, ed_key, ml_sk = mint_hybrid_receipt(payload)
    mint_ms = (time.perf_counter() - t0) * 1000
    print(f"Mint time: {mint_ms:.2f} ms")
    print(f"\nevidence_hash:          {receipt.evidence_hash}")
    print(f"ed25519 sig length:     {len(base64.b64decode(receipt.signature_b64))} bytes")
    print(f"ml_dsa_65 sig length:   {len(base64.b64decode(receipt.ml_dsa_signature_b64))} bytes")
    print(f"ml_dsa_65 pk length:    {len(base64.b64decode(receipt.ml_dsa_public_key_b64))} bytes")
    print(f"signature_alg:          {receipt.signature_alg}")
    return receipt, ed_key


def demo_offline_verification(receipt: HybridReceipt, ed_key: ed25519.Ed25519PrivateKey):
    print("\n" + "=" * 72)
    print("DEMO 2 — Offline ML-DSA-65 Verification (no network, no server)")
    print("=" * 72)

    t0 = time.perf_counter()
    ed_result = verify_ed25519(receipt, ed_key)
    ed_ms = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    pq_result = verify_offline_ml_dsa(receipt)
    pq_ms = (time.perf_counter() - t0) * 1000

    print(f"\nEd25519 verify (classical):   valid={ed_result['valid']}   latency={ed_ms:.2f} ms")
    print(f"ML-DSA-65 verify (post-quantum, offline): "
          f"valid={pq_result['valid']}   latency={pq_ms:.2f} ms")
    print(f"\nML-DSA-65 properties:")
    for k, v in pq_result.items():
        print(f"  {k}: {v}")


def demo_tamper_detection(receipt: HybridReceipt, ed_key: ed25519.Ed25519PrivateKey):
    print("\n" + "=" * 72)
    print("DEMO 3 — Tamper Detection (flip one bit → both signatures fail)")
    print("=" * 72)

    tampered = HybridReceipt(**{**receipt.__dict__})
    # Flip one hex char in evidence_hash — simulates an attacker altering the decision
    idx = 5
    flipped_char = "0" if tampered.evidence_hash[idx] != "0" else "1"
    tampered.evidence_hash = (
        tampered.evidence_hash[:idx] + flipped_char + tampered.evidence_hash[idx + 1:]
    )
    print(f"\nOriginal evidence_hash:  {receipt.evidence_hash}")
    print(f"Tampered evidence_hash:  {tampered.evidence_hash}")

    ed_result = verify_ed25519(tampered, ed_key)
    pq_result = verify_offline_ml_dsa(tampered)
    print(f"\nEd25519 verify:    valid={ed_result['valid']}   "
          f"(expected: False — tamper detected)")
    print(f"ML-DSA-65 verify:  valid={pq_result['valid']}   "
          f"(expected: False — tamper detected)")


def demo_timing_benchmark():
    print("\n" + "=" * 72)
    print("DEMO 4 — Performance Benchmark (100 iterations)")
    print("=" * 72)

    payload = {
        "decision_id": "dec_bench",
        "action": "GRAPH_WRITE",
        "agent_id": "bench",
        "resource_id": "bench-resource",
        "decision": "allow",
    }

    # Pre-generate keys so we're benchmarking signing/verifying, not keygen
    ed_key = ed25519.Ed25519PrivateKey.generate()
    ml_pk, ml_sk = ML_DSA_65.keygen()

    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    evidence_bytes = hashlib.sha256(canonical).hexdigest().encode("utf-8")

    # Ed25519 sign
    t0 = time.perf_counter()
    for _ in range(100):
        ed_key.sign(evidence_bytes)
    ed_sign_us = (time.perf_counter() - t0) * 1e4  # µs per op

    # ML-DSA-65 sign
    t0 = time.perf_counter()
    for _ in range(100):
        ML_DSA_65.sign(ml_sk, evidence_bytes)
    ml_sign_us = (time.perf_counter() - t0) * 1e4

    # Ed25519 verify
    ed_sig = ed_key.sign(evidence_bytes)
    pub = ed_key.public_key()
    t0 = time.perf_counter()
    for _ in range(100):
        pub.verify(ed_sig, evidence_bytes)
    ed_verify_us = (time.perf_counter() - t0) * 1e4

    # ML-DSA-65 verify
    ml_sig = ML_DSA_65.sign(ml_sk, evidence_bytes)
    t0 = time.perf_counter()
    for _ in range(100):
        ML_DSA_65.verify(ml_pk, evidence_bytes, ml_sig)
    ml_verify_us = (time.perf_counter() - t0) * 1e4

    print(f"\n{'Operation':<30} {'Ed25519 (µs)':>15} {'ML-DSA-65 (µs)':>18}")
    print("-" * 65)
    print(f"{'Sign':<30} {ed_sign_us:>15.1f} {ml_sign_us:>18.1f}")
    print(f"{'Verify':<30} {ed_verify_us:>15.1f} {ml_verify_us:>18.1f}")
    print(f"\nHybrid sign total (est):        {ed_sign_us + ml_sign_us:.1f} µs / receipt")
    print(f"Hybrid verify total (est):      {ed_verify_us + ml_verify_us:.1f} µs / receipt")


def main():
    print("\n" + "#" * 72)
    print("# Trust Gate MCP — Quantum-Resistant Receipt Demo")
    print("# NIST FIPS 204 ML-DSA-65 + Ed25519 hybrid signing")
    print("#" * 72 + "\n")

    receipt, ed_key = demo_hybrid_signing()
    demo_offline_verification(receipt, ed_key)
    demo_tamper_detection(receipt, ed_key)
    demo_timing_benchmark()

    print("\n" + "=" * 72)
    print("Done. Hybrid receipts are cryptographically committed under both")
    print("algorithms. If Ed25519 breaks (quantum), ML-DSA-65 holds. If")
    print("ML-DSA-65 has a flaw, Ed25519 holds. Receipts verify offline.")
    print("=" * 72 + "\n")


if __name__ == "__main__":
    sys.exit(main())
