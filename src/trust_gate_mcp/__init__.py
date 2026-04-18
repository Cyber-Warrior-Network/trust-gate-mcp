"""Trust Gate MCP Server — Decision Trust for AI Agents.

Exposes Trust Gate capabilities as MCP tools that any AI agent can call
to gate decisions through declarative policy rules and mint hybrid
Ed25519 + ML-DSA-65 cryptographic receipts (NIST FIPS 204).

No receipt. No trust.
"""

__version__ = "0.1.0"

from .server import main, mcp

__all__ = ["main", "mcp", "__version__"]
