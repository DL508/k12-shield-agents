"""Self-hosted MCP server exposing *read-only, defensive* tools (ATD-H-011).

Every tool is registered through `ReadOnlyToolRegistry`, which enforces
read-only access and validates each argument before the provider is touched, so
attacker-controlled values from logs cannot abuse a lookup. Replace the stub
providers with real read-only connectors to your SIEM, CMDB, IdP and scanner.
Providers MUST parameterise their queries (never string-concat a validated arg
into a raw query) — validation shrinks the attack surface, it is not a licence
to interpolate.

Run:  python -m atd.mcp.server         (requires: pip install "mcp[cli]")
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from .guard import (
    ParamSpec, ReadOnlyToolRegistry,
    v_ip, v_host, v_cve, v_identity, v_limit,
)


class DataProviders:
    """Swap these for calls to your real systems. All strictly read-only."""

    def recent_events_for_ip(self, ip: str, limit: int = 50) -> List[Dict[str, Any]]:
        return []

    def asset_info(self, host: str) -> Dict[str, Any]:
        return {"host": host, "owner": None, "exposure": "unknown", "criticality": "unknown"}

    def cve_severity(self, cve_id: str) -> Dict[str, Any]:
        return {"cve": cve_id, "cvss": None, "known_exploited": None}

    def mfa_coverage(self, identity: str) -> Dict[str, Any]:
        return {"identity": identity, "mfa_enabled": None, "methods": []}

    def patch_status(self, host: str, service: str) -> Dict[str, Any]:
        return {"host": host, "service": service, "patched": None, "last_patch": None}

    def asset_context(self, host: str) -> Dict[str, Any]:
        """Entry-vector context for a host (ATD-H-002). Fields are Optional so
        'unknown' never reads as 'safe'. Replace with a CMDB/ASM/IdP join."""
        return {
            "host": host,
            "internet_facing": None,
            "criticality": "unknown",
            "unpatched_known_exploited_cve": None,
            "mfa_gap": None,
        }


def build_registry(providers: Optional[DataProviders] = None,
                   audit: Optional[Callable[[Dict[str, Any]], None]] = None) -> ReadOnlyToolRegistry:
    """Build the validated, read-only tool registry (no `mcp` dependency)."""
    p = providers or DataProviders()
    reg = ReadOnlyToolRegistry(audit=audit)

    @reg.tool("get_recent_events_for_ip",
              [ParamSpec("ip", v_ip), ParamSpec("limit", v_limit(500), required=False)],
              max_results=500)
    def _events(ip: str, limit: int = 50):
        return p.recent_events_for_ip(ip, limit)

    @reg.tool("get_asset_info", [ParamSpec("host", v_host)])
    def _asset(host: str):
        return p.asset_info(host)

    @reg.tool("lookup_cve_severity", [ParamSpec("cve_id", v_cve)])
    def _cve(cve_id: str):
        return p.cve_severity(cve_id)

    @reg.tool("check_mfa_coverage", [ParamSpec("identity", v_identity)])
    def _mfa(identity: str):
        return p.mfa_coverage(identity)

    @reg.tool("check_patch_status", [ParamSpec("host", v_host), ParamSpec("service", v_host)])
    def _patch(host: str, service: str):
        return p.patch_status(host, service)

    @reg.tool("get_asset_context", [ParamSpec("host", v_host)])
    def _ctx(host: str):
        return p.asset_context(host)

    return reg


def build_server(registry: Optional[ReadOnlyToolRegistry] = None):
    """FastMCP adapter over the guarded registry. Imported lazily so the package
    works without the optional `mcp` dependency installed."""
    from mcp.server.fastmcp import FastMCP

    reg = registry or build_registry()
    mcp = FastMCP("atd-defensive-tools")

    @mcp.tool()
    def get_recent_events_for_ip(ip: str, limit: int = 50) -> List[Dict[str, Any]]:
        """Recent normalized security events from a source IP (read-only)."""
        return reg.call("get_recent_events_for_ip", {"ip": ip, "limit": limit})

    @mcp.tool()
    def get_asset_info(host: str) -> Dict[str, Any]:
        """Inventory/ownership/criticality/exposure for a host (read-only)."""
        return reg.call("get_asset_info", {"host": host})

    @mcp.tool()
    def lookup_cve_severity(cve_id: str) -> Dict[str, Any]:
        """CVSS and known-exploited status for a CVE (read-only)."""
        return reg.call("lookup_cve_severity", {"cve_id": cve_id})

    @mcp.tool()
    def check_mfa_coverage(identity: str) -> Dict[str, Any]:
        """Whether an identity is protected by MFA/passkeys (read-only)."""
        return reg.call("check_mfa_coverage", {"identity": identity})

    @mcp.tool()
    def check_patch_status(host: str, service: str) -> Dict[str, Any]:
        """Patch status of a service on a host (read-only)."""
        return reg.call("check_patch_status", {"host": host, "service": service})

    return mcp


if __name__ == "__main__":
    build_server().run()
