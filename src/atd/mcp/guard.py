"""Read-only enforcement + argument validation for the MCP tool layer (ATD-H-011).

The triage agent may pass values that originated in attacker-controlled logs
(an IP, a hostname, a CVE id) straight into an MCP tool call. Two risks follow:
a tool that quietly has side effects, and an argument that abuses a downstream
system (SSRF-ish lookups, path traversal into a provider, query injection,
resource exhaustion). This module removes both by construction:

  * DENY-BY-DEFAULT ACCESS — a tool can only be registered/called if it is
    declared READ_ONLY. The registry refuses anything else, so "read-only" is a
    framework-enforced property, not a convention a future edit can break.
  * TYPED ARGUMENT VALIDATION — every parameter is validated before the provider
    is touched; unknown parameters are rejected; results are size-capped. Invalid
    arguments are denied and audit-logged as possible tool-call abuse.

It is pure stdlib so it is testable without the optional `mcp` package; the
FastMCP server in `server.py` is a thin adapter over this registry.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class AccessMode(str, Enum):
    READ_ONLY = "read_only"
    # WRITE/EXECUTE exist only so that a mis-declared tool is refused *loudly* at
    # registration rather than silently accepted. The registry never permits
    # anything but READ_ONLY — this layer is defensive and holds no write path.
    WRITE = "write"
    EXECUTE = "execute"


class ArgError(ValueError):
    """Raised when an argument fails validation (denied at the boundary)."""


# ---- argument validators ----------------------------------------------------

def v_ip(value: Any) -> str:
    """Accept only a syntactically valid IP address. Rejects URLs, shell
    metacharacters, and anything that could be an SSRF/command payload. The
    error message never echoes the input (it could be a hostile payload)."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise ArgError("invalid ip")


def v_host(value: Any) -> str:
    s = str(value).strip()
    if not s or len(s) > 253 or ".." in s or "/" in s or "\\" in s:
        raise ArgError("invalid host")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", s):
        raise ArgError("invalid host characters")
    return s


def v_cve(value: Any) -> str:
    s = str(value).strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", s):
        raise ArgError("invalid CVE id")
    return s


def v_identity(value: Any) -> str:
    s = str(value).strip()
    if not s or len(s) > 256 or not re.fullmatch(r"[A-Za-z0-9._@+\-]+", s):
        raise ArgError("invalid identity")
    return s


def v_limit(max_limit: int) -> Callable[[Any], int]:
    def _f(value: Any) -> int:
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise ArgError("limit must be an integer")
        if n < 1 or n > max_limit:
            raise ArgError(f"limit out of range 1..{max_limit}")
        return n
    return _f


# ---- specs + registry -------------------------------------------------------

@dataclass
class ParamSpec:
    name: str
    validator: Callable[[Any], Any]
    required: bool = True


@dataclass
class ToolSpec:
    name: str
    params: List[ParamSpec]
    handler: Callable[..., Any]
    mode: AccessMode = AccessMode.READ_ONLY
    max_results: int = 200
    max_bytes: int = 256 * 1024


class ReadOnlyToolRegistry:
    def __init__(self, audit: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.tools: Dict[str, ToolSpec] = {}
        self.audit = audit or (lambda ev: None)

    def tool(self, name: str, params: List[ParamSpec],
             mode: AccessMode = AccessMode.READ_ONLY, max_results: int = 200):
        if mode is not AccessMode.READ_ONLY:
            # Enforced at registration: non-read-only tools cannot exist here.
            raise PermissionError(f"refusing to register non-read-only tool '{name}'")

        def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.tools[name] = ToolSpec(name, params, fn, mode, max_results)
            return fn
        return deco

    def describe(self) -> List[Dict[str, Any]]:
        return [
            {"name": t.name, "mode": t.mode.value, "params": [p.name for p in t.params]}
            for t in self.tools.values()
        ]

    def call(self, name: str, args: Optional[Dict[str, Any]] = None) -> Any:
        args = args or {}
        spec = self.tools.get(name)
        if spec is None:
            self._deny(name, args, "unknown tool")
            raise ArgError(f"unknown tool '{name}'")
        if spec.mode is not AccessMode.READ_ONLY:         # defense in depth
            self._deny(name, args, "non-read-only")
            raise PermissionError(f"tool '{name}' is not read-only")

        allowed = {p.name for p in spec.params}
        extra = set(args) - allowed
        if extra:
            self._deny(name, args, f"unexpected args {sorted(extra)}")
            raise ArgError(f"unexpected arguments: {sorted(extra)}")

        clean: Dict[str, Any] = {}
        for p in spec.params:
            if args.get(p.name) is None:
                if p.required:
                    self._deny(name, args, f"missing {p.name}")
                    raise ArgError(f"missing required argument '{p.name}'")
                continue
            try:
                clean[p.name] = p.validator(args[p.name])
            except ValueError as exc:
                # Generic, value-free reason in the audit log; validators are
                # written not to echo the raw input in their messages either.
                self._deny(name, args, f"{p.name}: invalid")
                raise ArgError(f"argument '{p.name}' rejected: {exc}")

        result = spec.handler(**clean)
        result = self._cap(result, spec)
        self.audit({"tool": name, "decision": "allowed", "args": clean})
        return result

    # -- helpers ------------------------------------------------------------

    def _cap(self, result: Any, spec: ToolSpec) -> Any:
        if isinstance(result, list) and len(result) > spec.max_results:
            result = result[:spec.max_results]
        try:
            if len(json.dumps(result, default=str).encode("utf-8")) > spec.max_bytes:
                return {"error": "result exceeded size cap", "max_bytes": spec.max_bytes}
        except (TypeError, ValueError):
            return {"error": "result not serialisable"}
        return result

    def _deny(self, name: str, args: Dict[str, Any], reason: str) -> None:
        # Never echo raw arg values into the audit log (they may be hostile).
        self.audit({"tool": name, "decision": "denied", "reason": reason,
                    "arg_keys": sorted(args.keys())})
