# SPDX-License-Identifier: AGPL-3.0-only
"""Small stdio MCP surface for Site2CLI adapters."""
from __future__ import annotations

import json
import sys
from typing import Any, Callable

TOOLS: list[dict[str, Any]] = [
    {"name": "site_list", "description": "List available Site2CLI adapters", "inputSchema": {"type": "object", "properties": {"sites": {"type": "array", "items": {"type": "string"}}}}},
    {"name": "site_call", "description": "Call a read-only Site2CLI action", "inputSchema": {"type": "object", "required": ["site", "action"], "properties": {"site": {"type": "string"}, "action": {"type": "string"}, "args": {"type": "object"}, "pages": {"type": "integer", "minimum": 1}}}},
]


def site_list(sites: list[str] | None = None) -> list[dict[str, Any]]:
    from fmu.headlessify import list_adapters
    rows = list_adapters()
    wanted = {str(item) for item in (sites or [])}
    if not wanted:
        return rows
    return [row for row in rows if str(row.get("site")) in wanted or str(row.get("domain")) in wanted]


def site_call(site: str, action: str, args: dict[str, Any] | None = None, *, pages: int = 1) -> dict[str, Any]:
    from fmu.headlessify import run_site_action
    return run_site_action(site, action, args or {}, pages=pages)


def _result(request_id: Any, value: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": value}


def serve(read_line: Callable[[], str] = sys.stdin.readline, write_line: Callable[[str], Any] = sys.stdout.write, sites: list[str] | None = None) -> None:
    """Serve MCP JSON-RPC over stdin/stdout until EOF."""
    for raw in iter(read_line, ""):
        line = raw.strip()
        if not line:
            continue
        request = json.loads(line)
        method = str(request.get("method") or "")
        request_id = request.get("id")
        params = request.get("params") if isinstance(request.get("params"), dict) else {}
        if method == "initialize":
            value = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "fmu-site", "version": "1", "description": "Based on Faster Mac Use by lifan-builds (https://github.com/lifan-builds/faster-mac-use)"}}
        elif method in ("notifications/initialized", "initialized"):
            continue
        elif method == "tools/list":
            value = {"tools": TOOLS}
        elif method == "tools/call":
            name = str(params.get("name") or "")
            arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            if name == "site_list":
                payload = site_list(arguments.get("sites") or sites)
            elif name == "site_call":
                payload = site_call(str(arguments.get("site") or ""), str(arguments.get("action") or ""), arguments.get("args"), pages=int(arguments.get("pages") or 1))
            else:
                raise ValueError(f"Unknown site MCP tool: {name}")
            value = {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}], "structuredContent": payload}
        else:
            response = {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
            write_line(json.dumps(response, ensure_ascii=False) + "\n")
            continue
        write_line(json.dumps(_result(request_id, value), ensure_ascii=False) + "\n")
        if hasattr(sys.stdout, "flush"):
            sys.stdout.flush()
