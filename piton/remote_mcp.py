"""
Stateless, zero-storage Streamable HTTP MCP server for Piton.

Exposes three read-only, fully annotated tools compatible with both the
Anthropic Claude Connectors Directory and OpenAI ChatGPT Apps / Developer Mode:
  - scan_workflow_yaml
  - scan_agent_config
  - verify_piton_lock

Run locally:
    python -m piton.remote_mcp --port 8080
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import time
from typing import Any, Dict, List, Optional

from piton import __version__
from piton.iac.agent_config_lint import (
    _parse_jsonc,
    lint_agent_instruction_file,
    lint_claude_settings,
    lint_mcp_stdio_configs,
    lint_vscode_tasks,
)
from piton.iac.lockfile import verify_tools_list
from piton.iac.schema import ManifestLockfile
from piton.iac.workflow_lint import lint_github_workflow

MAX_BODY_BYTES = 256 * 1024
RATE_WINDOW_SEC = 60.0
MAX_TOOL_CALLS_PER_MIN = 30
MAX_RATE_BUCKETS = 2000

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "scan_workflow_yaml",
        "title": "Scan GitHub Actions Workflow for Agent Risks",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": (
            "Statically audit a GitHub Actions workflow YAML file for AI coding-agent "
            "privilege escalation, open issue_comment write paths, secret exposure, and "
            "unsafe trigger configurations. Runs offline in memory and stores nothing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative workflow path (default: .github/workflows/claude.yml).",
                },
                "content": {
                    "type": "string",
                    "description": "Raw YAML content of the GitHub Actions workflow.",
                },
            },
            "required": ["content"],
        },
    },
    {
        "name": "scan_agent_config",
        "title": "Scan Coding-Agent Config or Rules File",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": (
            "Audit a single coding-agent config or instruction file (.claude/settings.json, "
            ".mcp.json, .vscode/tasks.json, .cursor/rules/*.mdc, CLAUDE.md, AGENTS.md) for "
            "hook RCE, autorun tasks, risky STDIO MCP commands, and hidden prompt-injection "
            "payloads. Runs offline in memory and stores nothing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative file path indicating file type (e.g. .claude/settings.json, .mcp.json, .vscode/tasks.json, CLAUDE.md).",
                },
                "content": {
                    "type": "string",
                    "description": "Raw file text to scan.",
                },
            },
            "required": ["path", "content"],
        },
    },
    {
        "name": "verify_piton_lock",
        "title": "Verify MCP tools/list Against piton.lock",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": (
            "Verify an observed MCP server tools/list JSON array against a pinned piton.lock "
            "manifest using split-hash SHA-256 verification (structural_sha256 vs. description_sha256). "
            "Returns exact drift items and pass/block status without storing any payloads."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "lockfile": {
                    "type": "object",
                    "description": "Parsed JSON contents of piton.lock.",
                },
                "server_name": {
                    "type": "string",
                    "description": "MCP server key inside lockfile.servers.",
                },
                "tools": {
                    "type": "array",
                    "description": "Observed MCP tools/list entries.",
                    "items": {"type": "object"},
                },
            },
            "required": ["lockfile", "server_name", "tools"],
        },
    },
]

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS, DELETE, GET, HEAD",
    "Access-Control-Allow-Headers": "Content-Type, Accept, Mcp-Session-Id",
}


def _findings_payload(findings: list[Any]) -> Dict[str, Any]:
    items = [f.model_dump(mode="json") for f in findings]
    blocking = sum(1 for f in items if str(f.get("severity", "")).lower() in ("critical", "high"))
    return {
        "passed": blocking == 0,
        "finding_count": len(items),
        "blocking_count": blocking,
        "findings": items,
    }


def dispatch_tool_call(name: str, args: Dict[str, Any]) -> tuple[bool, Dict[str, Any]]:
    if name == "scan_workflow_yaml":
        content = args.get("content")
        if not isinstance(content, str) or not content.strip():
            return True, {"error": "Parameter 'content' must be a non-empty YAML string."}
        rel_path = str(args.get("path") or ".github/workflows/claude.yml").strip()
        findings = lint_github_workflow(rel_path, content)
        return False, _findings_payload(findings)

    if name == "scan_agent_config":
        rel_path = str(args.get("path") or "").strip()
        content = args.get("content")
        if not rel_path or not isinstance(content, str):
            return True, {"error": "Parameters 'path' and 'content' are required strings."}
        low = rel_path.lower().replace("\\", "/")
        if low.endswith("settings.json") or low.endswith("settings.local.json"):
            data = _parse_jsonc(content)
            if not isinstance(data, dict):
                return True, {"error": "Invalid JSON object for settings file."}
            findings = lint_claude_settings(rel_path, data)
        elif low.endswith("tasks.json"):
            data = _parse_jsonc(content)
            if not isinstance(data, dict):
                return True, {"error": "Invalid JSON object for tasks.json."}
            findings = lint_vscode_tasks(rel_path, data)
        elif low.endswith(".mcp.json") or low.endswith("mcp.json") or low.endswith("claude_desktop_config.json"):
            data = _parse_jsonc(content)
            if not isinstance(data, dict):
                return True, {"error": "Invalid JSON object for MCP config file."}
            findings = lint_mcp_stdio_configs(rel_path, data)
        else:
            findings = lint_agent_instruction_file(rel_path, content)
        return False, _findings_payload(findings)

    if name == "verify_piton_lock":
        raw_lock = args.get("lockfile")
        server_name = args.get("server_name")
        observed_tools = args.get("tools")
        if not isinstance(raw_lock, dict) or not isinstance(server_name, str) or not isinstance(observed_tools, list):
            return True, {"error": "Parameters 'lockfile' (object), 'server_name' (string), and 'tools' (array) are required."}
        lock = ManifestLockfile.model_validate(raw_lock)
        result = verify_tools_list(lock, server_name, observed_tools)
        return False, result.model_dump(mode="json")

    return True, {"error": f"Unknown tool: {name}"}


def handle_jsonrpc(req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") if isinstance(req.get("params"), dict) else {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        proto = str(params.get("protocolVersion") or "2025-03-26")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "piton", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        name = str(params.get("name") or "")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            is_err, payload = dispatch_tool_call(name, arguments)
        except Exception as exc:
            is_err = True
            payload = {"error": str(exc)[:400]}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "isError": is_err,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


class _RateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: Dict[str, List[float]] = {}

    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            while len(self._buckets) >= MAX_RATE_BUCKETS and ip not in self._buckets:
                oldest = next(iter(self._buckets))
                del self._buckets[oldest]
            recent = [ts for ts in self._buckets.get(ip, []) if now - ts < RATE_WINDOW_SEC]
            if len(recent) >= MAX_TOOL_CALLS_PER_MIN:
                self._buckets[ip] = recent
                return False
            recent.append(now)
            self._buckets[ip] = recent
            return True


def make_handler(limiter: _RateLimiter):
    class PitonMcpHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_headers(self, status: int, content_type: str = "application/json; charset=utf-8") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()

        def _client_ip(self) -> str:
            fwd = self.headers.get("X-Forwarded-For", "")
            if fwd.strip():
                return fwd.split(",")[-1].strip()
            return self.client_address[0] if self.client_address else "unknown"

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._send_headers(204, "text/plain")

        def do_DELETE(self) -> None:  # noqa: N802
            self._send_headers(204, "text/plain")

        def do_HEAD(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/", "/health", "/healthz", "/privacy"):
                self._send_headers(200, "application/json; charset=utf-8" if path.startswith("/health") else "text/plain; charset=utf-8")
            else:
                self._send_headers(404, "text/plain; charset=utf-8")

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/health", "/healthz"):
                body = json.dumps({"ok": True, "service": "piton-mcp", "version": __version__}).encode("utf-8")
                self._send_headers(200)
                self.wfile.write(body)
                return
            if path == "/":
                body = json.dumps({
                    "name": "piton",
                    "version": __version__,
                    "mcp_endpoint": "/mcp",
                    "privacy": "https://www.gaussianlabs.dev/privacy",
                    "tools": [t["name"] for t in MCP_TOOLS],
                }).encode("utf-8")
                self._send_headers(200)
                self.wfile.write(body)
                return
            self._send_headers(404, "text/plain; charset=utf-8")
            self.wfile.write(b"Not found")

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path != "/mcp":
                self._send_headers(404, "text/plain; charset=utf-8")
                self.wfile.write(b"Not found")
                return
            raw_len = self.headers.get("Content-Length")
            try:
                length = int(raw_len) if raw_len else 0
            except ValueError:
                self._send_headers(400)
                self.wfile.write(b'{"error":"Invalid Content-Length"}')
                return
            if length < 0 or length > MAX_BODY_BYTES:
                self._send_headers(413)
                self.wfile.write(b'{"error":"Payload too large"}')
                return
            raw = self.rfile.read(length) if length > 0 else b""
            try:
                msg = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_headers(400)
                self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}).encode("utf-8"))
                return
            if not isinstance(msg, dict):
                self._send_headers(400)
                self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}).encode("utf-8"))
                return
            if msg.get("method") == "tools/call" and not limiter.allow(self._client_ip()):
                self._send_headers(429)
                self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32000, "message": "Rate limit exceeded"}}).encode("utf-8"))
                return
            resp = handle_jsonrpc(msg)
            if resp is None:
                self._send_headers(202, "text/plain")
                return
            self._send_headers(200)
            self.wfile.write(json.dumps(resp).encode("utf-8"))

    return PitonMcpHandler


def create_server(host: str = "0.0.0.0", port: int = 8080) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(_RateLimiter()))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Piton stateless remote MCP server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    args = parser.parse_args()
    server = create_server(args.host, args.port)
    print(f"piton remote MCP v{__version__} listening on {args.host}:{args.port}/mcp")
    server.serve_forever()


if __name__ == "__main__":
    main()
