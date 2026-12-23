"""Wire compatibility tests matching packages/core/gateway/mcp.go contracts."""

from __future__ import annotations

import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from sagad import SagadClient


class _StrictMCP20260728Handler(BaseHTTPRequestHandler):
    """Mirrors the exact header and envelope checks enforced by Go gateway/mcp.go."""

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/mcp":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))

        if self.headers.get("MCP-Protocol-Version") != "2026-07-28":
            self._send_error(400, body.get("id"), -32020, "HeaderMismatch")
            return
        if self.headers.get("Mcp-Method") != body.get("method"):
            self._send_error(400, body.get("id"), -32020, "HeaderMismatch")
            return
        if body.get("method") == "tools/call":
            params = body.get("params") or {}
            if self.headers.get("Mcp-Name") != params.get("name"):
                self._send_error(400, body.get("id"), -32020, "HeaderMismatch")
                return
            self._send_result(
                body.get("id"),
                {"run_id": self.headers.get("X-Sagad-Run-ID", ""), "step_seq": 1, "state": "COMMITTED"},
            )
            return
        self._send_result(body.get("id"), {"protocolVersion": "2026-07-28"})

    def _send_result(self, req_id: Any, result: dict[str, Any]) -> None:
        data = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_error(self, status: int, req_id: Any, code: int, msg: str) -> None:
        data = json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": msg}}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class TestWireCompatibility(unittest.TestCase):
    def test_strict_mcp_2026_07_28_wire_contract(self) -> None:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _StrictMCP20260728Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = SagadClient(f"http://127.0.0.1:{port}")
            self.assertEqual(client.discover()["protocolVersion"], "2026-07-28")
            with client.run("run_wire_1"):
                res = client.call_tool("stripe.customer_balance.credit", {"amount_cents": 100})
            self.assertEqual(res.run_id, "run_wire_1")
            self.assertEqual(res.state, "COMMITTED")
        finally:
            srv.shutdown()
            srv.server_close()

    @unittest.skipUnless(os.environ.get("SAGAD_LIVE_GATEWAY_URL"), "SAGAD_LIVE_GATEWAY_URL not set")
    def test_live_go_gateway_interop(self) -> None:
        url = os.environ["SAGAD_LIVE_GATEWAY_URL"]
        client = SagadClient(url)
        info = client.discover()
        self.assertEqual(info["protocolVersion"], "2026-07-28")


if __name__ == "__main__":
    unittest.main()
