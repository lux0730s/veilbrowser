"""VeilBrowser MCP Server 單元與真實 stdio 子行程端對端測試。"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict

import pytest

from veilbrowser.config import VeilConfig
from veilbrowser.mcp import TOOL_DEFINITIONS, VeilMcpServer


@pytest.mark.asyncio
async def test_mcp_protocol_handshake_and_error_handling() -> None:
    server = VeilMcpServer(VeilConfig(), max_sessions=2, idle_timeout_sec=60.0)
    try:
        init_resp = await server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05"},
            }
        )
        assert init_resp is not None
        assert init_resp["result"]["serverInfo"]["name"] == "veilbrowser"
        assert init_resp["result"]["protocolVersion"] == "2024-11-05"

        # Notification 不應回傳任何物件
        notif = await server.handle_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        assert notif is None

        list_resp = await server.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        )
        assert list_resp is not None
        tools = list_resp["result"]["tools"]
        assert len(tools) == len(TOOL_DEFINITIONS) == 10
        names = {t["name"] for t in tools}
        assert {
            "veil_new_session",
            "veil_goto",
            "veil_click",
            "veil_fill",
            "veil_get_feedback",
            "veil_handoff_human",
            "veil_close_session",
        }.issubset(names)

        # 不存在的方法應回標準 JSON-RPC -32601
        bad_method = await server.handle_message(
            {"jsonrpc": "2.0", "id": 3, "method": "unknown/method"}
        )
        assert bad_method is not None
        assert bad_method["error"]["code"] == -32601

        # 不存在的會話應回 isError=True（不讓 Server 崩潰）
        bad_session = await server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "veil_observe",
                    "arguments": {"session_id": "sess_nonexistent"},
                },
            }
        )
        assert bad_session is not None
        assert bad_session["result"]["isError"] is True
    finally:
        await server.shutdown()


def _start_local_mcp_test_server() -> tuple[HTTPServer, str]:
    page_home = """<!DOCTYPE html>
<html lang="zh-TW">
<head><meta charset="utf-8"><title>MCP 互動驗收頁</title></head>
<body>
  <h1>MCP 測試站</h1>
  <a href="/next"><img src="data:image/gif;base64,R0lGODlhAQABAAAAACw=" width="10" height="10"></a>
  <input aria-label="搜尋框" id="kw" type="text" />
  <button type="button" onclick="setTimeout(() => { document.getElementById('out').textContent='結果：'+document.getElementById('kw').value; }, 80)">送出</button>
  <a href="/next">前往次頁</a>
  <div id="out">待輸入</div>
</body>
</html>""".encode("utf-8")

    page_next = """<!DOCTYPE html>
<html lang="zh-TW">
<head><meta charset="utf-8"><title>MCP 次頁</title></head>
<body><h1>歡迎來到次頁</h1><p>次頁內容載入完成</p></body>
</html>""".encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            body = page_next if self.path.startswith("/next") else page_home
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def test_mcp_stdio_subprocess_end_to_end() -> None:
    """模擬真實 AI Agent 透過 MCP stdio 管道完成開訪客、導覽、@e1 填表點擊、收反饋與銷毀。"""
    srv, base_url = _start_local_mcp_test_server()
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "veilbrowser.cli",
            "--backend",
            "firefox",
            "--proxy-mode",
            "direct",
            "mcp",
            "--max-sessions",
            "2",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        cwd=str(Path.cwd()),
    )

    def rpc(req: Dict[str, Any]) -> Dict[str, Any]:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(json.dumps(req, ensure_ascii=False) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        assert line, f"MCP Server 提前結束，stderr={proc.stderr.read() if proc.stderr else ''}"
        return json.loads(line)

    try:
        r_init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert r_init["result"]["serverInfo"]["name"] == "veilbrowser"

        r_new = rpc(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "veil_new_session",
                    "arguments": {"headless": True, "bandwidth_saver": True},
                },
            }
        )
        assert r_new["result"]["isError"] is False
        new_data = json.loads(r_new["result"]["content"][0]["text"])
        sid = new_data["session_id"]

        r_goto = rpc(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "veil_goto",
                    "arguments": {"session_id": sid, "url": base_url},
                },
            }
        )
        assert r_goto["result"]["isError"] is False
        goto_text = r_goto["result"]["content"][0]["text"]
        assert "(href=/next)" in goto_text
        assert "textbox" in goto_text
        assert "button" in goto_text

        textbox_ref = next(
            ln.strip().split("]")[0].lstrip("[")
            for ln in goto_text.splitlines()
            if "textbox" in ln
        )
        button_ref = next(
            ln.strip().split("]")[0].lstrip("[")
            for ln in goto_text.splitlines()
            if "button" in ln and "送出" in ln
        )
        next_link_ref = next(
            ln.strip().split("]")[0].lstrip("[")
            for ln in goto_text.splitlines()
            if "link" in ln and "前往次頁" in ln
        )

        r_fill = rpc(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "veil_fill",
                    "arguments": {"session_id": sid, "ref": textbox_ref, "text": "MCP實測成功"},
                },
            }
        )
        assert r_fill["result"]["isError"] is False

        r_click = rpc(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "veil_click",
                    "arguments": {"session_id": sid, "ref": button_ref},
                },
            }
        )
        assert r_click["result"]["isError"] is False

        # 驗證 wait_for_text 等待延遲出現的動態文字
        r_wait = rpc(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "veil_press_or_scroll",
                    "arguments": {
                        "session_id": sid,
                        "wait_for_text": "結果：MCP實測成功",
                        "timeout_ms": 5000,
                    },
                },
            }
        )
        assert r_wait["result"]["isError"] is False

        # 驗證 veil_click(observe_after=True) 點擊跳轉直接回傳新頁面快照
        r_jump = rpc(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "veil_click",
                    "arguments": {
                        "session_id": sid,
                        "ref": next_link_ref,
                        "observe_after": True,
                    },
                },
            }
        )
        assert r_jump["result"]["isError"] is False
        assert "歡迎來到次頁" in r_jump["result"]["content"][0]["text"]

        # 驗證 back=True 返回上一頁並自動回傳快照
        r_back = rpc(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "veil_press_or_scroll",
                    "arguments": {"session_id": sid, "back": True},
                },
            }
        )
        assert r_back["result"]["isError"] is False
        assert "MCP 測試站" in r_back["result"]["content"][0]["text"]

        r_fb = rpc(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "veil_get_feedback",
                    "arguments": {"session_id": sid, "note": "確認互動完成"},
                },
            }
        )
        fb_data = json.loads(r_fb["result"]["content"][0]["text"])
        assert fb_data["session_id"] == sid
        assert len(fb_data["manual_snapshots"]) == 1

        r_close = rpc(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "veil_close_session",
                    "arguments": {"session_id": sid},
                },
            }
        )
        close_data = json.loads(r_close["result"]["content"][0]["text"])
        assert close_data["found"] is True
        assert close_data["closed"] is True
        assert close_data["cleanup_failed"] is False
        assert close_data["context_close_failed"] is False
        assert close_data["active_remaining"] == 0
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=15)
        srv.shutdown()
        srv.server_close()

    assert proc.returncode == 0
