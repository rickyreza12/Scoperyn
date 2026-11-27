import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from scoperyn_client import Client, GatewayError


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"null")
        self.server.seen.append((self.path, self.headers.get("Authorization"), body))
        if self.path == "/v1/execute":
            value = {"allowed": False, "status": "denied", "reason": "policy", "event_id": "test"}
        elif self.path == "/v1/approvals":
            value = {"id": "receipt", "subject_id": body["subject_id"], "expires_at": 100, "policy_revision": 1}
        elif self.path == "/v1/tools":
            value = []
        else:
            value = {"jsonrpc": "2.0", "id": body["id"], "result": {}}
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(value).encode())


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.seen = []
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.client = Client(self.base, "agent")

    def tearDown(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def test_execution_denial(self):
        response = self.client.execute("read", "demo", {}, "receipt")
        self.assertIs(response["allowed"], False)
        self.assertEqual(self.server.seen[-1], ("/v1/execute", "Bearer agent", {
            "tool": "read", "resource": "demo", "arguments": {}, "approval_id": "receipt"
        }))

    def test_approval(self):
        receipt = Client(self.base, "human").approve("agent-1", "read", "demo", {}, 30)
        self.assertEqual(receipt["id"], "receipt")
        self.assertEqual(self.server.seen[-1], ("/v1/approvals", "Bearer human", {
            "subject_id": "agent-1", "request": {"tool": "read", "resource": "demo", "arguments": {}}, "ttl_seconds": 30
        }))

    def test_discovery(self):
        self.assertEqual(self.client.tools(), [])
        self.assertEqual(self.client.mcp("tools/list"), {})

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            Client("http://example.com", "agent")
        with self.assertRaises(ValueError):
            self.client.execute("read", "demo", [])
        with self.assertRaises(ValueError):
            self.client.approve("agent", "read", "demo", {}, True)
        self.assertEqual(self.server.seen, [])


if __name__ == "__main__":
    unittest.main()
