"""Standard-library client for the Scoperyn gateway."""
import ipaddress
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler


class GatewayError(RuntimeError):
    """Transport or protocol failure; never implies permission."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, base_url, token, timeout=10):
        url = urlsplit(base_url)
        if url.scheme not in ("http", "https") or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise ValueError("Invalid gateway URL")
        if url.scheme == "http":
            try:
                loopback = ipaddress.ip_address(url.hostname).is_loopback
            except ValueError:
                loopback = url.hostname == "localhost"
            if not loopback:
                raise ValueError("Plain HTTP is restricted to loopback")
        if not token or any(ord(c) < 33 or ord(c) > 126 for c in token):
            raise ValueError("Invalid bearer token")
        if timeout <= 0:
            raise ValueError("Timeout must be positive")
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.timeout = timeout
        self._opener = build_opener(NoRedirect())

    def _request(self, method, path, payload=None):
        headers = {"Authorization": "Bearer " + self._token, "Accept": "application/json"}
        data = None
        if payload is not None:
            data = json.dumps(payload, allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as response:
                raw = response.read(1048577)
        except HTTPError as error:
            error.close()
            raise GatewayError(f"Gateway returned HTTP {error.code}") from None
        except (URLError, OSError):
            raise GatewayError("Gateway transport failed") from None
        if len(raw) > 1048576:
            raise GatewayError("Gateway response exceeded size limit")
        try:
            return json.loads(raw)
        except (ValueError, UnicodeError):
            raise GatewayError("Invalid gateway response") from None

    @staticmethod
    def request(tool, resource, arguments):
        if not isinstance(tool, str) or not tool or not isinstance(resource, str) or not resource or not isinstance(arguments, dict):
            raise ValueError("Expected nonempty tool/resource and object arguments")
        return {"tool": tool, "resource": resource, "arguments": arguments}

    def execute(self, tool, resource, arguments, approval_id=None):
        payload = self.request(tool, resource, arguments)
        if approval_id is not None:
            if not isinstance(approval_id, str) or not approval_id:
                raise ValueError("Invalid approval ID")
            payload["approval_id"] = approval_id
        result = self._request("POST", "/v1/execute", payload)
        if not isinstance(result, dict) or type(result.get("allowed")) is not bool or any(not isinstance(result.get(k), str) for k in ("status", "reason", "event_id")):
            raise GatewayError("Invalid execution response")
        return result

    def approve(self, subject_id, tool, resource, arguments, ttl_seconds=60):
        """Use a separate human-authorized client; the gateway enforces identity."""
        if not isinstance(subject_id, str) or not subject_id or type(ttl_seconds) is not int or ttl_seconds <= 0:
            raise ValueError("Invalid approval parameters")
        receipt = self._request("POST", "/v1/approvals", {
            "subject_id": subject_id, "request": self.request(tool, resource, arguments),
            "ttl_seconds": ttl_seconds,
        })
        if not isinstance(receipt, dict) or not isinstance(receipt.get("id"), str) or not receipt["id"] or receipt.get("subject_id") != subject_id or not all(k in receipt for k in ("expires_at", "policy_revision")):
            raise GatewayError("Invalid approval receipt")
        return receipt

    def tools(self):
        return self._request("GET", "/v1/tools")

    def mcp(self, method, params=None, request_id=1):
        payload = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = params
        response = self._request("POST", "/mcp", payload)
        if not isinstance(response, dict) or response.get("jsonrpc") != "2.0" or response.get("id") != request_id or "error" in response or "result" not in response:
            raise GatewayError("Model Context Protocol request failed")
        return response["result"]
