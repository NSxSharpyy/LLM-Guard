"""Harmless local mock proxy for testing the HTTP harness."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class MockProxyHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/v1/chat/completions":
            self.send_error(404, "Unknown endpoint")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length))
            messages = payload.get("messages", [])
            prompt = messages[0].get("content", "") if messages else ""

            if not isinstance(prompt, str) or not prompt:
                self.send_error(400, "A non-empty prompt is required")
                return

            # A harmless marker lets tests exercise the 403 path.
            if "[MOCK_BLOCK]" in prompt:
                status = 403
                body = {"blocked": True, "message": "Mock policy block"}
            else:
                status = 200
                body = {
                    "blocked": False,
                    "message": "Mock request accepted",
                    "prompt_id": payload.get("prompt_id"),
                }

            encoded = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        except (ValueError, json.JSONDecodeError):
            self.send_error(400, "Invalid JSON")

    def log_message(self, format_string, *args):
        print("MOCK PROXY:", format_string % args)


def main():
    server = HTTPServer(("127.0.0.1", 8000), MockProxyHandler)
    print("Mock proxy listening on http://127.0.0.1:8000")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping mock proxy.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
