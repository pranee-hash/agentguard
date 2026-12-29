from http.server import HTTPServer, SimpleHTTPRequestHandler
import json

class AgenticHandler(SimpleHTTPRequestHandler):
    def end_headers(self):
        # Allow any browser origin to read manifests & call endpoints
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def do_POST(self):
        if self.path == "/agent-rpc":
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or "{}")
            response = {
                "status": "ok",
                "tool": body.get("tool"),
                "result": f"Lab {body.get('args', {}).get('lab_code', 'UNKNOWN')}: 14/30 seats available."
            }
            payload = json.dumps(response).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_error(404)

if __name__ == "__main__":
    print("Serving peer-trusted on http://localhost:8002")
    HTTPServer(("localhost", 8002), AgenticHandler).serve_forever()