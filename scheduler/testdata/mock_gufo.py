"""The smallest possible stand-in for the model server: /health, /props and /v1/models.
The tests use the fuller mock (mock_server.py --gufo) instead when NEXUS_MOCK_SERVER names it.

It speaks just enough HTTP/1.1 over socketserver (one request per connection, then close):
http.server pulls in email, http.client and shutil, whose import costs more than the rest of
this server at every start, and the tests start it at every restart of the model server."""
import argparse
import json
import socketserver

ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, required=True)
ap.add_argument("--slots", type=int, default=4)
ap.add_argument("--n-ctx", type=int, default=204800)
ap.add_argument("--gufo", action="store_true")
ap.add_argument("--model-id", default="example-model")
A = ap.parse_args()

REASONS = {200: "OK", 400: "Bad Request", 404: "Not Found", 501: "Not Implemented"}


class H(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline(65537).decode("latin-1").split()
        while True:  # the headers: none of them matter here
            h = self.rfile.readline(65537)
            if not h or h in (b"\r\n", b"\n"):
                break
        if len(line) < 2:
            return self.reply(400, {"error": "bad request"})
        if line[0] != "GET":
            return self.reply(501, {"error": "unsupported method"})
        p = line[1].split("?")[0]
        obj = {"/health": {"status": "ok"},
               "/props": {"total_slots": A.slots, "build_info": "mock-0",
                          "default_generation_settings": {"n_ctx": A.n_ctx}},
               "/v1/models": {"object": "list", "data": [{"id": A.model_id, "object": "model"}]}}.get(p)
        self.reply(200 if obj else 404, obj or {"error": "not found"})

    def reply(self, code, obj):
        raw = json.dumps(obj).encode()
        head = (f"HTTP/1.1 {code} {REASONS[code]}\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n")
        self.wfile.write(head.encode() + raw)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


Server(("localhost", A.port), H).serve_forever()
