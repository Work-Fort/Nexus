"""The smallest possible stand-in for the model server: /health, /props and /v1/models.
The tests use the fuller mock (mock_server.py --gufo) instead when NEXUS_MOCK_SERVER names it."""
import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, required=True)
ap.add_argument("--slots", type=int, default=4)
ap.add_argument("--n-ctx", type=int, default=204800)
ap.add_argument("--gufo", action="store_true")
ap.add_argument("--model-id", default="example-model")
A = ap.parse_args()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        p = self.path.split("?")[0]
        obj = {"/health": {"status": "ok"},
               "/props": {"total_slots": A.slots, "build_info": "mock-0",
                          "default_generation_settings": {"n_ctx": A.n_ctx}},
               "/v1/models": {"object": "list", "data": [{"id": A.model_id, "object": "model"}]}}.get(p)
        raw = json.dumps(obj or {"error": "not found"}).encode()
        self.send_response(200 if obj else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


ThreadingHTTPServer(("localhost", A.port), H).serve_forever()
