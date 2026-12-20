"""Yerel demo API'si. Yanıtlar başlangıçta analiz edilen dosyalardan gelir."""
import argparse
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .analysis import ROOT, analyze


class Handler(BaseHTTPRequestHandler):
    def __init__(self, *args, results, **kwargs):
        self.results = results
        super().__init__(*args, **kwargs)

    def do_GET(self):
        try:
            url = urlsplit(self.path)
        except ValueError:
            self.respond(400, {"error": "Geçersiz istek adresi."})
            return
        key = url.path.removeprefix("/api/")
        if url.path == "/api/alerts":
            self.respond_to_alerts(url.query)
        elif url.path.startswith("/api/") and key in self.results:
            self.respond(200, self.results[key])
        else:
            self.respond(404, {"error": "Endpoint bulunamadı."})

    def respond_to_alerts(self, query):
        alerts = self.results["alerts"]
        levels = parse_qs(query, keep_blank_values=True).get("severity")
        if levels is not None:
            if len(levels) != 1 or levels[0] not in {"low", "medium", "high"}:
                self.respond(400, {"error": "severity tek bir low, medium veya high değeri olmalıdır."})
                return
            alerts = [alert for alert in alerts if alert["severity"] == levels[0]]
        self.respond(200, alerts)

    def respond(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def create_server(data_dir, port=8080):
    handler = partial(Handler, results=analyze(data_dir))
    return ThreadingHTTPServer(("127.0.0.1", port), handler)


def main():
    parser = argparse.ArgumentParser(description="Mini SIEM yerel API")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--data-dir", type=Path, default=ROOT / "data")
    args = parser.parse_args()
    try:
        server = create_server(args.data_dir, args.port)
    except (OSError, ValueError, OverflowError):
        parser.exit(1, "API başlatılamadı. Veri dosyalarını ve portu kontrol edin.\n")
    with server:
        print(f"Mini SIEM API http://127.0.0.1:{server.server_port}/api/stats", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
