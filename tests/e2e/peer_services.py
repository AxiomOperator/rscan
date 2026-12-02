"""Services for the e2e lab's 10.99.0.10 peer.

  * TCP 22:   sends an SSH-style banner ("SSH-2.0-TestServer\\r\\n") and closes
  * TCP 8080: minimal HTTP server answering with a `Server: e2e-test` header

Run inside the peer's network namespace by tests/e2e/netns.sh.
"""

import http.server
import socket
import threading


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "e2e-test"
    sys_version = ""

    def do_GET(self):  # noqa: N802 (http.server naming)
        body = b"netscanner e2e peer\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def banner_server(port: int) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(64)
    while True:
        conn, _ = srv.accept()
        try:
            conn.sendall(b"SSH-2.0-TestServer\r\n")
        except OSError:
            pass
        finally:
            conn.close()


def main() -> None:
    threading.Thread(target=banner_server, args=(22,), daemon=True).start()
    http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()


if __name__ == "__main__":
    main()
