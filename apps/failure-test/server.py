from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(500)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status":"unhealthy","version":"bad"}')

server = HTTPServer(("0.0.0.0", 8000), Handler)
server.serve_forever()
