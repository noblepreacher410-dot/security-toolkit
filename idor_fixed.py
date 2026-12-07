import http.server
import socketserver
import ssl
import os

class ReusableHTTPServer(socketserver.TCPServer):
    allow_reuse_address = True

def run_fixed_server(port=8443):
    cert_path = os.path.expanduser("~/cert.pem")
    key_path = os.path.expanduser("~/key.pem")

    server_address = ('127.0.0.1', port)

    class PatchedHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            # Session check: Simulated logged-in user session
            SESSION_USER_ID = "101"

            html = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Security Lab: DEFENSE IMPLEMENTED</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; padding: 20px; margin: 0; }
    .card { background: #1e293b; border-radius: 10px; padding: 20px; max-width: 480px; margin: auto; border: 1px solid #334155; }
    h2 { color: #10b981; margin-top: 0; font-size: 1.2rem; }
    .badge { background: #059669; color: white; padding: 3px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: bold; }
    .nav { margin: 15px 0; display: flex; gap: 8px; flex-wrap: wrap; }
    .nav a { color: #38bdf8; text-decoration: none; padding: 6px 12px; background: #0f172a; border-radius: 6px; border: 1px solid #334155; font-size: 0.85rem; }
    .box { background: #020617; border-radius: 8px; padding: 15px; margin-top: 15px; }
    code { background: #334155; color: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 0.8rem; }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">SECURE DEFENSE PATCHED</span>
    <h2>Authorization Control Active</h2>
    <p style="color:#94a3b8;font-size:0.85rem;">Authenticated Session: <b>User #101</b></p>

    <div class="nav">
      <a href="/profile?id=101">My Account (101)</a>
      <a href="/profile?id=102">Test ID 102</a>
      <a href="/profile?id=100">Test ID 100</a>
    </div>
"""
            accounts = {
                "100": {"name": "System Administrator", "role": "Superadmin", "email": "admin@local.corp", "secret": "API_KEY_SUPER_SECRET_9981"},
                "101": {"name": "Student User (You)", "role": "Junior Analyst", "email": "student@local.corp", "secret": "Session_Key_User_101"},
                "102": {"name": "Jordan Reed", "role": "Payroll Specialist", "email": "jordan.r@local.corp", "secret": "Salary_Audit_Record_Approved"}
            }

            requested_id = "101"
            if "?" in self.path and "id=" in self.path:
                try:
                    requested_id = self.path.split("id=")[1].split("&")[0]
                except Exception:
                    requested_id = "101"

            # SECURITY CHECK: Verify if requested data belongs to the logged-in session!
            if requested_id != SESSION_USER_ID:
                # ACCESS BLOCKED: User 101 cannot access other users
                html += f"""
    <div class="box" style="border-left: 4px solid #ef4444;">
      <h3 style="margin:0 0 8px 0; color: #f87171;">⛔ 403 FORBIDDEN: Access Denied</h3>
      <p style="margin:4px 0; font-size: 0.85rem; color: #cbd5e1;">Security Check Failed: User #101 is not authorized to view Record #{requested_id}.</p>
      <p style="margin:8px 0 0 0; font-size: 0.8rem; color: #94a3b8;"><b>Defense Log:</b> The server refused to trust the URL parameter. The request was blocked before touching the database.</p>
    </div>
"""
            else:
                acc = accounts[requested_id]
                html += f"""
    <div class="box" style="border-left: 4px solid #10b981;">
      <h3 style="margin:0 0 8px 0; color: #f8fafc; font-size: 1rem;">Profile Record #{requested_id}</h3>
      <p style="margin:4px 0;"><b>Name:</b> {acc['name']}</p>
      <p style="margin:4px 0;"><b>Role:</b> {acc['role']}</p>
      <p style="margin:4px 0;"><b>Email:</b> {acc['email']}</p>
      <p style="margin:4px 0; color: #10b981;"><b>Authorized Access:</b> <code>{acc['secret']}</code></p>
    </div>
"""

            html += "</div></body></html>"
            body = html.encode('utf-8')
            self.send_response(200 if requested_id == SESSION_USER_ID else 403)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            print(f"[SECURITY AUDIT] {self.client_address[0]} - {args[0]}")

    httpd = ReusableHTTPServer(server_address, PatchedHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    print("=" * 60)
    print(f"  PATCHED DEFENSE SERVER RUNNING: https://localhost:{port}")
    print("=" * 60)
    print("[*] Authorization checks enforced.")
    httpd.serve_forever()

if __name__ == "__main__":
    run_fixed_server()
