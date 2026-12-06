import json
import os
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, urlencode
from urllib.request import Request, urlopen

ENV_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "m3sb.env")
if os.path.isfile(ENV_PATH):
    with open(ENV_PATH, encoding="utf-8") as env_file:
        for line in env_file:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))

PORT = int(os.environ.get("M3SB_KEYAUTH_PORT", "8443"))
DB_PATH = os.environ.get("M3SB_DB_PATH", "/opt/m3sb/m3sb.db")
APP_NAME = os.environ.get("KEYAUTH_APP_NAME", "")
OWNER_ID = os.environ.get("KEYAUTH_OWNER_ID", "")
APP_SECRET = os.environ.get("KEYAUTH_APP_SECRET", "")
APP_VERSION = os.environ.get("KEYAUTH_APP_VERSION", "1.0")
TRUST_PROXY = os.environ.get("M3SB_TRUST_PROXY", "false").lower() == "true"
KEYAUTH_API = "https://keyauth.win/api/1.2/"


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS allowed_ips (
            ip TEXT PRIMARY KEY,
            expires_at INTEGER DEFAULT 0,
            key_used TEXT,
            status TEXT DEFAULT 'active',
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS license_keys (
            key_code TEXT PRIMARY KEY,
            duration_sec INTEGER DEFAULT 2592000,
            status TEXT DEFAULT 'unused',
            created_by TEXT DEFAULT 'keyauth',
            used_by_ip TEXT,
            used_at TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );
    """)
    conn.commit()
    conn.close()


def keyauth_post(payload):
    data = {k: str(v) for k, v in payload.items()}
    request = Request(
        KEYAUTH_API,
        data=urlencode(data).encode(),
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urlopen(request, timeout=15) as response:
        return json.loads(response.read().decode("utf-8"))


def keyauth_validate_license(key):
    init_payload = {
        "type": "init",
        "name": APP_NAME,
        "ownerid": OWNER_ID,
        "secret": APP_SECRET,
        "version": APP_VERSION,
    }
    initialized = keyauth_post(init_payload)
    if not initialized.get("success"):
        return False, initialized.get("message", "KeyAuth initialization failed"), None

    session_id = initialized.get("sessionid")
    if not session_id:
        return False, "KeyAuth did not return a session", None

    licensed = keyauth_post({
        "type": "license",
        "key": key,
        "sessionid": session_id,
        "name": APP_NAME,
        "ownerid": OWNER_ID,
    })
    if not licensed.get("success"):
        return False, licensed.get("message", "Invalid or expired license"), licensed

    expires_at = None
    info = licensed.get("info") or {}
    subscriptions = info.get("subscriptions") or []
    for subscription in subscriptions:
        if not isinstance(subscription, dict):
            continue
        candidate = subscription.get("expiry")
        try:
            candidate = int(candidate)
            if candidate > 0 and (expires_at is None or candidate < expires_at):
                expires_at = candidate
        except (TypeError, ValueError):
            pass
        timeleft = subscription.get("timeleft")
        try:
            candidate = int(time.time()) + int(timeleft)
            if candidate > 0 and (expires_at is None or candidate < expires_at):
                expires_at = candidate
        except (TypeError, ValueError):
            pass

    if expires_at is None:
        expires_at = int(time.time()) + 2592000
    return True, licensed.get("message", "License valid"), {"expires_at": expires_at}


PAGE = """<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>M3SB - Activación</title>
<style>
:root { color-scheme: dark; font-family: system-ui, sans-serif; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #090d18; }
.card { width: min(420px, calc(100% - 32px)); padding: 28px; border: 1px solid #27314b; border-radius: 16px; background: #111827; box-shadow: 0 18px 60px #0008; }
h1 { margin-top: 0; color: #67e8f9; font-size: 24px; }
label { display: block; margin-bottom: 8px; color: #cbd5e1; }
input { width: 100%; box-sizing: border-box; padding: 13px; border: 1px solid #334155; border-radius: 9px; background: #0b1220; color: white; }
button { width: 100%; margin-top: 16px; padding: 13px; border: 0; border-radius: 9px; background: #06b6d4; color: #06202a; font-weight: 800; cursor: pointer; }
#message { margin-top: 16px; min-height: 24px; color: #fbbf24; }
</style>
</head>
<body>
<main class="card">
<h1>M3SB IOS - Activación</h1>
<label for="license">Licencia de KeyAuth</label>
<input id="license" autocomplete="off" placeholder="Introduce tu licencia">
<button id="activate">Activar mi IP</button>
<div id="message"></div>
</main>
<script>
activate.onclick = async () => {
  const license = document.getElementById('license').value.trim();
  const message = document.getElementById('message');
  message.textContent = 'Validando...';
  if (!license) { message.textContent = 'Introduce una licencia.'; return; }
  try {
    const response = await fetch('/api/v1/activate', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({license})
    });
    const data = await response.json();
    message.textContent = data.message || data.error || 'Respuesta desconocida';
  } catch (_) {
    message.textContent = 'No se pudo conectar con el servidor.';
  }
};
</script>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, data):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return

    def client_ip(self):
        forwarded = self.headers.get("X-Forwarded-For", "") if TRUST_PROXY else ""
        if forwarded:
            return forwarded.split(",", 1)[0].strip()
        return self.client_address[0]

    def do_GET(self):
        path = urlparse(self.path).path.rstrip("/")
        if path == "" or path == "/":
            body = PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        path = urlparse(self.path).path.rstrip("/")
        if path != "/api/v1/activate":
            self.send_json(404, {"error": "Not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            license_key = str(body.get("license", "")).strip()
        except Exception:
            self.send_json(400, {"error": "Solicitud inválida"})
            return

        if not license_key:
            self.send_json(400, {"error": "Falta la licencia"})
            return
        if not APP_NAME or not OWNER_ID or not APP_SECRET:
            self.send_json(500, {"error": "KeyAuth no está configurado en el servidor"})
            return

        try:
            valid, message, details = keyauth_validate_license(license_key)
        except Exception:
            self.send_json(502, {"error": "No se pudo validar con KeyAuth; intenta de nuevo"})
            return
        if not valid:
            self.send_json(401, {"error": message})
            return

        ip = self.client_ip()
        expires_at = int(details["expires_at"])
        duration = max(0, expires_at - int(time.time()))

        conn = get_db()
        existing = conn.execute(
            "SELECT status, used_by_ip FROM license_keys WHERE key_code = ?",
            (license_key,),
        ).fetchone()
        if existing and existing["status"] == "used" and existing["used_by_ip"] != ip:
            conn.close()
            self.send_json(409, {"error": "Esta licencia ya está vinculada a otra IP"})
            return
        conn.execute(
            "INSERT OR REPLACE INTO allowed_ips (ip, expires_at, key_used, status) VALUES (?, ?, ?, 'active')",
            (ip, expires_at, license_key),
        )
        conn.execute(
            "INSERT OR REPLACE INTO license_keys (key_code, duration_sec, status, created_by, used_by_ip, used_at) VALUES (?, ?, 'used', 'keyauth', ?, datetime('now'))",
            (license_key, duration, ip),
        )
        conn.commit()
        conn.close()

        self.send_json(200, {
            "status": "activated",
            "ip": ip,
            "expires_at": expires_at,
            "message": "Licencia validada y IP activada",
        })


def main():
    if not APP_NAME or not OWNER_ID or not APP_SECRET:
        print("ERROR: Configure KEYAUTH_APP_NAME, KEYAUTH_OWNER_ID and KEYAUTH_APP_SECRET")
        return
    init_db()
    server = HTTPServer(("0.0.0.0", PORT), Handler)
    print("[M3SB KeyAuth] Listening on port", PORT)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
