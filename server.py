#!/usr/bin/env python3
"""
Dual HTTP + HTTPS Demo Server + Web Packet Monitor for ETML Open House (Isolated Lab Only).

WARNING: Intended exclusively for isolated educational demonstrations. Do NOT deploy in production.

- HTTP  on port 8080 (cleartext POST -> visible in Wireshark & /monitor)
- HTTPS on port 8443 (TLS encrypted POST -> shown as encrypted Application Data in /monitor)
- /monitor page on port 8080 (or 8443): Wireshark-style live web dashboard for the presenter.

Zero external dependencies: uses Python 3 standard library only.
Auto-generates a self-signed certificate (cert.pem / key.pem) via openssl if missing.
"""

import argparse
import html
import http.server
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CERT_FILE = BASE_DIR / "cert.pem"
KEY_FILE = BASE_DIR / "key.pem"

HTTP_PORT = 8080
HTTPS_PORT = 8443
MAX_BODY_BYTES = 8192
PUBLIC_MONITOR = False
HTTPS_ENABLED = False
LAN_IP = "127.0.0.1"

# In-memory packet log for the /monitor web UI (thread-safe)
PACKET_COND = threading.Condition()
PACKET_LOG = []
PACKET_COUNTER = 0
EVENT_VERSION = 0
STATS = {"http": 0, "https": 0}


def get_local_ip() -> str:
    """Detect the primary LAN IPv4 address without sending network traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(1.0)
        sock.connect(("192.0.2.1", 80))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()
    return "127.0.0.1"


def format_hex_dump(data: bytes) -> str:
    """Format bytes into a Wireshark-style hex + ASCII dump."""
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}   {hex_part:<47}   {ascii_part}")
    return "\n".join(lines)


def _sanitize_header(value: str, fallback: str) -> str:
    cleaned = (value or fallback).replace("\r", "").replace("\n", "").strip()
    return cleaned[:200] if cleaned else fallback


def record_packet(
    src_ip: str,
    is_https: bool,
    raw_body: str,
    username: str,
    password: str,
    host_header: str = "",
    user_agent: str = "",
) -> None:
    """Store a captured HTTP or HTTPS login event for the web monitor."""
    global PACKET_COUNTER, EVENT_VERSION
    with PACKET_COND:
        PACKET_COUNTER += 1
        EVENT_VERSION += 1
        timestamp = time.strftime("%H:%M:%S")

        if is_https:
            STATS["https"] += 1
            # Illustrative TLS record bytes for the pedagogical web monitor.
            # Real encrypted wire traffic can be inspected simultaneously in Wireshark.
            encrypted_sample = b"\x17\x03\x03\x00\x60" + secrets.token_bytes(91)
            entry = {
                "id": PACKET_COUNTER,
                "time": timestamp,
                "src_ip": src_ip,
                "dst_port": HTTPS_PORT,
                "protocol": "TLSv1.3",
                "info": "Application Data (Chiffré)",
                "encrypted": True,
                "simulated_tls_hex": True,
                "username": "[Chiffré — illisible]",
                "password": "[Chiffré — illisible]",
                "raw_http": (
                    "Transport Layer Security (aperçu pédagogique)\n"
                    "  TLS Record Layer: Application Data\n"
                    "    Content Type: Application Data (23)\n"
                    "    Encrypted Application Data: <données chiffrées illisibles>\n"
                    "  Astuce : utilisez Wireshark (eth0) pour observer la capture réseau réelle."
                ),
                "hex_dump": format_hex_dump(encrypted_sample),
            }
        else:
            STATS["http"] += 1
            safe_host = _sanitize_header(host_header, f"portail.etml.local:{HTTP_PORT}")
            safe_ua = _sanitize_header(user_agent, "Unknown")
            raw_http_text = (
                f"POST /login HTTP/1.1\n"
                f"Host: {safe_host}\n"
                f"User-Agent: {safe_ua}\n"
                f"Content-Type: application/x-www-form-urlencoded\n"
                f"Content-Length: {len(raw_body.encode('utf-8'))}\n\n"
                f"{raw_body}"
            )
            entry = {
                "id": PACKET_COUNTER,
                "time": timestamp,
                "src_ip": src_ip,
                "dst_port": HTTP_PORT,
                "protocol": "HTTP",
                "info": "POST /login HTTP/1.1 (application/x-www-form-urlencoded)",
                "encrypted": False,
                "simulated_tls_hex": False,
                "username": username,
                "password": password,
                "raw_http": raw_http_text,
                "hex_dump": format_hex_dump(raw_http_text.encode("utf-8", errors="replace")),
            }

        PACKET_LOG.append(entry)
        if len(PACKET_LOG) > 100:
            PACKET_LOG.pop(0)
        PACKET_COND.notify_all()


def build_packets_payload() -> dict:
    """Return current packets and session counters (caller must hold PACKET_COND)."""
    return {
        "packets": list(PACKET_LOG),
        "stats": dict(STATS),
    }


def ensure_certificate(lan_ip: str) -> bool:
    """Generate a self-signed TLS certificate with SAN using openssl if not present."""
    if CERT_FILE.exists() and KEY_FILE.exists():
        return True

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        print("[!] OpenSSL introuvable. Le serveur HTTPS ne pourra pas démarrer sans cert.pem / key.pem.")
        return False

    san_entries = ["DNS:portail.etml.local", "DNS:localhost", "IP:127.0.0.1"]
    if lan_ip and lan_ip != "127.0.0.1":
        san_entries.append(f"IP:{lan_ip}")
    san_value = ",".join(san_entries)

    print(f"[*] Génération d'un certificat TLS auto-signé (SAN: {san_value})...")
    cmd = [
        openssl_bin,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        str(KEY_FILE),
        "-out",
        str(CERT_FILE),
        "-days",
        "365",
        "-nodes",
        "-subj",
        "/C=CH/ST=Vaud/L=Lausanne/O=ETML-Demo/CN=portail.etml.local",
        "-addext",
        f"subjectAltName={san_value}",
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        print("[!] Délai dépassé lors de la génération du certificat OpenSSL.")
        return False

    if result.returncode != 0:
        # Fallback for older OpenSSL versions without -addext
        fallback_cmd = cmd[:-2]
        try:
            result = subprocess.run(fallback_cmd, capture_output=True, text=True, timeout=30)
        except subprocess.TimeoutExpired:
            print("[!] Délai dépassé lors de la génération du certificat OpenSSL.")
            return False
        if result.returncode != 0:
            print(f"[!] Erreur OpenSSL : {result.stderr}")
            return False

    print("[+] Certificat généré avec succès.")
    return True


def render_result_page(username: str, is_https: bool) -> bytes:
    """Render the post-login confirmation page with a quick protocol switch CTA."""
    safe_user = html.escape(username or "invité")
    if is_https:
        pill_class = "pill-secure"
        pill_text = "🔒 HTTPS — Connexion chiffrée"
        box_class = "status-secure"
        title = "Connexion réussie (Sécurisée)"
        analogy = (
            "Votre mot de passe a voyagé dans une <strong>enveloppe scellée</strong> (chiffrée). "
            "Même si quelqu'un intercepte le trafic sur le réseau, il ne peut rien lire !"
        )
        next_btn_class = "btn-switch-http"
        next_btn_text = f"⚠️ Comparer avec HTTP (Port {HTTP_PORT}) →"
        next_proto = "http"
        next_port = HTTP_PORT
    else:
        pill_class = "pill-insecure"
        pill_text = "⚠️ HTTP — Connexion non chiffrée"
        box_class = "status-insecure"
        title = "Connexion réussie (Non sécurisée)"
        analogy = (
            "Votre mot de passe a voyagé comme une <strong>carte postale</strong> (en clair). "
            "Regardez l'écran du moniteur : un attaquant sur le même Wi-Fi peut le lire !"
        )
        next_btn_class = "btn-switch-https"
        next_btn_text = f"🔒 Tester maintenant en HTTPS (Port {HTTPS_PORT}) →"
        next_proto = "https"
        next_port = HTTPS_PORT

    page = f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>ETML — Résultat de connexion</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <div class="page-wrapper">
    <header class="top-bar">
      <div class="brand">
        <span class="brand-badge">ETML</span>
        <span class="brand-name">Portail Étudiant &amp; Wi-Fi Campus</span>
      </div>
      <div class="protocol-pill {pill_class}">{pill_text}</div>
    </header>

    <main class="card-container">
      <section class="login-card">
        <div class="card-header">
          <h1>Bienvenue, {safe_user} !</h1>
          <p class="subtitle">{title}</p>
        </div>

        <div class="status-box {box_class}">
          {analogy}
        </div>

        <div class="result-actions">
          <a id="next-proto-link" href="/" class="btn-switch-cta {next_btn_class}">{next_btn_text}</a>
          <a href="/" class="btn-secondary">← Revenir à la page de connexion</a>
        </div>
      </section>
    </main>

    <footer class="footer">
      <p>Environnement de laboratoire isolé — Journée Portes Ouvertes ETML</p>
    </footer>
  </div>
  <script>
    (function () {{
      const host = window.location.hostname || "localhost";
      document.getElementById("next-proto-link").href = "{next_proto}://" + host + ":{next_port}/";
    }})();
  </script>
</body>
</html>
"""
    return page.encode("utf-8")


class DemoHandler(http.server.BaseHTTPRequestHandler):
    is_https = False

    def _is_monitor_allowed(self) -> bool:
        if PUBLIC_MONITOR:
            return True
        client_ip = self.client_address[0]
        return client_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def _send_bytes(self, data: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_file(self, filename: str, content_type: str) -> None:
        filepath = BASE_DIR / filename
        if not filepath.exists():
            self.send_error(404, "File not found")
            return
        self._send_bytes(filepath.read_bytes(), content_type)

    def _handle_sse(self) -> None:
        """Stream live packet updates via Server-Sent Events."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        last_version = -1
        try:
            while True:
                with PACKET_COND:
                    if last_version == EVENT_VERSION:
                        PACKET_COND.wait(timeout=15.0)
                    current_version = EVENT_VERSION
                    if current_version != last_version:
                        payload = json.dumps(build_packets_payload())
                        last_version = current_version
                    else:
                        payload = None

                if payload is not None:
                    chunk = f"data: {payload}\n\n".encode("utf-8")
                else:
                    chunk = b": keepalive\n\n"
                self.wfile.write(chunk)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def do_GET(self) -> None:
        route = urllib.parse.urlsplit(self.path).path

        if route in ("/", "/index.html"):
            self._send_file("index.html", "text/html; charset=utf-8")
        elif route == "/style.css":
            self._send_file("style.css", "text/css; charset=utf-8")
        elif route in ("/monitor", "/monitor.html", "/api/packets", "/api/events", "/api/info"):
            if not self._is_monitor_allowed():
                self.send_error(403, "Monitor restricted to localhost (use --public-monitor to expose)")
                return
            if route in ("/monitor", "/monitor.html"):
                self._send_file("monitor.html", "text/html; charset=utf-8")
            elif route == "/api/packets":
                with PACKET_COND:
                    payload = json.dumps(build_packets_payload()).encode("utf-8")
                self._send_bytes(payload, "application/json; charset=utf-8")
            elif route == "/api/events":
                self._handle_sse()
            elif route == "/api/info":
                info = {
                    "lan_ip": LAN_IP,
                    "http_port": HTTP_PORT,
                    "https_port": HTTPS_PORT,
                    "https_enabled": HTTPS_ENABLED,
                    "public_monitor": PUBLIC_MONITOR,
                }
                self._send_bytes(json.dumps(info).encode("utf-8"), "application/json; charset=utf-8")
        else:
            self.send_error(404, "Not found")

    def do_POST(self) -> None:
        global EVENT_VERSION
        route = urllib.parse.urlsplit(self.path).path

        if route == "/api/clear":
            if not self._is_monitor_allowed():
                self.send_error(403, "Monitor restricted to localhost")
                return
            with PACKET_COND:
                PACKET_LOG.clear()
                EVENT_VERSION += 1
                PACKET_COND.notify_all()
            self._send_bytes(b'{"ok":true}', "application/json; charset=utf-8")
            return

        if route != "/login":
            self.send_error(404, "Not found")
            return

        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return

        if length < 0:
            self.send_error(400, "Invalid Content-Length")
            return
        if length > MAX_BODY_BYTES:
            self.send_error(413, "Payload Too Large")
            return

        raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
        fields = urllib.parse.parse_qs(raw_body)
        username = fields.get("username", [""])[0][:128]
        password = fields.get("password", [""])[0][:128]

        record_packet(
            self.client_address[0],
            self.is_https,
            raw_body,
            username,
            password,
            host_header=self.headers.get("Host", ""),
            user_agent=self.headers.get("User-Agent", ""),
        )

        if self.is_https:
            print(f"[HTTPS] POST /login from {self.client_address[0]} -> [TLS chiffré — identifiants masqués]")
        else:
            print(f"[HTTP]  POST /login from {self.client_address[0]} -> user='{username}' | pass='{password}' (EN CLAIR - DEMO)")

        body = render_result_page(username, self.is_https)
        self._send_bytes(body, "text/html; charset=utf-8")

    def log_message(self, format: str, *args) -> None:
        # Suppress noisy polling/SSE logs in terminal
        if args and any(p in str(args[0]) for p in ("/api/packets", "/api/events", "/api/info")):
            return
        proto = "HTTPS" if self.is_https else "HTTP"
        sys.stdout.write(f"[{proto}] {self.client_address[0]} - {format % args}\n")


class HttpsDemoHandler(DemoHandler):
    is_https = True


def run_http() -> None:
    server = http.server.ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), DemoHandler)
    print(f"[+] Serveur HTTP   actif sur http://{LAN_IP}:{HTTP_PORT} (écoute 0.0.0.0:{HTTP_PORT})")
    print(f"[+] Moniteur Web   actif sur http://localhost:{HTTP_PORT}/monitor")
    server.serve_forever()


def run_https() -> None:
    server = http.server.ThreadingHTTPServer(("0.0.0.0", HTTPS_PORT), HttpsDemoHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=str(CERT_FILE), keyfile=str(KEY_FILE))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print(f"[+] Serveur HTTPS  actif sur https://{LAN_IP}:{HTTPS_PORT} (écoute 0.0.0.0:{HTTPS_PORT})")
    server.serve_forever()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Serveur démo HTTP vs HTTPS pour les Portes Ouvertes ETML (labo isolé uniquement)."
    )
    parser.add_argument("--http-port", type=int, default=8080, help="Port HTTP (défaut: 8080)")
    parser.add_argument("--https-port", type=int, default=8443, help="Port HTTPS (défaut: 8443)")
    parser.add_argument(
        "--public-monitor",
        action="store_true",
        help="Autoriser l'accès à /monitor depuis d'autres machines du réseau (par défaut: localhost uniquement)",
    )
    return parser.parse_args()


def main() -> None:
    global HTTP_PORT, HTTPS_PORT, PUBLIC_MONITOR, HTTPS_ENABLED, LAN_IP
    args = parse_args()
    HTTP_PORT = args.http_port
    HTTPS_PORT = args.https_port
    PUBLIC_MONITOR = args.public_monitor
    LAN_IP = get_local_ip()

    os.chdir(BASE_DIR)
    HTTPS_ENABLED = ensure_certificate(LAN_IP)

    print(f"[*] Adresse IP locale détectée : {LAN_IP}")
    if not PUBLIC_MONITOR:
        print("[*] /monitor restreint à localhost (ajoutez --public-monitor pour l'ouvrir sur le réseau).")

    threads = [threading.Thread(target=run_http, daemon=True)]
    if HTTPS_ENABLED:
        threads.append(threading.Thread(target=run_https, daemon=True))

    for t in threads:
        t.start()

    print("[*] Appuyez sur Ctrl+C pour arrêter les serveurs.")
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        print("\n[*] Arrêt des serveurs.")


if __name__ == "__main__":
    main()
