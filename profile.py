#!/usr/bin/env python3
"""Generate and temporarily serve an iOS L2TP profile on the Iranian VPS."""
import argparse
import fcntl
import http.server
import ipaddress
import os
from pathlib import Path
import plistlib
import re
import secrets
import shutil
import ssl
import subprocess
import tempfile
import time
import uuid

SERVER = Path("/etc/x30-l2tp/server").read_text().strip()
USER = "sina"
NAME = "X30NAI VPN"
IDENT = "top.30na.x30nai.l2tp.sina"
PSK_FILE = Path("/etc/ipsec.secrets")
CHAP_FILE = Path("/etc/ppp/chap-secrets")
CRED_FILE = Path("/etc/x30-l2tp/credentials")
ROOT = Path("/root/x30nai-profiles")


def profile(password, psk):
    def payload(kind, identifier):
        return {"PayloadType": kind, "PayloadVersion": 1,
                "PayloadIdentifier": identifier, "PayloadUUID": str(uuid.uuid4()),
                "PayloadDisplayName": NAME, "PayloadOrganization": "X30NAI"}
    vpn = payload("com.apple.vpn.managed", IDENT + ".vpn")
    vpn.update({"UserDefinedName": NAME, "VPNType": "L2TP",
                "PPP": {"CommRemoteAddress": SERVER, "AuthName": USER,
                        "AuthPassword": password, "TokenCard": 0},
                "IPSec": {"AuthenticationMethod": "SharedSecret",
                          "SharedSecret": psk.encode("ascii")},
                "IPv4": {"OverridePrimary": 1}})
    result = payload("Configuration", IDENT)
    result["PayloadContent"] = [vpn]
    return plistlib.dumps(result, fmt=plistlib.FMT_XML)


def replace_private(path, data):
    fd, temp = tempfile.mkstemp(prefix=".x30nai-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def run(args, **kw):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, **kw)


def updated_configs(old_psk, old_chap, password, psk):
    # Only rotate the exact entries established in the previous configuration.
    first = re.compile(rb'(?m)^[ \t]*91\.216\.217\.244[ \t]+%any[ \t]*:[ \t]*PSK[ \t]+"[^"\r\n]+"[ \t]*$')
    second = re.compile(rb'(?m)^[ \t]*(?:"sina"|sina)[ \t]+(?:"l2tpd"|l2tpd)[ \t]+"[^"\r\n]+"[ \t]+\*[ \t]*$')
    psk_line = f'{SERVER} %any : PSK "{psk}"'.encode()
    chap_line = f'"{USER}" l2tpd "{password}" *'.encode()
    new_psk, n = first.subn(lambda _: psk_line, old_psk)
    new_chap, m = second.subn(lambda _: chap_line, old_chap)
    if n != 1 or m != 1:
        raise RuntimeError("Expected exactly one matching PSK and sina PPP entry; no changes made.")
    return new_psk, new_chap


class QuietServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(4)
        return sock, addr
    def handle_error(self, request, client_address):
        pass


def handler_factory(path, content, deadline):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass
        def do_GET(self):
            if time.monotonic() >= deadline or not secrets.compare_digest(self.path, path):
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/x-apple-aspen-config")
            self.send_header("Content-Disposition", 'attachment; filename="X30NAI-VPN.mobileconfig"')
            self.send_header("Cache-Control", "no-store, private, max-age=0")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Public HTTPS hostname with trusted certificate")
    parser.add_argument("--cert", required=True, help="Existing TLS fullchain PEM")
    parser.add_argument("--key", required=True, help="Existing TLS private key PEM (never copied)")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--minutes", type=int, default=10)
    parser.add_argument("--rotate", action="store_true", help="Explicitly authorize existing sina password and shared PSK replacement")
    a = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Run as root.")

    if not 1024 <= a.port <= 65535 or not 1 <= a.minutes <= 30:
        parser.error("Port must be 1024-65535; minutes must be 1-30.")
    host = a.host.lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host):
        parser.error("Use a hostname or IPv4, without https:// or a path.")
    os.umask(0o077)
    for command in ["ipsec", "openssl", "qrencode", "systemctl"]:
        if not shutil.which(command):
            parser.error(f"Required command not found: {command}")
    run(["systemctl", "is-active", "strongswan-starter"])
    run(["systemctl", "is-active", "xl2tpd"])
    run(["systemctl", "is-active", "l2tp-ssh-tunnel"])
    try:
        ipaddress.IPv4Address(host)
        check_name = "-verify_ip"
    except ValueError:
        check_name = "-verify_hostname"
    run(["openssl", "verify", "-purpose", "sslserver", check_name, host,
         "-untrusted", a.cert, a.cert])
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(a.cert, a.key)

    ROOT.mkdir(mode=0o700, exist_ok=True)
    ROOT.chmod(0o700)
    try:
        lock = os.open(ROOT / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        parser.error("Another profile generator is already running.")
    password, psk = secrets.token_hex(16), secrets.token_hex(32)
    if not a.rotate:
        current = dict(line.split(": ",1) for line in CRED_FILE.read_text().splitlines())
        password, psk = current["Password"], current["Secret"]
    content = profile(password, psk)
    old_psk, old_chap = PSK_FILE.read_bytes(), CHAP_FILE.read_bytes()
    old_cred = CRED_FILE.read_bytes() if CRED_FILE.exists() else None
    new_psk, new_chap = updated_configs(old_psk, old_chap, password, psk)
    token_path = "/" + secrets.token_urlsafe(32) + "/X30NAI-VPN.mobileconfig"
    url = f"https://{host}:{a.port}{token_path}"
    qr = run(["qrencode", "-t", "ANSIUTF8"], input=url.encode()).stdout
    out = Path(tempfile.mkdtemp(prefix="issue-", dir=ROOT))
    profile_path = out / "X30NAI-VPN.mobileconfig"
    png_path = out / "QR.png"
    run(["qrencode", "-t", "PNG", "-o", str(png_path)], input=url.encode())
    os.chmod(png_path, 0o600)
    replace_private(profile_path, content)
    backup = out / "backup"
    backup.mkdir(mode=0o700)
    replace_private(backup / "ipsec.secrets", old_psk)
    replace_private(backup / "chap-secrets", old_chap)
    if old_cred is not None:
        replace_private(backup / "l2tp-credentials.txt", old_cred)
    # Bind before rotating: a conflicting port must not invalidate credentials.
    with QuietServer((SERVER, a.port), http.server.BaseHTTPRequestHandler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True,
                                        do_handshake_on_connect=False)
        server.timeout = 0.5
        if a.rotate:
            try:
                replace_private(PSK_FILE, new_psk)
                replace_private(CHAP_FILE, new_chap)
                replace_private(CRED_FILE, f"Server: {SERVER}\nUsername: {USER}\nPassword: {password}\nSecret: {psk}\n".encode())
                run(["ipsec", "rereadsecrets"])
            except BaseException:
                replace_private(PSK_FILE, old_psk)
                replace_private(CHAP_FILE, old_chap)
                if old_cred is not None:
                    replace_private(CRED_FILE, old_cred)
                else:
                    CRED_FILE.unlink(missing_ok=True)
                run(["ipsec", "rereadsecrets"])
                raise RuntimeError("Rotation failed; saved credentials restored.")
        deadline = time.monotonic() + a.minutes * 60
        server.RequestHandlerClass = handler_factory(token_path, content, deadline)
        print(f"Profile: {profile_path}\nQR PNG: {png_path}\nBackup: {backup}", flush=True)
        print(f"Scan now. Link expires in {a.minutes} minutes. Do not share the QR.", flush=True)
        print(qr.decode(), flush=True)
        try:
            while time.monotonic() < deadline:
                server.handle_request()
        except KeyboardInterrupt:
            pass
        finally:
            png_path.unlink(missing_ok=True)
            print("HTTPS listener closed; QR removed. VPN credentials remain active.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        # Never print command output or secret-bearing configuration.
        if isinstance(exc, subprocess.CalledProcessError):
            raise SystemExit(f"Command failed: {exc.cmd[0]} (exit {exc.returncode}); check service/certificate prerequisites.")
        raise SystemExit(str(exc))
