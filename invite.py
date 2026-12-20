#!/usr/bin/env python3
"""Issue one private iOS download for an existing X30NAI gateway."""
import argparse, fcntl, http.server, ipaddress, os, plistlib, re, secrets, shlex
import shutil, ssl, subprocess, tempfile, threading, time, uuid
from pathlib import Path

CHAP = Path('/etc/ppp/chap-secrets')
PSK = Path('/etc/ipsec.secrets')

def require(ok, msg):
    if not ok:
        raise SystemExit(msg)

def username(raw):
    clean = re.sub(r'[\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]', '', raw).strip()
    require(re.fullmatch('[a-z][a-z0-9_-]{1,30}', clean) and clean != 'sina',
            'Invalid username. Start with a-z, use 2-31 lowercase ASCII letters, digits, _ or -; sina is reserved.')
    return clean

def account(text, user, mode):
    require(re.fullmatch('[a-z][a-z0-9_-]{1,30}', user) and user != 'sina',
            'Use 2-31 lowercase letters, digits, _ or -; sina is reserved.')
    matches = []
    for line in text.splitlines():
        fields = shlex.split(line, comments=True)
        if fields and fields[0] == user:
            matches.append(fields)
    if mode == 'resend':
        require(len(matches)==1 and len(matches[0])>=3 and matches[0][1]=='l2tpd'
                and re.fullmatch('[a-f0-9]{32}', matches[0][2]), 'No unique generated account.')
        return text, matches[0][2]
    require(not matches, 'Username already exists. Select resend to reuse its password.')
    password = secrets.token_hex(16)
    return text + ('\n' if text and not text.endswith('\n') else '') + f'"{user}" l2tpd "{password}" *\n', password

def make_profile(user, password, shared, server):
    name = 'X30NAI VPN - ' + user
    def base(kind, suffix):
        return dict(PayloadType=kind, PayloadVersion=1, PayloadDisplayName=name,
                    PayloadIdentifier='top.30na.x30nai.l2tp.'+user+suffix,
                    PayloadUUID=str(uuid.uuid4()).upper())
    vpn = base('com.apple.vpn.managed','.vpn')
    vpn.update(VPNType='L2TP', UserDefinedName=name, IPv4=dict(OverridePrimary=1),
               PPP=dict(AuthName=user,AuthPassword=password,CommRemoteAddress=server,TokenCard=0),
               IPSec=dict(AuthenticationMethod='SharedSecret',SharedSecret=shared.encode()))
    return plistlib.dumps(dict(base('Configuration',''),PayloadContent=[vpn]))

def publish(data, token):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self):
            if time.monotonic() >= self.server.deadline:
                return self.send_error(410)
            if self.path == '/'+token:
                body = ('<!doctype html><meta name="viewport" content="width=device-width">'
                        '<meta charset="utf-8"><title>X30NAI VPN</title>'
                        '<body style="font:18px system-ui;text-align:center;padding:3em 0">'
                        '<h2>X30NAI VPN</h2><p dir="rtl">این صفحه را در Safari باز کنید.</p>'
                        '<a href="/'+token+'/X30NAI.mobileconfig">دانلود پروفایل iPhone</a>'
                        '<p>Settings → Profile Downloaded → Install</p>').encode()
                mime='text/html; charset=utf-8'
            elif self.path == '/'+token+'/X30NAI.mobileconfig':
                with self.server.guard:
                    if self.server.used or time.monotonic() >= self.server.deadline:
                        return self.send_error(410)
                    self.server.used=True
                body=data
                mime='application/x-apple-aspen-config'
            else:
                return self.send_error(404)
            self.send_response(200)
            self.send_header('Content-Type',mime)
            self.send_header('Content-Length',str(len(body)))
            self.send_header('Cache-Control','private, no-store')
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('X-Robots-Tag','noindex, nofollow')
            self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)
            if body is data:
                self.server.done.set()
    return Handler

class Server(http.server.ThreadingHTTPServer):
    def get_request(self):
        s,a=super().get_request()
        s.settimeout(5)
        return s,a
    def handle_error(self,*args): pass
    def prepare(self, seconds):
        self.guard=threading.Lock()
        self.done=threading.Event()
        self.used=False
        self.timeout=.4
        self.deadline=time.monotonic()+seconds

def save(old,new):
    folder=Path('/root/x30-invite-backups')
    folder.mkdir(mode=0o700,exist_ok=True)
    backup=folder/(str(time.time_ns())+'.bak')
    backup.write_bytes(old)
    fd,tmp=tempfile.mkstemp(dir=CHAP.parent)
    try:
        with os.fdopen(fd,'wb') as out:
            out.write(new.encode())
            out.flush()
            os.fsync(out.fileno())
        require(CHAP.read_bytes()==old,'Concurrent change; retry.')
        os.replace(tmp,CHAP)
    finally:
        Path(tmp).unlink(missing_ok=True)

def main():
    p=argparse.ArgumentParser()
    actions=p.add_mutually_exclusive_group()
    actions.add_argument('--user', type=username)
    actions.add_argument('--add', type=username)
    actions.add_argument('--resend', type=username)
    domain=Path('/etc/x30-l2tp/profile-host')
    p.add_argument('--host',default=domain.read_text().strip() if domain.is_file() else 'vpn.30na.top')
    p.add_argument('--port',type=int,default=8443)
    p.add_argument('--minutes',type=int,choices=range(1,31),default=10)
    p.add_argument('--server')
    a=p.parse_args()
    require(os.geteuid()==0,'Run as root')
    os.umask(0o077)
    require(shutil.which('qrencode'),'Install qrencode first')
    require(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9.-]+',a.host) and 1024<=a.port<=65535,'Invalid host or port')
    user=a.add or a.resend or a.user or username(input('Username: '))
    mode='1' if a.add else '2' if a.resend else input('1) New user  2) Resend existing profile [1]: ').strip() or '1'
    require(mode in ('1','2'),'Invalid mode')
    lock=open('/run/x30-invite.lock','a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    require(CHAP.is_file() and not CHAP.is_symlink(),'Missing or symlinked chap-secrets')
    old=CHAP.read_bytes()
    new,password=account(old.decode(),user,'resend' if mode=='2' else 'new')
    rows=re.findall(r'(?m)^[ \t]*([0-9.]+)[ \t]+%any[ \t]*:[ \t]*PSK[ \t]+"([a-fA-F0-9]{64})"[ \t]*$',PSK.read_text())
    rows=[r for r in rows if not a.server or r[0]==a.server]
    require(len(rows)==1,'Expected one X30NAI PSK. Use --server IPv4 for multiple entries.')
    server,shared=rows[0]
    ipaddress.IPv4Address(server)
    cert=Path('/etc/letsencrypt/live')/a.host
    chain=str(cert/'fullchain.pem')
    subprocess.run(['openssl','verify','-purpose','sslserver','-verify_hostname',a.host,
                    '-untrusted',chain,chain],check=True,stdout=subprocess.DEVNULL)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version=ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(chain,str(cert/'privkey.pem'))
    token=secrets.token_urlsafe(32)
    url=f'https://{a.host}:{a.port}/{token}'
    qr=subprocess.check_output(['qrencode','-t','ANSIUTF8'],input=url.encode())
    data=make_profile(user,password,shared,server)
    with Server((server,a.port),publish(data,token)) as web:
        web.socket=tls.wrap_socket(web.socket,server_side=True,do_handshake_on_connect=False)
        web.prepare(a.minutes*60)
        if mode=='1':
            save(old,new)
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)
        print(qr.decode(),flush=True)
        print(f'X30NAI VPN | {user} | Safari | {a.minutes} min\n{url}',flush=True)
        print('Keep SSH open. Ctrl+C cancels the link only.',flush=True)
        while not web.done.is_set() and time.monotonic()<web.deadline:
            web.handle_request()
        print('Profile sent.' if web.done.is_set() else 'Expired. Use resend.')
if __name__=='__main__':
    try: main()
    except KeyboardInterrupt: print('Closed.')
    except BlockingIOError: raise SystemExit('Another invite is active.')
    except (OSError,ValueError,subprocess.CalledProcessError) as err: raise SystemExit(str(err))
