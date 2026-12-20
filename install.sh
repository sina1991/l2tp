#!/bin/bash
set -Eeuo pipefail
cd "$(dirname "$0")"
umask 077
die(){ echo "$*" >&2; exit 1; }
if [[ ${1:-} == --gateway ]]; then
 role=2; peer=$2
else
 read -rp 'نقش سرور؟ 1) ایران  2) خارج : ' role
fi
[[ $EUID == 0 ]] || die 'Run as root'
source /etc/os-release
[[ $ID == ubuntu && $VERSION_ID =~ ^(22|24)\.04$ ]] || die 'Ubuntu 22.04/24.04 required'
ipv4(){ python3 -c 'import ipaddress,sys;ipaddress.IPv4Address(sys.argv[1])' "$1"; }
D=/etc/x30-l2tp
B=/root/x30-backup-$(date +%Y%m%d-%H%M%S)-$$
U=/etc/systemd/system
S=/usr/local/sbin
[[ ! -e $D/role ]] || die 'Already managed. Check systemctl status x30-policy; no changes made.'
[[ -c /dev/net/tun ]] || die 'TUN unavailable'
if ip link show tun77 &>/dev/null || [[ -f $U/l2tp-ssh-tunnel.service || -f $U/l2tp-routing.service ]]; then
 die 'Existing tunnel detected. Preserved; migration required.'
fi
dev=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++)if($i=="dev")print $(i+1);exit}')
addr=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++)if($i=="src")print $(i+1);exit}')
ipv4 "$addr"
[[ $dev =~ ^[a-zA-Z0-9_.-]+$ ]] || exit 1
case "$role" in
1)
 read -rp 'Foreign SSH host (root, existing key/config): ' host
 [[ $host =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || exit 1
 read -rp 'SSH port [22]: ' port; port=${port:-22}
 [[ $port =~ ^[0-9]{1,5}$ ]] && ((port>0 && port<65536)) || exit 1
 read -rp 'Profile DNS name (empty skips HTTPS/QR): ' domain
 [[ -z $domain || $domain =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]+$ ]] || exit 1
 opts=(-p "$port" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o ControlPath=none)
 remote(){ ssh "${opts[@]}" "root@$host" "$@"; }
 peer=$(remote 'test "$(id -u)" = 0 && test -c /dev/net/tun && echo "${SSH_CONNECTION%% *}"') || die 'Verify host fingerprint and passwordless SSH key first'
 ipv4 "$peer"
 [[ -z $(ss -Hlun 'sport = :500 or sport = :4500 or sport = :1701') ]] || die 'VPN ports occupied'
 for f in /etc/ipsec.conf /etc/ipsec.secrets /etc/xl2tpd/xl2tpd.conf /etc/ppp/chap-secrets; do
  [[ ! -s $f ]] || die "Existing $f preserved"
 done
 [[ -z $(ip rule show | grep -E '^107[78]:' || :) && -z $(ip route show table 77 2>/dev/null || :) ]] || die 'Routing conflict'
 [[ -f invite.py && -f install-users.sh ]] || die "Missing user management files"
 [[ -f profile.py ]] || die 'Missing profile.py'
 if remote 'test -f /etc/x30-l2tp/role'; then
  remote "grep -Fxq 'gateway $peer' /etc/x30-l2tp/role" || die 'Gateway mismatch'
 else
  remote "umask 077; f=\$(mktemp) && cat > \$f && bash \$f --gateway $peer; rc=\$?; rm -f \$f; exit \$rc" < install.sh
 fi
 ;;
2)
 if [[ -z ${peer:-} ]]; then read -rp 'Iran SSH source IPv4: ' peer; fi
 ipv4 "$peer"; sshd -t
 systemctl is-active --quiet ssh || die 'SSH inactive'
 ;;
*) die 'Invalid role';;
esac
mkdir -m700 "$B" "$D"
echo "Backup: $B"
for f in /etc/ssh/sshd_config /etc/ppp /etc/ipsec.conf /etc/ipsec.secrets /etc/xl2tpd; do
 if [[ -e $f ]]; then cp -a --parents "$f" "$B"; fi
done
ip rule > "$B/rules"; ip route show table all > "$B/routes"
sysctl -n net.ipv4.ip_forward > "$B/forward"
if command -v iptables-save >/dev/null; then iptables-save > "$B/iptables"; fi
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
apt-get update
apt-get install -y --no-upgrade iptables iproute2 iputils-ping
[[ $(iptables -S FORWARD | head -1) == '-P FORWARD ACCEPT' ]] || die 'Custom forwarding policy: review manually'
cat > "$S/x30-policy" <<'EOF'
#!/bin/bash
set -eu
rule(){ iptables -w -C "$@" 2>/dev/null || iptables -w -I "$@"; }
EOF
if [[ $role == 2 ]]; then
 cat >> "$S/x30-policy" <<EOF
rule FORWARD -i tun77 ! -o $dev -j DROP
rule FORWARD -i tun77 ! -s 10.77.77.0/24 -j DROP
rule INPUT -i tun77 ! -p icmp -j DROP
iptables -w -t nat -C POSTROUTING -s 10.77.77.0/24 -o $dev -j SNAT --to-source $addr 2>/dev/null ||
iptables -w -t nat -A POSTROUTING -s 10.77.77.0/24 -o $dev -j SNAT --to-source $addr
EOF
 cat > "$S/x30-peer" <<'EOF'
#!/bin/bash
set -e
ip addr replace 10.88.88.2/30 dev tun77
ip link set tun77 mtu 1400 up
ip route replace 10.77.77.0/24 via 10.88.88.1 dev tun77
exec sleep infinity
EOF
 chmod 700 "$S/x30-peer"
 cfg=/etc/ssh/sshd_config
 printf '\nMatch User root Address %s\n    PermitTunnel point-to-point\n' "$peer" >> "$cfg"
 if ! (sshd -t && sshd -T -C "user=root,addr=$peer,host=$peer" | grep -x 'permittunnel point-to-point' && systemctl reload ssh); then
  cp -a "$B$cfg" "$cfg"; die 'SSH config restored'
 fi
else
 cat >> "$S/x30-policy" <<'EOF'
rule INPUT -p udp --dport 1701 -m policy --dir in --pol none -j DROP
rule FORWARD -s 10.77.77.0/24 ! -o tun77 -j DROP
rule FORWARD -d 10.77.77.0/24 ! -i tun77 -j DROP
rule INPUT -i ppp+ -s 10.77.77.0/24 -j DROP
ip route replace unreachable default metric 32760 table 77
ip rule show | grep -q '^1078:.*from 10.77.77.0/24 lookup 77' || ip rule add pref 1078 from 10.77.77.0/24 lookup 77
EOF
fi
echo 'sysctl -w net.ipv4.ip_forward=1' >> "$S/x30-policy"
chmod 700 "$S/x30-policy"
cat > "$U/x30-policy.service" <<EOF
[Unit]
After=network.target
Before=xl2tpd.service strongswan-starter.service
[Service]
Type=oneshot
ExecStart=$S/x30-policy
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now x30-policy
if [[ $role == 2 ]]; then
 echo "gateway $peer" > "$D/role"
 echo 'Gateway ready. Run installer on Iran VPS.'
 exit 0
fi
modprobe l2tp_ppp || { apt-get install -y "linux-modules-extra-$(uname -r)"; modprobe l2tp_ppp; }
echo l2tp_ppp > /etc/modules-load.d/x30-l2tp.conf
apt-get install -y strongswan strongswan-starter xl2tpd ppp qrencode openssl
systemctl stop xl2tpd strongswan-starter
cat > "$S/x30-link" <<'EOF'
#!/bin/bash
set -e
for i in {1..25}; do
 if ip link show tun77 &>/dev/null; then
  ip addr replace 10.88.88.1/30 dev tun77
  ip link set tun77 mtu 1400 up
  ip route replace default via 10.88.88.2 dev tun77 metric 10 table 77
  ping -I tun77 -c 1 -w 8 10.88.88.2 && exit 0
 fi
 sleep 1
done
exit 1
EOF
chmod 700 "$S/x30-link"
cat > "$U/l2tp-ssh-tunnel.service" <<EOF
[Unit]
After=network-online.target x30-policy.service
Wants=network-online.target
Requires=x30-policy.service
[Service]
ExecStart=/usr/bin/ssh -T -p $port -o ControlPath=none -o BatchMode=yes -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ConnectTimeout=10 -w 77:77 root@$host $S/x30-peer
ExecStartPost=$S/x30-link
Restart=always
RestartSec=8
[Install]
WantedBy=multi-user.target
EOF
mkdir -p "$U/xl2tpd.service.d"
printf '[Unit]\nRequires=x30-policy.service\nAfter=x30-policy.service\n' > "$U/xl2tpd.service.d/x30.conf"
systemctl daemon-reload
systemctl enable --now l2tp-ssh-tunnel
echo "$addr" > "$D/server"
cat > /etc/ipsec.conf <<EOF
config setup
    uniqueids=no
conn L2TP-IPsec
    auto=add
    keyexchange=ikev1
    authby=psk
    type=transport
    left=$addr
    leftid=$addr
    leftprotoport=17/1701
    right=%any
    rightprotoport=17/%any
    ike=aes256-sha256-modp2048!
    esp=aes256-sha256!
    rekey=no
    dpdaction=clear
    dpddelay=30s
    dpdtimeout=120s
EOF
cat > /etc/xl2tpd/xl2tpd.conf <<EOF
[global]
port = 1701
listen-addr = $addr
[lns default]
ip range = 10.77.77.10-10.77.77.250
local ip = 10.77.77.1
require authentication = yes
require chap = yes
refuse pap = yes
name = l2tpd
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF
cat > /etc/ppp/options.xl2tpd <<'EOF'
name l2tpd
auth
require-mschap-v2
refuse-pap
refuse-chap
refuse-mschap
refuse-eap
ms-dns 1.1.1.1
ms-dns 8.8.8.8
mtu 1360
mru 1360
nodefaultroute
lcp-echo-interval 30
lcp-echo-failure 4
connect-delay 5000
EOF
pass=$(openssl rand -hex 16)
psk=$(openssl rand -hex 32)
printf '%s %%any : PSK "%s"\n' "$addr" "$psk" > /etc/ipsec.secrets
printf 'sina l2tpd "%s" *\n' "$pass" > /etc/ppp/chap-secrets
printf 'Server: %s\nUsername: sina\nPassword: %s\nSecret: %s\n' "$addr" "$pass" "$psk" > "$D/credentials"
chmod 600 /etc/ipsec.secrets /etc/ppp/chap-secrets
install -m700 profile.py "$S/x30-profile"
systemctl enable strongswan-starter xl2tpd
systemctl start strongswan-starter xl2tpd
sleep 2
for unit in strongswan-starter xl2tpd x30-policy l2tp-ssh-tunnel; do systemctl is-active "$unit"; done
ipsec statusall | grep 'L2TP-IPsec'
if [[ -n $domain ]]; then printf '%s\n' "$domain" > "$D/profile-host"; fi
bash ./install-users.sh
echo iran > "$D/role"
echo "VPN ready. Credentials: $D/credentials"
if [[ -n $domain ]]; then
 apt-get install -y certbot
 cat > "$S/x30-qr" <<EOF
#!/bin/bash
set -e
certbot certonly --standalone --non-interactive --agree-tos --register-unsafely-without-email --keep-until-expiring -d $domain
exec $S/x30-profile --host $domain --cert /etc/letsencrypt/live/$domain/fullchain.pem --key /etc/letsencrypt/live/$domain/privkey.pem --minutes 10
EOF
 chmod 700 "$S/x30-qr"
 "$S/x30-qr"
fi
