#!/bin/bash
set -Eeuo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo 'Run as root'; exit 1; }
[[ -f invite.py && -f /etc/ppp/chap-secrets && -f /etc/ipsec.secrets ]] || { echo 'Run on the configured Iran VPS from the project directory'; exit 1; }
python3 -c 'compile(open("invite.py").read(),"invite.py","exec")'
if ! command -v qrencode >/dev/null || ! command -v openssl >/dev/null; then
  apt-get update
  NEEDRESTART_MODE=l apt-get install -y --no-upgrade qrencode openssl
fi
dest=/usr/local/bin/l2tp-user
if [[ -f $dest ]]; then
 backup=$(mktemp /root/l2tp-user.bak.XXXXXXXX)
 cp -p "$dest" "$backup"
 echo "Backup: $backup"
fi
tmp=$(mktemp /usr/local/bin/.l2tp-user.XXXXXXXX)
trap 'rm -f "$tmp"' EXIT
install -m 700 invite.py "$tmp"
"$tmp" --help >/dev/null
mv -f "$tmp" "$dest"
echo 'Installed l2tp-user. Run: l2tp-user --add NAME or l2tp-user --resend NAME'
