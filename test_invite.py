import unittest, plistlib
from unittest.mock import patch
import invite

class Users(unittest.TestCase):
    def test_create_resend(self):
        old='sina l2tpd "unchanged" *\n'
        text,pw=invite.account(old,'pedar','new')
        self.assertTrue(text.startswith(old))
        self.assertEqual(invite.account(text,'pedar','resend'),(text,pw))
        with self.assertRaises(SystemExit):
            invite.account(text,'pedar','new')
        with self.assertRaises(SystemExit):
            invite.account(text,'missing','resend')
        vpn=plistlib.loads(invite.make_profile('pedar',pw,'sample','192.0.2.1'))['PayloadContent'][0]
        self.assertEqual(vpn['PPP']['AuthName'],'pedar')
        self.assertEqual(vpn['PPP']['AuthPassword'],pw)
        self.assertEqual(vpn['IPv4']['OverridePrimary'],1)

    def test_names(self):
        self.assertEqual(invite.username('\u200fpedar'),'pedar')
        for name in ['sina','si\u200fna','bad name','../bad','']:
            with self.assertRaises(SystemExit):
                invite.username(name)

    def test_cli(self):
        for flag,mode in [('--add','new'),('--resend','resend')]:
            with patch('sys.argv',['invite.py',flag,'pedar']), patch('invite.os.geteuid',return_value=0), patch('invite.os.umask'), patch('invite.shutil.which',return_value='qrencode'), patch('builtins.open'), patch('invite.fcntl.flock'), patch.object(invite.Path,'is_file',return_value=True), patch.object(invite.Path,'is_symlink',return_value=False), patch.object(invite.Path,'read_text',return_value='example.org'), patch.object(invite.Path,'read_bytes',return_value=b''), patch('invite.account',side_effect=SystemExit) as account:
                with self.assertRaises(SystemExit):
                    invite.main()
                account.assert_called_once_with('','pedar',mode)
