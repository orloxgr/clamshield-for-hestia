from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

from clamshield.errors import Conflict,EngineError
from clamshield.native_acl_runtime import verify_unit,verify_selector,selector_text,prepare

GUARD=Path('/etc/systemd/system/exim4.service.d/clamshield-mail.conf')
VENDOR='''# /usr/lib/systemd/system/exim4.service
[Service]
ExecStartPre=/usr/sbin/update-exim4.conf $UPEX4OPTS
ExecReload=/usr/sbin/update-exim4.conf $UPEX4OPTS ; \\
\tkill -HUP $MAINPID
'''


class NativeAclRuntimeTests(unittest.TestCase):
    def test_controlled_publisher_runs_only_after_validation_and_must_keep_exact_bytes(self):
        from clamshield.atomic import write
        from clamshield.mail_adapter import sha
        import pwd
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);native=root/'native.conf';native.write_text('native source')
            target=root/'policy.conf';target.write_text('previous policy');calls=[]
            rendered=dict(content='validated policy',native_path=native,native_sha256=sha(native))
            def validate(arguments,**kwargs):
                self.assertEqual('previous policy',target.read_text());calls.append('validated')
            def publish(content,permissions,group):
                self.assertEqual(['validated'],calls);calls.append('published');write(target,content,permissions,group=group)
            with patch('clamshield.native_acl_runtime.RUNTIME',root),patch('clamshield.native_acl_runtime.POLICY',target), \
                    patch('clamshield.native_acl_runtime.candidate',return_value=rendered),patch('clamshield.native_acl_runtime.verify_selector'), \
                    patch('clamshield.native_acl_runtime.bounded',side_effect=validate):
                prepare(rbl_zones=['psbl.surriel.com'],rbl_revision='a'*64,publish=publish)
            self.assertEqual(['validated','published'],calls);self.assertEqual('validated policy',target.read_text())
            self.assertEqual(0o640,target.stat().st_mode&0o777);self.assertEqual(pwd.getpwnam('Debian-exim').pw_gid,target.stat().st_gid)
            with patch('clamshield.native_acl_runtime.RUNTIME',root),patch('clamshield.native_acl_runtime.POLICY',target), \
                    patch('clamshield.native_acl_runtime.candidate',return_value=rendered|dict(content='not published')), \
                    patch('clamshield.native_acl_runtime.bounded'),patch('clamshield.native_acl_runtime.verify_selector'),self.assertRaises(EngineError):
                prepare(rbl_revision='a'*64,publish=lambda *_:None)
            self.assertEqual('validated policy',target.read_text())

    def test_preparation_publishes_only_after_candidate_validation(self):
        from clamshield.mail_adapter import sha
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);native=root/'native.conf';native.write_text('native source')
            target=root/'policy.conf';target.write_text('previous policy')
            rendered=dict(content='new reviewed policy',native_path=native,native_sha256=sha(native))
            def validate(arguments,**kwargs):
                self.assertEqual('previous policy',target.read_text())
                self.assertEqual(rendered['content'],Path(arguments[2]).read_text())
            with patch('clamshield.native_acl_runtime.RUNTIME',root),patch('clamshield.native_acl_runtime.POLICY',target), \
                 patch('clamshield.native_acl_runtime.candidate',return_value=rendered) as render_candidate, \
                 patch('clamshield.native_acl_runtime.verify_selector'),patch('clamshield.native_acl_runtime.bounded',side_effect=validate):
                result=prepare(rbl_zones=['zen.spamhaus.org'],rbl_revision='a'*64)
                render_candidate.assert_called_once_with(rbl_zones=['zen.spamhaus.org'],rbl_revision='a'*64)
            self.assertEqual('new reviewed policy',target.read_text())
            import pwd
            self.assertEqual(0o640,target.stat().st_mode&0o777)
            self.assertEqual(pwd.getpwnam('Debian-exim').pw_gid,target.stat().st_gid)
            self.assertEqual(sha(target),result['policy_sha256'])
            rendered['content']='invalid replacement'
            with patch('clamshield.native_acl_runtime.RUNTIME',root),patch('clamshield.native_acl_runtime.POLICY',target), \
                 patch('clamshield.native_acl_runtime.candidate',return_value=rendered), \
                 patch('clamshield.native_acl_runtime.bounded',side_effect=EngineError('Invalid config')),self.assertRaises(EngineError):
                prepare()
            self.assertEqual('new reviewed policy',target.read_text())

    def test_known_vendor_reload_and_own_override_are_supported(self):
        text=VENDOR+'\n# '+str(GUARD)+'\nExecReload=\nExecReload=kill -HUP $MAINPID\n'
        with patch('clamshield.native_acl_runtime.bounded',return_value=Mock(stdout=text.encode())):
            verify_unit(GUARD)

    def test_unknown_vendor_or_administrator_reload_is_not_overridden(self):
        for text in (VENDOR.replace('kill -HUP','kill -USR1'),
                     VENDOR+'\n# /etc/systemd/system/exim4.service.d/admin.conf\nExecReload=/usr/local/bin/custom\n',
                     VENDOR+'\n# /etc/systemd/system/exim4.service.d/admin.conf\n ExecReload = /usr/local/bin/custom\n',
                     VENDOR.replace('/usr/lib/systemd/system/exim4.service','/etc/systemd/system/exim4.service')):
            with self.subTest(text=text),patch('clamshield.native_acl_runtime.bounded',return_value=Mock(stdout=text.encode())),self.assertRaises(Conflict):
                verify_unit(GUARD)

    def test_selector_has_independent_native_and_offline_fallbacks(self):
        text=selector_text()
        self.assertIn('.include_if_exists /run/clamshield-exim/policy.conf',text)
        self.assertIn('.include_if_exists /run/clamshield-exim/native.conf',text)
        self.assertIn('.include /var/lib/exim4/config.autogenerated',text)
        self.assertEqual(2,text.count('.ifndef CLAMSHIELD_NATIVE_CONFIG_INCLUDED'))

    def test_foreign_or_edited_native_default_is_never_adopted(self):
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'exim4.conf'
            with patch('clamshield.native_acl_runtime.DEFAULT',target):
                self.assertFalse(verify_selector(allow_absent=True))
                target.write_text('administrator native config\n')
                with self.assertRaises(Conflict):verify_selector(allow_absent=True)
                self.assertEqual('administrator native config\n',target.read_text())
