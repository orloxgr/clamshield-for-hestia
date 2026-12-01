from copy import deepcopy
import json
from unittest import TestCase
from unittest.mock import patch
from clamshield.errors import ClamShieldError,Conflict,AccessDenied
from clamshield.rbl_setup import apply
from clamshield.rbl_install import RblInstall,FILE
from clamshield.rbl_settings import public
import test_rbl_transition as fixtures
from test_rbl_inventory import catalog,rule

class SetupTests(TestCase):
    setUp=fixtures.TransitionTests.setUp

    def test_one_save_flow_tests_access_then_applies_with_authorization(self):
        with patch('clamshield.rbl_setup.RblTransition',return_value=self.controller),patch('clamshield.rbl_setup.RblAccess') as factory:
            factory.return_value.current.return_value=False
            factory.return_value.test.return_value={'state':'passed'}
            checked=[]
            result=apply(self.settings,self.saved['revision'],authorize=lambda:checked.append(True),reviewer={'actor':'admin','identity':'generation'})
            self.assertTrue(result['verified']);self.assertGreater(len(checked),3)
            factory.return_value.test.assert_called_once_with('psbl',expected_revision=self.saved['revision'],acknowledged=True)
            self.assertEqual(['restart-native','restart-owned','reload-exim'],self.controller.actions)

    def test_failure_or_revocation_never_prepares_or_restarts_and_does_not_retry(self):
        with patch('clamshield.rbl_setup.RblTransition') as controller,patch('clamshield.rbl_setup.RblAccess') as access:
            access.return_value.current.return_value=False;access.return_value.test.return_value={'state':'failed'}
            with self.assertRaisesRegex(ClamShieldError,'PSBL'):apply(self.settings,self.saved['revision'])
            controller.assert_not_called();self.assertEqual(1,access.return_value.test.call_count)
            access.reset_mock()
            with self.assertRaises(AccessDenied):apply(self.settings,self.saved['revision'],authorize=lambda:(_ for _ in ()).throw(AccessDenied('recreated')))
            access.return_value.test.assert_not_called();controller.assert_not_called()

    def test_stale_saved_job_cannot_apply_newer_settings(self):
        self.store.save(self.saved['policy'],expected_revision=self.saved['revision'])
        with patch('clamshield.rbl_setup.RblAccess') as access,self.assertRaises(Conflict):apply(self.settings,self.saved['revision'])
        access.return_value.test.assert_not_called();self.assertEqual([],self.controller.actions)

class InstallerTests(TestCase):
    setUp=fixtures.TransitionTests.setUp

    def install(self):
        self.installation=RblInstall(self.settings)
        gate=self.state/'install-pending.json';gate.write_text(json.dumps({'owner':'clamshield','schema':1}));gate.chmod(0o600)
        self.installation.register();gate.unlink()

    def test_existing_saved_choices_are_converted_once_without_defaults_or_history(self):
        self.install();before=(self.state/'rbl-settings.json').read_bytes()
        with patch('clamshield.mail_runtime.mode',return_value='active'),patch('clamshield.rbl_transition.RblTransition.runtime',create=True),patch('clamshield.rbl_install.RblInstall.import_installed') as imported,patch('clamshield.rbl_setup.apply',return_value={'verified':True}) as applied,patch('clamshield.rbl_runtime.RblRuntime.status',return_value={'verified':False}):
            self.assertEqual('complete',self.installation.once()['state']);self.assertIsNone(self.installation.once())
            imported.assert_not_called();applied.assert_called_once_with(self.settings,self.saved['revision'])
        self.assertEqual(before,(self.state/'rbl-settings.json').read_bytes())
        self.assertEqual({'schema','state','requested','finished','issues'},set(self.installation.status()))

    def test_install_conversion_binds_the_published_producer_not_installer_checkout(self):
        self.install();self.installation.source=self.source
        with patch('clamshield.mail_runtime.mode',return_value='active'),patch('clamshield.rbl_runtime.RblRuntime.status',return_value={'verified':False}),patch('clamshield.rbl_setup.apply',return_value={'verified':True}) as applied:
            self.assertEqual('complete',self.installation.once()['state'])
            applied.assert_called_once_with(self.settings,self.saved['revision'],source=self.source)

    def test_failed_or_interrupted_conversion_stops_and_never_resets_on_later_install(self):
        self.install()
        with patch('clamshield.mail_runtime.mode',return_value='active'),patch('clamshield.rbl_runtime.RblRuntime.status',return_value={'verified':False}),patch('clamshield.rbl_setup.apply',side_effect=ClamShieldError('private detail')) as applied:
            self.assertEqual('attention',self.installation.once()['state']);self.assertIsNone(self.installation.once());applied.assert_called_once()
        self.assertNotIn('private detail',(self.state/FILE).read_text())
        gate=self.state/'install-pending.json';gate.write_text(json.dumps({'owner':'clamshield'}));gate.chmod(0o600)
        self.assertEqual('attention',self.installation.register()['state'])

    def test_import_keeps_installed_score_and_unique_key_without_enabling_new_lists(self):
        (self.state/'rbl-settings.json').unlink();self.installation=RblInstall(self.settings)
        raw=catalog(rule('PSBL',[0,3.456,0,3.456],rbl=['check_rbl',['psbl','psbl.surriel.com','127.0.0.2']]))
        with patch('clamshield.rbl_inventory.capture',return_value={'native':raw,'owned':raw,'exim':''}):self.installation.import_installed()
        policy=self.store.read()['policy'];self.assertEqual(3.456,policy['lists']['psbl']['scores']['spam'])
        self.assertEqual(['psbl'],[name for name,row in policy['lists'].items() if row['enabled']])

    def test_unavailable_key_or_score_preserves_native_checks_instead_of_guessing(self):
        (self.state/'rbl-settings.json').unlink();self.installation=RblInstall(self.settings)
        raw=catalog(rule('ZEN',[0,3,0,3],rbl=['check_rbl',['zen','zen.spamhaus.org','127.0.0.2']]))
        with patch('clamshield.rbl_inventory.capture',return_value={'native':raw,'owned':raw,'exim':''}),self.assertRaises(ClamShieldError):self.installation.import_installed()
        self.assertFalse(self.store.read()['policy']['lists']['spamhaus-zen']['enabled'])
        self.assertEqual([],self.controller.actions)
