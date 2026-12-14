from contextlib import contextmanager,nullcontext
from copy import deepcopy
import time
import unittest
from unittest.mock import Mock,patch

from clamshield.errors import Conflict,EngineError
from clamshield.mail_runtime import state
import test_mail_integration as integration_fixtures


class RblDetachTests(unittest.TestCase):
    setUp=integration_fixtures.IntegrationTests.setUp

    def rbl(self,phase='active'):
        value=Mock();value.phase=phase;value.held=False;value.events=[]
        value.read.side_effect=lambda:dict(state=value.phase) if value.phase else None
        value.runtime.required.side_effect=lambda:value.phase in ('active','review')
        def restore():
            self.assertTrue(all(row['active'] for row in self.controller.units.values()))
            self.assertTrue(self.macro.exists());value.events.append('restored');value.phase='restored'
        value.restore.side_effect=restore
        @contextmanager
        def locked():
            value.held=True
            try:yield
            finally:value.held=False
        value.locked.side_effect=locked
        return value

    def test_rbl_restore_precedes_drain_detachment_and_service_stop(self):
        self.controller.enable();rbl=self.rbl();drain=self.controller.drain;phase=self.controller.phase
        def checked_drain(**fields):
            self.assertEqual(['restored'],rbl.events);self.assertTrue(rbl.held);return drain(**fields)
        def checked_phase(transaction,value):
            if value in ('detaching','stopping'):self.assertTrue(rbl.held)
            return phase(transaction,value)
        self.controller.drain=checked_drain;self.controller.phase=checked_phase
        with patch('clamshield.mail_integration.RblTransition',return_value=rbl):result=self.controller.disable()
        self.assertFalse(result['enabled']);rbl.restore.assert_called_once()
        self.assertFalse(self.macro.exists());self.assertTrue(all(not row['active'] for row in self.controller.units.values()))

    def test_prepared_review_is_retired_but_already_restored_state_is_not_replayed(self):
        self.controller.enable();rbl=self.rbl('prepared')
        with patch('clamshield.mail_integration.RblTransition',return_value=rbl):self.controller.disable()
        rbl.restore.assert_called_once();rbl.restore.reset_mock()
        with patch('clamshield.mail_integration.RblTransition',return_value=rbl):self.controller.disable()
        rbl.restore.assert_not_called()

    def test_restore_failure_preserves_active_mail_hook_units_and_journal_state(self):
        self.controller.enable();rbl=self.rbl();rbl.restore.side_effect=EngineError('RBL restoration requires review')
        before=self.macro.read_bytes();units=deepcopy(self.controller.units);restarts=self.controller.restarts
        with patch('clamshield.mail_integration.RblTransition',return_value=rbl),self.assertRaises(EngineError):self.controller.disable()
        self.assertEqual(before,self.macro.read_bytes());self.assertEqual(units,self.controller.units)
        self.assertEqual(restarts,self.controller.restarts);self.assertFalse(self.controller.journal.exists())
        self.assertEqual('active',state(self.settings)['phase'])

    def test_concurrent_new_rbl_state_is_refused_under_the_detachment_lock(self):
        self.controller.enable();rbl=self.rbl();original=rbl.locked.side_effect
        @contextmanager
        def raced():
            with original():rbl.phase='active';yield
        rbl.locked.side_effect=raced;units=deepcopy(self.controller.units)
        with patch('clamshield.mail_integration.RblTransition',return_value=rbl),self.assertRaises(Conflict):self.controller.disable()
        self.assertTrue(self.macro.exists());self.assertEqual(units,self.controller.units);self.assertFalse(self.controller.journal.exists())

    def test_untracked_rbl_files_prevent_detachment_without_being_deleted(self):
        self.controller.enable();rbl=self.rbl(None);rbl.runtime.required.return_value=True;rbl.runtime.required.side_effect=None
        rbl.restore.side_effect=None;rbl.restore.return_value={'restored':False}
        with patch('clamshield.mail_integration.RblTransition',return_value=rbl),self.assertRaises(Conflict):self.controller.disable()
        self.assertTrue(self.macro.exists());self.assertTrue(all(row['active'] for row in self.controller.units.values()))

    def test_committed_disable_recovery_restores_rbl_before_finishing_detachment(self):
        self.controller.enable();transaction=self.controller.begin('disable')
        target=dict(state(self.settings),phase='disabled',disabled_at=time.time(),runtime={})
        self.controller.commit(transaction,target);rbl=self.rbl()
        with patch('clamshield.mail_integration.RblTransition',return_value=rbl):result=self.controller.recover()
        self.assertEqual({'recovered':True,'completed':'disable'},result);rbl.restore.assert_called_once()
        self.assertFalse(self.macro.exists());self.assertFalse(self.controller.journal.exists())

    def test_refresh_recovery_leaves_rbl_lock_available_to_native_startup(self):
        self.controller.enable();self.controller.bad_ready=True
        with self.assertRaises(EngineError):self.controller.refresh()
        self.controller.bad_ready=False;rbl=self.rbl()
        original=self.controller.restart_native
        def restart():
            self.assertFalse(rbl.held,'native startup must be able to acquire its own RBL lock')
            return original()
        self.controller.restart_native=restart
        with patch('clamshield.mail_integration.RblTransition',return_value=rbl):result=self.controller.recover()
        self.assertEqual({'recovered':True,'completed':'refresh'},result)
        rbl.locked.assert_not_called();rbl.restore.assert_not_called()

    def test_invalid_mail_recovery_journal_cannot_invoke_rbl_restoration(self):
        self.controller.enable();self.controller.journal.write_text('{}');rbl=self.rbl()
        with patch('clamshield.mail_integration.RblTransition',return_value=rbl),self.assertRaises(EngineError):self.controller.recover()
        rbl.restore.assert_not_called();self.assertTrue(self.macro.exists())

    def test_root_uninstaller_detachment_uses_the_same_rbl_restore_order(self):
        from clamshield.installation import Installation
        self.controller.enable();rbl=self.rbl()
        with patch('clamshield.mail_integration.RblTransition',return_value=rbl), \
                patch('clamshield.mail_integration.MailIntegration',return_value=self.controller):
            result=Installation(self.settings).detach_mail()
        self.assertFalse(result['enabled']);rbl.restore.assert_called_once()
        self.assertFalse(self.macro.exists());self.assertFalse(self.guard.exists());self.assertFalse(self.default.exists())

    def test_native_startup_passes_the_applied_recipe_through_the_controlled_publisher(self):
        self.controller.enable();runtime=self.settings.state/'native-runtime';runtime.mkdir()
        rbl=Mock();rbl.options=dict(rbl_zones=['psbl.surriel.com'],rbl_revision='a'*64)
        rbl.result.return_value=dict(rbl_revision='a'*64)
        with patch('clamshield.mail_integration.HOOK_RUNTIME',runtime), \
                patch('clamshield.mail_integration.HOOK_INCLUDE',runtime/'hook.conf'), \
                patch.object(self.controller,'guard',return_value={'guarded':True}) as guard, \
                patch('clamshield.rbl_startup.RblStartup') as startup, \
                patch('clamshield.native_acl_runtime.clear_policy') as clear, \
                patch('clamshield.native_acl_runtime.prepare',return_value={'policy_sha256':'b'*64}) as prepare:
            startup.return_value.guarded.return_value=nullcontext(rbl)
            result=self.controller.startup()
        prepare.assert_called_once_with(**rbl.options,publish=rbl.publish,library=self.controller.runtime_files()[0]);clear.assert_not_called();rbl.clear.assert_not_called()
        rbl.request_verification.assert_not_called()
        guard.assert_called_once_with(check_configuration=False,startup=True)
        self.assertTrue(result['hook_enabled']);self.assertNotIn('rbl_verification_required',result)
        self.assertTrue((runtime/'hook.conf').exists())

    def test_failed_native_startup_clears_via_rbl_ownership_without_generic_deletion(self):
        self.controller.enable();runtime=self.settings.state/'native-runtime';runtime.mkdir();rbl=Mock();rbl.options={}
        with patch('clamshield.mail_integration.HOOK_RUNTIME',runtime), \
                patch('clamshield.mail_integration.HOOK_INCLUDE',runtime/'hook.conf'), \
                patch.object(self.controller,'guard',return_value={'guarded':True}), \
                patch('clamshield.rbl_startup.RblStartup') as startup, \
                patch('clamshield.native_acl_runtime.clear_policy') as clear, \
                patch('clamshield.native_acl_runtime.prepare',side_effect=EngineError('private failure')) as prepare:
            startup.return_value.guarded.return_value=nullcontext(rbl)
            result=self.controller.startup()
        self.assertFalse(result['hook_enabled']);rbl.clear.assert_called_once();clear.assert_not_called()
        rbl.request_verification.assert_not_called()
        prepare.assert_called_once_with(**rbl.options,publish=rbl.publish,library=self.controller.runtime_files()[0])
        self.assertFalse((runtime/'hook.conf').exists());self.assertNotIn('private failure',str(result))

    def test_obsolete_verification_failure_cannot_disable_the_native_hook(self):
        self.controller.enable();runtime=self.settings.state/'native-runtime';runtime.mkdir();rbl=Mock();rbl.options={}
        rbl.result.return_value={}
        rbl.request_verification.side_effect=EngineError('private request failure')
        with patch('clamshield.mail_integration.HOOK_RUNTIME',runtime), \
                patch('clamshield.mail_integration.HOOK_INCLUDE',runtime/'hook.conf'), \
                patch.object(self.controller,'guard',return_value={'guarded':True}), \
                patch('clamshield.rbl_startup.RblStartup') as startup, \
                patch('clamshield.native_acl_runtime.clear_policy') as clear, \
                patch('clamshield.native_acl_runtime.prepare',return_value={}):
            startup.return_value.guarded.return_value=nullcontext(rbl)
            result=self.controller.startup()
        self.assertTrue(result['hook_enabled']);rbl.clear.assert_not_called();clear.assert_not_called()
        rbl.request_verification.assert_not_called()
        self.assertTrue((runtime/'hook.conf').exists());self.assertNotIn('private request failure',str(result))


if __name__=='__main__':unittest.main()
