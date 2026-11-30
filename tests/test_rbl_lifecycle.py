from contextlib import contextmanager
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


if __name__=='__main__':unittest.main()
