from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from clamshield.errors import ClamShieldError,Conflict,EngineError
from clamshield.rbl_defaults import FILE,RblDefaults
from clamshield.rbl_inventory import proposal
from test_rbl_decision import policy
import test_rbl_transition as transition_fixtures


class DefaultTests(unittest.TestCase):
    setUp_base=transition_fixtures.TransitionTests.setUp

    def setUp(self):
        self.setUp_base();(self.state/'rbl-settings.json').unlink()
        self.controller.runtime.required.return_value=False
        self.defaults=RblDefaults(self.settings);self.defaults.controller=self.controller
        self.gate=self.state/'install-pending.json';self.gate.write_text(json.dumps(dict(owner='clamshield',schema=1)));self.gate.chmod(0o600)
        self.inventory=dict(owned=dict(lists={'psbl':dict(category_scores={'spam':[0,3.141,0,3.141]})}))
        self.mode=patch('clamshield.mail_runtime.mode',return_value='active');self.mode.start();self.addCleanup(self.mode.stop)
        self.collect=patch('clamshield.rbl_inventory.collect',side_effect=lambda *a,**k:deepcopy(self.inventory))
        self.collector=self.collect.start();self.addCleanup(self.collect.stop)
        self.test=patch('clamshield.rbl_access.RblAccess.test',return_value=dict(state='passed'))
        self.access=self.test.start();self.addCleanup(self.test.stop)

    def fresh(self):
        result=self.defaults.initialize(existing=False);self.gate.unlink();return result

    def test_only_new_installation_selects_psbl_using_installed_scores_and_applies_once(self):
        self.assertEqual('waiting-mail',self.fresh()['state']);self.assertIsNone(self.store.read())
        result=self.defaults.once();self.assertEqual('complete',result['state'])
        draft=self.store.read();self.assertEqual(3.141,draft['policy']['lists']['psbl']['scores']['spam'])
        self.assertEqual(['psbl'],[name for name,row in draft['policy']['lists'].items() if row['enabled']])
        self.assertEqual(2,draft['policy']['lists']['spamrats-spam']['scores']['spam'])
        self.assertEqual(['restart-native','restart-owned','reload-exim'],self.controller.actions)
        self.access.assert_called_once_with('psbl',expected_revision=draft['revision'],acknowledged=True)
        before=(self.state/'rbl-settings.json').read_bytes();self.assertIsNone(self.defaults.once())
        self.assertEqual(before,(self.state/'rbl-settings.json').read_bytes())

    def test_legacy_with_missing_draft_remains_legacy_across_updates(self):
        first=self.defaults.initialize(existing=True);self.assertEqual('legacy',first['state'])
        self.assertEqual(first,self.defaults.initialize(existing=False));self.gate.unlink()
        self.assertIsNone(self.defaults.once());self.assertIsNone(self.store.read())
        self.access.assert_not_called();self.collector.assert_not_called();self.assertEqual([],self.controller.actions)

    def test_existing_choices_and_keys_override_new_installation_guess(self):
        draft=self.store.initialize(policy('psbl'))
        self.store.save(draft['policy'],expected_revision=draft['revision'],credentials={'spamrats':'saved-fixture-key'})
        before=(self.state/'rbl-settings.json').read_bytes()
        self.assertEqual('legacy',self.defaults.initialize(existing=False)['state']);self.gate.unlink()
        self.assertIsNone(self.defaults.once());self.assertEqual(before,(self.state/'rbl-settings.json').read_bytes())
        self.access.assert_not_called()

    def test_root_install_gate_is_required_and_fresh_intent_survives_installer_retry(self):
        self.gate.unlink()
        with self.assertRaises(Conflict):self.defaults.initialize(existing=False)
        self.assertEqual('not-recorded',self.defaults.status()['state'])
        self.gate.write_text(json.dumps(dict(owner='clamshield',schema=1)));self.gate.chmod(0o600)
        first=self.defaults.initialize(existing=False)
        self.assertEqual(first,self.defaults.initialize(existing=True));self.assertIsNone(self.defaults.once())
        self.assertIsNone(self.store.read());self.assertEqual([],self.controller.actions)

    def test_mail_and_services_wait_before_any_access_query_or_attempt(self):
        self.fresh()
        with patch('clamshield.mail_runtime.mode',return_value='disabled'):self.assertIsNone(self.defaults.once())
        with patch.object(self.controller,'services',side_effect=Conflict('Service job')):self.assertIsNone(self.defaults.once())
        self.assertIsNone(self.defaults.status()['started']);self.access.assert_not_called();self.collector.assert_not_called()
        self.assertEqual('complete',self.defaults.once()['state'])

    def test_access_failure_stops_without_auto_retry_or_reset_on_update(self):
        self.fresh();self.access.return_value=dict(state='failed')
        failed=self.defaults.once();self.assertEqual('review',failed['state']);self.assertEqual([],self.controller.actions)
        self.assertIsNone(self.defaults.once());self.access.assert_called_once()
        self.gate.write_text(json.dumps(dict(owner='clamshield',schema=1)));self.gate.chmod(0o600)
        self.assertEqual('review',self.defaults.initialize(existing=True)['state']);self.access.assert_called_once()

    def test_interrupted_attempt_is_observed_without_replaying_provider_query(self):
        self.fresh();self.access.side_effect=KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):self.defaults.once()
        self.assertEqual('attempting',self.defaults.status()['state'])
        result=self.defaults.once();self.assertEqual('interrupted',result['reason'])
        self.assertIsNone(self.defaults.once());self.access.assert_called_once();self.assertEqual([],self.controller.actions)

    def test_draft_edits_and_explicit_operation_cancel_automatic_defaults(self):
        self.fresh();initialized=self.defaults.initialize_draft(proposal(self.inventory['owned'],fresh=True))
        saved=self.store.save(policy('spamcop'),expected_revision=initialized['draft']['revision'])
        result=self.defaults.once();self.assertEqual('cancelled',result['state'])
        self.assertEqual(saved,self.store.read());self.access.assert_not_called();self.assertEqual([],self.controller.actions)

    def test_manual_pending_operation_cancels_without_creating_a_draft(self):
        self.fresh();self.assertEqual('cancelled',self.defaults.once(manual_pending=True)['state'])
        self.assertIsNone(self.store.read());self.access.assert_not_called()

    def test_draft_created_by_user_during_inventory_is_not_adopted_as_auto_default(self):
        self.fresh()
        def changed(*args,**kwargs):self.store.initialize(policy('psbl'));return deepcopy(self.inventory)
        self.collector.side_effect=changed
        result=self.defaults.once();self.assertEqual('cancelled',result['state']);self.access.assert_not_called()

    def test_ui_prepared_fresh_preset_can_be_applied_later_when_mail_is_ready(self):
        self.fresh();created=self.defaults.initialize_draft(proposal(self.inventory['owned'],fresh=True))
        self.assertTrue(created['created']);self.assertEqual('pending',self.defaults.status()['state'])
        with patch('clamshield.mail_runtime.mode',return_value='disabled'):self.assertIsNone(self.defaults.once())
        self.assertEqual('complete',self.defaults.once()['state']);self.assertEqual(created['draft'],self.store.read())

    def test_failure_after_service_intent_is_sanitized_and_not_replayed(self):
        self.fresh();self.controller.fail='native';result=self.defaults.once()
        self.assertEqual('review',result['state']);self.assertEqual(['restart-native'],self.controller.actions)
        self.assertIsNone(self.defaults.once());self.assertEqual(['restart-native'],self.controller.actions)
        self.assertNotIn('Private diagnostic',json.dumps(result));self.assertIsNotNone(self.store.read())

    def test_corrupt_initialization_is_not_new_installation_permission(self):
        self.fresh();value=json.loads((self.state/FILE).read_text());value['state']=[]
        (self.state/FILE).write_text(json.dumps(value));(self.state/FILE).chmod(0o600)
        with self.assertRaises(ClamShieldError):self.defaults.once()
        self.access.assert_not_called();self.assertEqual([],self.controller.actions)

    def test_maintenance_records_verified_fresh_setup_without_an_error_notification(self):
        from clamshield.maintenance import Maintenance
        from clamshield.store import Store
        self.fresh();audit=Store(self.state/'state.sqlite3')
        with patch('clamshield.rbl_defaults.RblDefaults',return_value=self.defaults):
            result=Maintenance(self.settings,audit,None).once()
        self.assertEqual(dict(worked=True,rbl_initialization='complete'),result)
        with audit.connection() as db:
            rows=[dict(row) for row in db.execute("SELECT action,detail FROM audit WHERE subject='rbl-initialization'")]
            self.assertEqual(0,db.execute('SELECT count(*) FROM notifications').fetchone()[0])
        self.assertEqual(1,len(rows));self.assertEqual('rbl.initialization_complete',rows[0]['action'])
        self.assertEqual('setup-applied',json.loads(rows[0]['detail'])['reason'])

    def test_maintenance_preserves_queued_manual_restore_instead_of_starting_defaults(self):
        from clamshield.maintenance import Maintenance
        from clamshield.store import Store
        self.fresh();audit=Store(self.state/'state.sqlite3')
        task=audit.enqueue_task(dict(actor='admin',owner='admin',identity='fixture-generation'),'rbl-restore',{})
        with patch('clamshield.rbl_defaults.RblDefaults',return_value=self.defaults):
            result=Maintenance(self.settings,audit,None).once()
        self.assertEqual(dict(worked=True,rbl_initialization='cancelled'),result)
        with audit.connection() as db:self.assertEqual('queued',db.execute('SELECT status FROM maintenance WHERE id=?',(task,)).fetchone()[0])
        self.access.assert_not_called();self.assertIsNone(self.store.read())


if __name__=='__main__':unittest.main()
