from copy import deepcopy
import json
import unittest
from unittest.mock import Mock,patch

from clamshield.errors import AccessDenied,ClamShieldError,Conflict,EngineError
from clamshield.mail_integration import MailIntegration
from clamshield.rbl_meta_replay import Replay
from clamshield.rbl_native import NativePolicy
from clamshield.rbl_sa import ZONES
from clamshield.rbl_uri_rules import UriRules
from clamshield.rbl_verification import FILENAME,RblVerification
from clamshield.spamassassin import SpamAssassinControls
from test_rbl_decision import policy
from test_rbl_inventory import catalog,exim_lists,rule
from test_rbl_runtime import FixtureRuntime
import test_rbl_transition as transition_fixtures


class VerificationTests(unittest.TestCase):
    setUp_base=transition_fixtures.TransitionTests.setUp
    prepare=transition_fixtures.TransitionTests.prepare
    apply=transition_fixtures.TransitionTests.apply

    def setUp(self):
        self.setUp_base()
        # Keep the real nonblocking lock, but bind preparation to private
        # configuration rather than /etc/clamshield/spamassassin.
        self.spam_controls=SpamAssassinControls(self.settings,base=self.root/'spamassassin')
        private_base=self.spam_controls.base
        class FixtureControls(SpamAssassinControls):
            def __init__(self,settings):super().__init__(settings,base=private_base)
        replacement=patch('clamshield.spamassassin.SpamAssassinControls',FixtureControls)
        replacement.start();self.addCleanup(replacement.stop)
        self.saved=self.store.save(self.saved['policy'],expected_revision=self.saved['revision'],credentials={'spamrats':'original-fixture-key'})
        self.apply(self.prepare());runtime=FixtureRuntime(self.settings)
        raw=catalog();raw['dns_query_blocked']=dict.fromkeys(ZONES,1);self.raw=raw
        preview,zones=exim_lists('psbl.surriel.com')
        runtime.observed['files'][str(runtime.native_list)]='e'*64
        for replacement in (patch('clamshield.rbl_runtime.inspect',side_effect=lambda *a,**k:deepcopy(self.raw)),
                patch.object(runtime,'native_lists',return_value=(preview,list(zones),'e'*64))):
            replacement.start();self.addCleanup(replacement.stop)
        plans={scope:Replay(raw).plan for scope in ('native','owned')}
        uri={scope:UriRules.from_catalog(raw).plan for scope in ('native','owned')}
        runtime.activate(expected_revision=self.saved['revision'],zones=list(zones),replay=plans,uri=uri,native_policy=NativePolicy.from_inventory(preview).plan)
        self.controller.runtime=runtime;self.runtime=runtime
        self.applied=self.read_applied();self.initial_probes=runtime.probes
        self.draft=self.store.save(policy('spamcop'),expected_revision=self.saved['revision'],credentials={'spamrats':'new-draft-key'})
        self.draft_bytes=(self.state/'rbl-settings.json').read_bytes()
        self.manager=RblVerification(self.settings);self.manager.controller=self.controller

    def read_applied(self):
        with self.store.locked() as directory:return self.runtime._read(directory)

    def pending(self):self.runtime.suspend();return self.manager.request()

    def test_request_is_idempotent_private_and_cannot_expose_keys_or_binding(self):
        first=self.pending();second=self.manager.request()
        self.assertEqual(first,second);self.assertEqual('pending',first['state'])
        self.assertNotIn('binding',first)
        for secret in ('original-fixture-key','new-draft-key'):self.assertNotIn(secret,json.dumps(first))
        self.assertEqual(0o600,(self.state/FILENAME).stat().st_mode&0o777)

    def test_one_attempt_reverifies_old_selection_and_preserves_newer_draft(self):
        self.pending()
        with patch('clamshield.rbl_runtime.RblAccess.require') as controls:result=self.manager.once()
        controls.assert_not_called();self.assertTrue(result['verified']);self.assertEqual('complete',result['state'])
        current=self.read_applied();self.assertEqual(self.saved['revision'],current['revision'])
        self.assertEqual(self.applied['record'],current['record']);self.assertEqual(self.applied['applied_at'],current['applied_at'])
        self.assertEqual(self.draft_bytes,(self.state/'rbl-settings.json').read_bytes());self.assertEqual(self.initial_probes+1,self.runtime.probes)
        self.assertIsNone(self.manager.once());self.assertEqual(self.initial_probes+1,self.runtime.probes)

    def test_failure_is_sanitized_and_never_automatically_retried(self):
        first=self.pending()
        def fail():raise EngineError('original-fixture-key private diagnostic')
        self.runtime.during_probe=fail;result=self.manager.once();self.assertFalse(result['verified'])
        self.assertEqual('review',result['state']);self.assertNotIn('original-fixture-key',json.dumps(result))
        count=self.runtime.probes
        self.assertIsNone(self.manager.once());self.assertEqual(count,self.runtime.probes)
        self.assertEqual(first['token'],self.manager.request()['token']);self.assertEqual('review',self.manager.status()['state'])
        self.runtime.during_probe=lambda:None
        retried=self.manager.retry(token=first['token'],revision=first['revision'],authorize=lambda:None)
        self.assertTrue(retried['verified']);self.assertNotEqual(first['token'],retried['token'])
        with self.assertRaises(Conflict):self.manager.retry(token=first['token'],revision=first['revision'],authorize=lambda:None)

    def test_interruption_is_recorded_without_replaying_the_probe(self):
        request=self.pending()
        def interrupted():raise KeyboardInterrupt()
        self.runtime.during_probe=interrupted
        with self.assertRaises(KeyboardInterrupt):self.manager.once()
        self.assertEqual('attesting',self.manager.status()['state']);count=self.runtime.probes
        result=self.manager.once();self.assertEqual('interrupted',result['reason']);self.assertEqual(count,self.runtime.probes)
        self.assertIsNone(self.manager.once());self.assertEqual(count,self.runtime.probes)
        self.runtime.during_probe=lambda:None
        self.assertTrue(self.manager.retry(token=request['token'],revision=request['revision'],authorize=lambda:None)['verified'])

    def test_busy_mail_and_spam_locks_do_not_start_an_attempt_or_hold_the_other_lock(self):
        self.pending()
        for lock in (MailIntegration(self.settings,None,None).locked,self.spam_controls.locked):
            with lock():self.assertIsNone(self.manager.once())
            self.assertEqual('pending',self.manager.status()['state']);self.assertIsNone(self.manager.status()['started'])
        self.assertEqual(self.initial_probes,self.runtime.probes);self.assertTrue(self.manager.once()['verified'])

    def test_existing_service_job_waits_without_probe_or_restart(self):
        self.pending()
        with patch.object(self.controller,'services',side_effect=Conflict('Existing service transition')):
            self.assertIsNone(self.manager.once())
        status=self.manager.status();self.assertEqual('pending',status['state']);self.assertEqual('waiting-services',status['reason'])
        self.assertIsNone(status['started']);self.assertEqual(self.initial_probes,self.runtime.probes)
        self.assertTrue(self.manager.once()['verified'])

    def test_installation_gate_defers_without_replaying_or_changing_choices(self):
        self.pending();gate=self.state/'install-pending.json';gate.write_text('{}')
        self.assertIsNone(self.manager.once());self.assertEqual('pending',self.manager.status()['state'])
        self.assertEqual(self.initial_probes,self.runtime.probes);gate.unlink()
        self.assertTrue(self.manager.once()['verified'])

    def test_restore_cancels_old_request_without_starting_services_or_probes(self):
        self.pending();self.controller.restore();count=self.runtime.probes
        result=self.manager.once();self.assertTrue(result['cancelled']);self.assertEqual('cancelled',result['state'])
        self.assertEqual(count,self.runtime.probes);self.assertIsNone(self.manager.once())
        self.assertEqual(self.draft_bytes,(self.state/'rbl-settings.json').read_bytes())

    def test_changed_uri_predicate_requires_review_before_any_probe(self):
        self.pending();changed=rule('NEW_URI',[0,1.5,0,1.8],uri=dict(zone='zen.spamhaus.org',type='A',is_rhsbl=0,
            subtest='2130706434-2130706434'),flags='net a')
        self.raw['rules'].append(changed)
        result=self.manager.once();self.assertFalse(result['verified']);self.assertEqual('review',result['state'])
        self.assertEqual(self.initial_probes,self.runtime.probes);self.assertEqual('review',self.read_applied()['state'])

    def test_changed_draft_during_probe_is_retained_and_cannot_publish(self):
        self.pending()
        def changed():self.store.save(self.draft['policy'],expected_revision=self.draft['revision'],credentials={'spamrats':'changed-during-probe'})
        self.runtime.during_probe=changed
        result=self.manager.once();self.assertFalse(result['verified']);self.assertEqual('review',self.read_applied()['state'])
        self.assertNotEqual(self.draft['revision'],self.store.read()['revision'])
        self.assertNotEqual(self.draft_bytes,(self.state/'rbl-settings.json').read_bytes())

    def test_revoked_authorization_after_probe_cannot_publish_or_trigger_background_retry(self):
        request=self.pending()
        self.runtime.during_probe=lambda:(_ for _ in ()).throw(EngineError('Initial failure'))
        self.manager.once();self.runtime.during_probe=lambda:None;before=self.runtime.probes
        def authorize():
            if self.runtime.probes>before:raise AccessDenied('Actor recreated')
        result=self.manager.retry(token=request['token'],revision=request['revision'],authorize=authorize)
        self.assertEqual('authorization-changed',result['reason']);self.assertEqual('review',self.read_applied()['state'])
        count=self.runtime.probes;self.assertIsNone(self.manager.once());self.assertEqual(count,self.runtime.probes)

    def test_native_service_identity_change_is_observed_and_reverified_once(self):
        self.assertIsNone(self.manager.once());self.assertEqual('complete',self.manager.status()['state'])
        self.runtime.observed['native']['pid']=9876
        with patch('clamshield.rbl_verification.INTERVAL',0):result=self.manager.once()
        self.assertTrue(result['verified']);self.assertEqual(9876,self.read_applied()['proof']['native']['pid'])
        self.assertEqual(self.draft_bytes,(self.state/'rbl-settings.json').read_bytes())

    def test_corrupt_metadata_is_not_adopted_as_verified_state(self):
        self.pending();value=self.manager.read();value['reason']=[];self.manager.save(value)
        with self.assertRaises(ClamShieldError):self.manager.status()

    def test_maintenance_records_one_sanitized_failure_before_other_work(self):
        from clamshield.maintenance import Maintenance
        self.pending();audit=Mock()
        self.runtime.during_probe=lambda:(_ for _ in ()).throw(EngineError('original-fixture-key private failure'))
        with patch('clamshield.rbl_verification.RblVerification',return_value=self.manager):
            result=Maintenance(self.settings,audit,None).once()
        self.assertEqual(dict(worked=True,rbl_verification='review'),result)
        self.assertEqual('rbl.verification_failed',audit.audit.call_args.args[1]);audit.notify.assert_called_once()
        self.assertNotIn('original-fixture-key',str(audit.mock_calls));audit.claim_task.assert_not_called()
        self.assertIsNone(self.manager.once())

    def test_maintenance_retires_restored_request_without_error_notification(self):
        from clamshield.maintenance import Maintenance
        self.pending();self.controller.restore();audit=Mock()
        with patch('clamshield.rbl_verification.RblVerification',return_value=self.manager):
            result=Maintenance(self.settings,audit,None).once()
        self.assertEqual(dict(worked=True,rbl_verification='cancelled'),result)
        self.assertEqual('rbl.verification_cancelled',audit.audit.call_args.args[1]);audit.notify.assert_not_called()


if __name__=='__main__':unittest.main()
