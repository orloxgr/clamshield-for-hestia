from copy import deepcopy
import json
import unittest
from unittest.mock import Mock,patch

import test_mail_policy as fixtures
from clamshield.application import Application
from clamshield.errors import AccessDenied,ClamShieldError,Conflict
from clamshield.rbl_controls import RblControls
from clamshield.rbl_settings import RblSettings
from clamshield.spamassassin import DEFAULTS
from test_rbl_decision import policy


class ControlTests(unittest.TestCase):
    setUp=fixtures.MailPolicyTests.setUp
    call=fixtures.MailPolicyTests.call

    def app(self):return Application(self.settings,self.store,self.native)
    def request(self,action,**fields):return self.app().dispatch(dict(actor='admin',action=action,**fields))
    def initialize(self):return RblSettings(self.settings).initialize(policy('psbl'))

    def test_all_rbl_root_actions_reject_tenants_and_forged_admin_fields_before_io(self):
        with patch('clamshield.rbl_controls.RblControls') as controls:
            for action in ('rbl-observations','rbl-save-apply','rbl-status','rbl-draft-create','rbl-save','rbl-test-access','rbl-diagnostics','rbl-legacy-save','rbl-migration-review','rbl-key-review','rbl-key-adopt','rbl-transition-status','rbl-prepare','rbl-apply','rbl-restore','rbl-reverify'):
                with self.subTest(action=action),self.assertRaises(AccessDenied):
                    self.app().dispatch(dict(actor='alice',action=action,admin=True,role='admin',credentials={'spamhaus':'fixture-secret'}))
            controls.assert_not_called()

    def test_status_does_not_initialize_or_apply_a_new_setup(self):
        with patch('clamshield.rbl_controls.SpamAssassinControls.configured',return_value=None):
            status=self.request('rbl-status')
        self.assertIsNone(status['draft']);self.assertEqual('not-applied',status['runtime']['state'])
        self.assertTrue(status['activation_available']);self.assertEqual(11,len(status['catalog']))
        self.assertIsNone(RblSettings(self.settings).read())

    def test_unverified_applied_selection_is_retained_and_not_reported_as_legacy(self):
        saved=self.initialize();applied=dict(state='review',revision=saved['revision'],applied_at=1,record=dict(policy=policy('psbl')))
        with patch('clamshield.rbl_controls.RblRuntime._read',return_value=applied), \
                patch('clamshield.rbl_controls.SpamAssassinControls.configured',return_value=None):status=self.request('rbl-status')
        self.assertEqual('review',status['runtime']['state']);self.assertFalse(status['runtime']['verified'])
        self.assertTrue(status['applied_policy']['lists']['psbl']['enabled'])

    def test_draft_creation_uses_installed_weights_and_never_enables_upgrade_defaults(self):
        inventory=dict(owned=dict(lists={'psbl':dict(category_scores={'spam':[0,3.123,0,3.123]})}))
        with patch('clamshield.rbl_controls.collect',return_value=inventory) as collect:
            first=self.request('rbl-draft-create');second=self.request('rbl-draft-create')
        self.assertTrue(first['created']);self.assertFalse(second['created']);collect.assert_called_once()
        self.assertEqual(3.123,first['draft']['policy']['lists']['psbl']['scores']['spam'])
        self.assertFalse(any(row['enabled'] for row in first['draft']['policy']['lists'].values()))

    def test_fresh_installation_api_selects_only_psbl_and_save_supersedes_automatic_setup(self):
        from clamshield.rbl_defaults import RblDefaults
        gate=self.settings.state/'install-pending.json';gate.write_text(json.dumps(dict(owner='clamshield',schema=1)));gate.chmod(0o600)
        with patch('clamshield.rbl_runtime.RblRuntime.required',return_value=False):
            RblDefaults(self.settings).initialize(existing=False)
        gate.unlink();inventory=dict(owned=dict(lists={'psbl':dict(category_scores={'spam':[0,3.123,0,3.123]})}))
        with patch('clamshield.rbl_controls.collect',return_value=inventory):created=self.request('rbl-draft-create')
        self.assertEqual(['psbl'],[name for name,row in created['draft']['policy']['lists'].items() if row['enabled']])
        self.assertEqual(3.123,created['draft']['policy']['lists']['psbl']['scores']['spam'])
        self.assertEqual('pending',RblDefaults(self.settings).status()['state'])
        saved=self.request('rbl-save',policy=policy('spamcop'),revision=created['draft']['revision'])
        self.assertEqual('cancelled',RblDefaults(self.settings).once()['state'])
        self.assertEqual(saved['draft'],RblSettings(self.settings).read())

    def test_administrator_recreation_during_inventory_cannot_initialize_a_draft(self):
        def replaced(*args,**kwargs):self.ids['admin']='replacement';return dict(owned={})
        with patch('clamshield.rbl_controls.collect',side_effect=replaced):
            with self.assertRaises(AccessDenied):self.request('rbl-draft-create')
        self.assertIsNone(RblSettings(self.settings).read())

    def test_current_migration_review_proposes_score_changes_without_saving(self):
        saved=self.initialize();before=(self.settings.state/'rbl-settings.json').read_bytes()
        inventory=dict(owned=dict(lists={'psbl':dict(category_scores={'spam':[0,3.123,0,3.123]})}))
        with patch('clamshield.rbl_controls.collect',return_value=inventory):result=self.request('rbl-migration-review')
        self.assertFalse(result['saved']);self.assertFalse(result['applied'])
        self.assertEqual([dict(id='psbl',category='spam',saved=2.7,proposed=3.123)],result['score_proposals'])
        self.assertEqual(before,(self.settings.state/'rbl-settings.json').read_bytes())

    def test_save_masks_keys_and_audit_never_contains_credentials(self):
        saved=self.initialize()
        result=self.request('rbl-save',policy=policy('psbl'),revision=saved['revision'],credentials={'spamrats':'fixture-secret'})
        self.assertTrue(result['saved']);self.assertFalse(result['applied']);self.assertNotIn('fixture-secret',json.dumps(result))
        self.assertTrue(result['draft']['credentials']['spamrats']['configured'])
        with self.store.connection() as db:
            rows=list(db.execute("SELECT detail FROM audit WHERE action='rbl.settings_saved'"))
        self.assertNotIn('fixture-secret',str(rows));self.assertEqual(1,len(rows))
        with self.assertRaises(Conflict):self.request('rbl-save',policy=policy('psbl'),revision=saved['revision'])

    def test_legacy_queue_preserves_private_zones_without_storing_keyed_payload(self):
        controls=RblControls(self.settings,self.store,self.native);context=self.native.authorize('admin')
        configured=dict(policy=deepcopy(DEFAULTS),revision='a'*64)
        configured['policy']['blocked_zones']=['fixture-secret.zen.dq.spamhaus.net'];configured['policy']['required_score']=7.3
        incoming=dict(rbl_enabled=False,uribl_enabled=True,blocked_zones=None)
        with (patch('clamshield.rbl_controls.SpamAssassinControls.configured',return_value=configured),
              patch('clamshield.rbl_controls.RblRuntime.required',return_value=False)):
            public=controls.legacy();self.assertFalse(public['zones_editable']);self.assertNotIn('fixture-secret',json.dumps(public))
            result=controls.save_legacy(context,incoming,'a'*64)
            self.assertTrue(result['queued'])
        with self.store.connection() as db:
            task=dict(db.execute('SELECT * FROM maintenance WHERE id=?',(result['task_id'],)).fetchone())
        self.assertEqual('rbl-legacy-save',task['action']);self.assertNotIn('fixture-secret',task['payload'])
        combined=controls.legacy_policy(configured,incoming)
        self.assertEqual(configured['policy']['blocked_zones'],combined['blocked_zones']);self.assertEqual(7.3,combined['required_score'])

    def test_changed_legacy_revision_or_active_transition_never_queues_or_applies(self):
        controls=RblControls(self.settings,self.store,self.native);context=self.native.authorize('admin')
        incoming=dict(rbl_enabled=True,uribl_enabled=True,blocked_zones=[])
        with (patch('clamshield.rbl_controls.RblRuntime.required',return_value=False),
              patch('clamshield.rbl_controls.SpamAssassinControls.configured',return_value=dict(policy=DEFAULTS,revision='b'*64)),
              patch('clamshield.rbl_controls.SpamAssassinControls.apply') as apply):
            with self.assertRaises(Conflict):controls.save_legacy(context,incoming,'a'*64)
            with self.assertRaises(Conflict):controls.apply_legacy(context,incoming,'a'*64)
            apply.assert_not_called()
        with patch('clamshield.rbl_controls.RblRuntime.required',return_value=True):
            with self.assertRaises(ClamShieldError):controls.save_legacy(context,incoming,'b'*64)
        with self.store.connection() as db:self.assertEqual(0,db.execute('SELECT count(*) FROM maintenance').fetchone()[0])

    def test_legacy_worker_applies_current_revision_without_changing_content_controls(self):
        controls=RblControls(self.settings,self.store,self.native);context=self.native.authorize('admin')
        existing=deepcopy(DEFAULTS);existing.update(required_score=7.3,scores={'GTUBE':2})
        with (patch('clamshield.rbl_controls.RblRuntime.required',return_value=False),
              patch('clamshield.rbl_controls.SpamAssassinControls.configured',return_value=dict(policy=existing,revision='b'*64)),
              patch('clamshield.rbl_controls.SpamAssassinControls.apply',return_value={'revision':'c'*64}) as apply):
            result=controls.apply_legacy(context,dict(rbl_enabled=False,uribl_enabled=True,blocked_zones=[]),'b'*64)
        self.assertEqual('c'*64,result['revision']);applied=apply.call_args.args[0]
        self.assertEqual(7.3,applied['required_score']);self.assertEqual({'GTUBE':2},applied['scores'])
        self.assertFalse(applied['rbl_enabled']);self.assertEqual('b'*64,apply.call_args.kwargs['expected_revision'])

    def test_threshold_only_save_keeps_actual_dns_settings(self):
        existing=deepcopy(DEFAULTS);existing.update(rbl_enabled=False,uribl_enabled=False,blocked_zones=['custom.example'])
        with patch('clamshield.spamassassin.SpamAssassinControls.configured',return_value=dict(policy=existing,revision='b'*64)):
            result=self.request('spamassassin-save',policy=dict(required_score=6.2,scores={}))
        with self.store.connection() as db:
            saved=json.loads(db.execute('SELECT payload FROM maintenance WHERE id=?',(result['task_id'],)).fetchone()[0])
        self.assertEqual('content',saved['scope']);self.assertEqual('b'*64,saved['revision'])
        self.assertEqual({'required_score':6.2,'scores':{}},saved['policy'])

    def test_threshold_queue_never_copies_existing_private_zones_into_payload(self):
        existing=deepcopy(DEFAULTS);existing['blocked_zones']=['fixture-secret.zen.dq.spamhaus.net']
        with patch('clamshield.spamassassin.SpamAssassinControls.configured',return_value=dict(policy=existing,revision='b'*64)):
            result=self.request('spamassassin-save',policy=dict(required_score=6.2,scores={}))
        with self.store.connection() as db:
            saved=db.execute('SELECT payload FROM maintenance WHERE id=?',(result['task_id'],)).fetchone()[0]
        self.assertNotIn('fixture-secret',saved)

    def review_fixture(self):
        from test_rbl_transition import engine_plan
        saved=self.initialize()
        uri=dict(schema=1,aggregation='maximum-per-message',rules={})
        return dict(state='prepared',phase='prepared',reviewer=dict(actor='admin',identity=self.ids['admin']),token='e'*32,
            plan=dict(revision=saved['revision'],zones=['fixture-secret.zen.dq.spamhaus.net'],stamp={'private':'private-source-hash'},
                replay={scope:engine_plan() for scope in ('native','owned')},uri={scope:uri for scope in ('native','owned')},
                native_policy=dict(schema=1,entries=[]))),saved

    def test_prepare_queue_is_actor_scoped_and_global_pending_prevents_conflicting_operations(self):
        saved=self.initialize()
        result=self.app().dispatch(dict(actor='admin',owner='alice',action='rbl-prepare',revision=saved['revision'],reviewer={'actor':'alice'}))
        with self.store.connection() as db:task=dict(db.execute('SELECT * FROM maintenance WHERE id=?',(result['task_id'],)).fetchone())
        self.assertEqual(('admin','admin-generation'),(task['owner'],task['identity']))
        self.assertEqual({'revision':saved['revision']},json.loads(task['payload']))
        with self.assertRaises(ClamShieldError):self.request('rbl-restore')
        claimed=self.store.claim_task('fixture-worker');self.store.finish_task(claimed,error='explicit test failure')
        self.assertTrue(self.request('rbl-save-apply',policy=saved['policy'],revision=saved['revision'])['queued'])

    def test_safe_review_excludes_native_keys_hashes_and_recreated_administrator(self):
        value,saved=self.review_fixture()
        with patch('clamshield.rbl_controls.RblTransition.read',return_value=value):
            result=self.request('rbl-transition-status')
            self.assertEqual(saved['revision'],result['review']['revision']);self.assertFalse(result['pending'])
            self.assertNotIn('fixture-secret',json.dumps(result));self.assertNotIn('private-source-hash',json.dumps(result))
            self.ids['admin']='replacement'
            self.assertIsNone(self.request('rbl-transition-status')['review'])

    def test_consumed_or_regenerated_review_is_not_offered_for_apply(self):
        value,_saved=self.review_fixture();value.pop('token')
        with patch('clamshield.rbl_controls.RblTransition.read',return_value=value):
            self.assertIsNone(self.request('rbl-transition-status')['review'])

    def test_apply_requires_current_review_and_never_queues_forged_or_old_tokens(self):
        value,saved=self.review_fixture()
        with patch('clamshield.rbl_controls.RblTransition.read',return_value=value):
            for token in (None,'f'*32,[],{'token':'e'*32}):
                with self.assertRaises(Conflict):self.request('rbl-apply',revision=saved['revision'],review_token=token,acknowledged=True)
            with self.assertRaises(ClamShieldError):self.request('rbl-apply',revision=saved['revision'],review_token='e'*32)
            result=self.request('rbl-apply',revision=saved['revision'],review_token='e'*32,acknowledged=True)
        with self.store.connection() as db:
            task=dict(db.execute('SELECT * FROM maintenance WHERE id=?',(result['task_id'],)).fetchone())
        self.assertEqual({'revision':saved['revision'],'review_token':'e'*32},json.loads(task['payload']))
        self.assertNotIn('fixture-secret',task['payload'])

    def test_worker_apply_binds_saved_identity_reauthorizes_and_returns_only_public_status(self):
        controls=RblControls(self.settings,self.store,self.native);context=self.native.authorize('admin')
        with patch('clamshield.rbl_controls.RblTransition') as factory:
            factory.return_value.apply.return_value=dict(state='active',verified=True,revision='a'*64,private_key='fixture-secret')
            result=controls.run_transition(context,'rbl-apply',dict(revision='a'*64,review_token='e'*32))
            options=factory.return_value.apply.call_args.kwargs
            self.assertEqual(dict(actor='admin',identity='admin-generation'),options['reviewer'])
            self.assertTrue(result['verified']);self.assertNotIn('private_key',result)
            self.ids['admin']='replacement'
            with self.assertRaises(AccessDenied):options['authorize']()
            factory.reset_mock()
            with self.assertRaises(AccessDenied):controls.run_transition(context,'rbl-restore',{})
            factory.assert_not_called()

    def test_transition_task_results_do_not_follow_recreated_administrator(self):
        saved=self.initialize();self.request('rbl-save-apply',policy=saved['policy'],revision=saved['revision']);task=self.store.claim_task('fixture-worker')
        self.store.finish_task(task,result={'restored':True})
        self.assertEqual('completed',self.request('rbl-transition-status')['latest']['status'])
        self.ids['admin']='replacement'
        self.assertIsNone(self.request('rbl-transition-status')['latest'])

    def test_existing_runtime_retry_uses_its_old_revision_without_applying_newer_draft(self):
        saved=self.initialize();before=(self.settings.state/'rbl-settings.json').read_bytes()
        verification=dict(state='review',revision='a'*64,token='e'*32)
        with patch('clamshield.rbl_verification.RblVerification.status',return_value=verification):
            for token in (None,'f'*32,[],{'token':'e'*32}):
                with self.assertRaises(Conflict):self.request('rbl-reverify',revision='a'*64,review_token=token)
            with self.assertRaises(Conflict):self.request('rbl-reverify',revision=saved['revision'],review_token='e'*32)
            result=self.app().dispatch(dict(actor='admin',owner='alice',action='rbl-reverify',revision='a'*64,review_token='e'*32))
        with self.store.connection() as db:task=dict(db.execute('SELECT * FROM maintenance WHERE id=?',(result['task_id'],)).fetchone())
        self.assertEqual(('admin','admin-generation'),(task['owner'],task['identity']))
        self.assertEqual({'revision':'a'*64,'review_token':'e'*32},json.loads(task['payload']))
        self.assertEqual(before,(self.settings.state/'rbl-settings.json').read_bytes())
        with self.assertRaises(ClamShieldError):self.request('rbl-restore')

    def test_runtime_retry_worker_keeps_authorization_checks_and_reports_stopped_failure(self):
        controls=RblControls(self.settings,self.store,self.native);context=self.native.authorize('admin')
        payload=dict(revision='a'*64,review_token='e'*32)
        with patch('clamshield.rbl_verification.RblVerification.retry',return_value=dict(verified=True,state='complete')) as retry:
            self.assertTrue(controls.run_transition(context,'rbl-reverify',payload)['verified'])
            options=retry.call_args.kwargs
            self.assertEqual(('a'*64,'e'*32),(options['revision'],options['token']))
            self.ids['admin']='replacement'
            with self.assertRaises(AccessDenied):options['authorize']()
            retry.reset_mock()
            with self.assertRaises(AccessDenied):controls.run_transition(context,'rbl-reverify',payload)
            retry.assert_not_called()
        with patch('clamshield.rbl_verification.RblVerification.retry',return_value=dict(verified=False,message='Runtime verification stopped')):
            with self.assertRaisesRegex(ClamShieldError,'Runtime verification stopped'):
                controls.run_transition(self.native.authorize('admin'),'rbl-reverify',payload)


if __name__=='__main__':unittest.main()
