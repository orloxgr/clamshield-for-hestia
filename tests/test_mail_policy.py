from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

from clamshield.application import Application
from clamshield.errors import AccessDenied, ClamShieldError, Conflict
from clamshield.hestia import Hestia
from clamshield import mail_inventory
from clamshield.mail_policy import DEFAULTS, PERMISSIONS, MailPolicies, effective, evaluate, transaction_decisions, transaction_plan, validate
from clamshield.settings import Settings
from clamshield.store import Store


def scan(category=None, score=0):
    return {'complete': True, 'errors': [], 'spam_score': score, 'detections':
            [{'engine': 'clamav', 'signature': 'Fixture.Signature', 'category': category}] if category else []}


class MailPolicyTests(unittest.TestCase):
    def test_rbl_decision_snapshot_survives_later_server_settings_and_policy_changes(self):
        from test_rbl_decision import Snapshot, policy as rbl_policy, request as rbl_request, REVISION
        from test_rbl import DnsFixture, reply
        import time
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:
            frozen=Snapshot(rbl_policy('psbl'),{},REVISION)
            evidence=frozen.check(rbl_request(),domains=[],domains_complete=True,resolver=dns.resolver(),deadline=time.monotonic()+2)
        decision=evaluate(self.policy(),scan(score=2.5)|{'rbl_report':evidence},sender='',sha256='a'*64)
        event=self.record_detail_fixture(decision)
        evidence['weights']['psbl']['spam']=99
        self.mail.save(self.native.authorize('admin','alice'),'alice.test','',{'enabled':True,'spam_threshold':9})
        detail=self.mail.decision(self.context,event)['detail']
        self.assertEqual(detail['rbl']['revision'],REVISION)
        self.assertEqual(detail['rbl']['weights']['psbl']['spam'],2.7)
        self.assertEqual(detail['rbl']['score'],2.7)
        self.assertEqual(detail['spam_score'],5.2)
        partial=evaluate(self.policy(),scan('malware',score=None)|{'complete':False,
            'errors':['EngineError'],'rbl_report':deepcopy(detail['rbl'])},sender='',sha256='a'*64)
        self.assertFalse(partial['scan_complete'])
        self.assertEqual('malware',partial['classification'])
        self.assertEqual(2.7,partial['spam_score'])

    def record_detail_fixture(self,decision=None):
        target=mail_inventory.resolve(self.mail.targets(self.context),'first@alice.test')
        request=SimpleNamespace(message_id='native-detail-id',sender='sender@remote.test',recipients=('first@alice.test',))
        return self.mail.record(self.context,target,request,'a'*64,decision if decision is not None else self.verdict())

    def test_decision_detail_root_api_is_account_scoped_and_respects_cleared_records(self):
        event=self.record_detail_fixture();app=Application(self.settings,self.store,self.native)
        result=app.dispatch(dict(actor='admin',owner='alice',action='mail-decision-get',decision_id=event))
        self.assertEqual(event,result['decision']['id']);self.assertEqual('alice',result['decision']['owner'])
        self.assertEqual(event,app.dispatch(dict(actor='alice',action='mail-decision-get',decision_id=event))['decision']['id'])
        for request in (dict(actor='bob'),dict(actor='alice',owner='bob')):
            with self.subTest(request=request),self.assertRaises(AccessDenied):
                app.dispatch(dict(request,action='mail-decision-get',decision_id=event))
        with self.store.connection(True) as db:db.execute('INSERT INTO review_deleted VALUES(?,?,?,?)',('email-decisions',event,*self.store.scope(self.context)))
        with self.assertRaises(AccessDenied):self.mail.decision(self.native.authorize('admin','alice'),event)

    def test_decision_detail_rejects_invalid_id_and_recreated_account_history(self):
        event=self.record_detail_fixture()
        for value in (None,[],"' OR 1=1",'a'*31,'g'*32):
            with self.subTest(value=value),self.assertRaises(AccessDenied):self.mail.decision(self.context,value)
        self.ids['alice']='new-generation'
        with self.assertRaises(AccessDenied):self.mail.decision(self.context,event)
        with self.assertRaises(AccessDenied):self.mail.decision(self.native.authorize('admin','alice'),event)

    def test_native_fallback_enriches_scoped_details_without_rewriting_recorded_scores(self):
        event=self.record_detail_fixture();before=self.mail.decision(self.context,event)['detail']
        with self.store.connection() as db:db.execute('INSERT INTO native_mail_messages VALUES(?,?,?)',('a'*32,'native-detail-id',123))
        after=self.mail.decision(self.context,event)
        self.assertEqual(before,after['detail'])
        self.assertEqual(dict(native_reference='native-detail-id',observed=123),after['native_fallback'])
        with self.assertRaises(AccessDenied):self.mail.decision(self.native.authorize('bob'),event)
        self.ids['alice']='new-generation'
        with self.assertRaises(AccessDenied):self.mail.decision(self.native.authorize('alice'),event)

    def test_applied_threshold_snapshot_survives_policy_change_and_old_records_stay_uninvented(self):
        policy=self.policy(spam_threshold=7,spam_high_threshold=12,signature_spam_score=2)
        decision=evaluate(policy,scan(),sender='',sha256='a'*64);event=self.record_detail_fixture(decision)
        policy['spam_threshold']=9
        self.mail.save(self.native.authorize('admin','alice'),'alice.test','',{'enabled':True,'spam_threshold':9})
        self.assertEqual(dict(spam_threshold=7,spam_high_threshold=12,signature_spam_score=2),self.mail.decision(self.context,event)['detail']['policy_thresholds'])
        old=dict(decision);old.pop('policy_thresholds');old_event=self.record_detail_fixture(old)
        self.assertNotIn('policy_thresholds',self.mail.decision(self.context,old_event)['detail'])

    def test_selected_domain_avoids_reading_unrelated_mailboxes(self):
        self.domain_rows['alice']['unrelated.test']={}
        self.native.call.reset_mock()
        row,box=self.mail.target(self.context,'alice.test','first')
        self.assertEqual('alice.test',row['domain']);self.assertEqual('first',box)
        reads=[call.args for call in self.native.call.call_args_list if call.args[0]=='v-list-mail-accounts']
        self.assertEqual([('v-list-mail-accounts','alice','alice.test','json')],reads)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.settings = Settings(state=Path(self.temp.name)); self.store = Store(self.settings.database)
        self.ids = {'alice': 'alice-generation', 'bob': 'bob-generation', 'admin': 'admin-generation'}
        self.native = Hestia(); self.native.identity = lambda owner: self.ids[owner]
        self.native.call = Mock(side_effect=self.call)
        self.mail = MailPolicies(self.store, self.native)
        self.context = self.native.authorize('alice')
        self.domain_rows = {'alice': {'alice.test': {'ANTIVIRUS': 'yes', 'ANTISPAM': 'yes', 'REJECT': 'no'}},
                            'bob': {'bob.test': {}}, 'admin': {}}
        self.account_rows = {'alice.test': {'first': {'ALIAS': 'alias', 'FWD_ONLY': 'no'}, 'second': {}},
                             'bob.test': {'other': {}}}
        self.mail.save_permissions(self.native.authorize('admin','alice'),dict.fromkeys(PERMISSIONS,True))

    def call(self, command, *args):
        if command == 'v-list-user':
            return {args[0]: {'ROLE': 'admin' if args[0] == 'admin' else 'user', 'SUSPENDED': 'no'}}
        if command == 'v-list-users':
            return {name: {'SUSPENDED': 'no'} for name in self.ids}
        if command == 'v-list-mail-domains':
            return deepcopy(self.domain_rows[args[0]])
        if command == 'v-list-mail-accounts':
            return deepcopy(self.account_rows[args[1]])
        raise AssertionError(command)

    def policy(self, **kwargs):
        return effective(validate({'enabled': True, **kwargs}))

    def test_server_activation_inherits_across_accounts_and_future_domains(self):
        self.assertFalse(self.mail.get(self.context,'alice.test')['effective']['enabled'])
        self.mail.enable_server_defaults(self.native.authorize('admin'))
        for context,domain in ((self.context,'alice.test'),(self.native.authorize('bob'),'bob.test')):
            value=self.mail.get(context,domain)
            self.assertTrue(value['effective']['enabled']);self.assertEqual({},value['overrides'])
        self.domain_rows['bob']['future.test']={};self.account_rows['future.test']={}
        self.assertTrue(self.mail.get(self.native.authorize('bob'),'future.test')['effective']['enabled'])

    def test_server_activation_preserves_overrides_and_reset_inherits_enabled(self):
        self.mail.save(self.native.authorize('admin','alice'),'alice.test','',{'enabled':False,'spam_threshold':7,'exceptions':[self.exception()]})
        self.mail.save(self.native.authorize('admin','alice'),'alice.test','first',{'enabled':True,'spam_action':'tag'})
        self.mail.enable_server_defaults(self.native.authorize('admin'))
        self.assertTrue(self.mail.get(self.context,'alice.test')['effective']['enabled'])
        box=self.mail.get(self.context,'alice.test','first')['effective']
        self.assertTrue(box['enabled']);self.assertEqual(7,box['spam_threshold']);self.assertEqual('tag',box['spam_action'])
        self.assertEqual([self.exception()],box['exceptions'])
        self.mail.save(self.context,'alice.test','',None,reset=True)
        self.assertTrue(self.mail.get(self.context,'alice.test')['effective']['enabled'])

    def test_global_default_change_invalidates_stale_edits_and_requires_current_admin(self):
        revision=self.mail.get(self.context,'alice.test')['revision']
        with self.assertRaises(AccessDenied):self.mail.enable_server_defaults(self.context)
        admin=self.native.authorize('admin');self.mail.enable_server_defaults(admin)
        with self.assertRaises(Conflict):self.mail.save(self.context,'alice.test','',{'spam_threshold':6},revision=revision)
        self.ids['admin']='replacement'
        with self.assertRaises(AccessDenied):self.mail.enable_server_defaults(admin)

    def test_recreated_account_inherits_only_server_default(self):
        self.mail.save(self.native.authorize('admin','alice'),'alice.test','',{'enabled':False,'spam_threshold':9})
        self.mail.enable_server_defaults(self.native.authorize('admin'))
        self.ids['alice']='replacement'
        value=self.mail.get(self.native.authorize('alice'),'alice.test')
        self.assertEqual({},value['overrides']);self.assertTrue(value['effective']['enabled'])
        self.assertEqual(5,value['effective']['spam_threshold'])

    def test_tenant_handling_edits_and_resets_cannot_change_legacy_admin_activation(self):
        admin=self.native.authorize('admin','alice')
        for mailbox in ('','first'):
            for enabled in (True,False):
                self.mail.save(admin,'alice.test',mailbox,dict(enabled=enabled))
                edited=self.mail.save(self.context,'alice.test',mailbox,dict(spam_threshold=6))
                self.assertEqual(enabled,edited['effective']['enabled'])
                reset=self.mail.save(self.context,'alice.test',mailbox,None,reset=True)
                self.assertEqual({'enabled':enabled},reset['overrides'])
                self.assertEqual(enabled,reset['effective']['enabled'])
        self.mail.enable_server_defaults(self.native.authorize('admin'))
        reset=self.mail.save(self.context,'alice.test','',None,reset=True)
        self.assertEqual({},reset['overrides']);self.assertTrue(reset['effective']['enabled'])

    def verdict(self, result=None, **policy):
        return evaluate(self.policy(**policy), result or scan(), sender='sender@remote.test', sha256='a' * 64, now=100)

    def test_native_inventory_sanitizes_and_resolves_alias_without_plus_guess(self):
        self.account_rows['alice.test']['first']['PASSWORD'] = 'must-not-escape'
        rows = mail_inventory.inventory(self.native)
        self.assertNotIn('must-not-escape', str(rows))
        target = mail_inventory.resolve(rows, 'alias@ALICE.TEST')
        self.assertEqual(('alice', 'first'), (target['owner'], target['mailbox']))
        self.assertEqual('', mail_inventory.resolve(rows, 'first+suffix@alice.test')['mailbox'])
        self.assertIsNone(mail_inventory.resolve(rows, 'remote@remote.test'))
        self.account_rows['alice.test']['second']['ALIAS'] = 'alias'
        with self.assertRaises(ClamShieldError):
            mail_inventory.resolve(mail_inventory.inventory(self.native), 'alias@alice.test')

    def test_native_identity_change_or_partial_inventory_fails(self):
        self.native.identity = Mock(side_effect=['old', 'new'])
        with self.assertRaises(AccessDenied):
            mail_inventory.domains(self.native, 'alice')
        self.native.identity = lambda owner: self.ids[owner]
        self.native.call = Mock(side_effect=ClamShieldError('Native inventory failed'))
        with self.assertRaises(ClamShieldError):
            self.mail.list(self.context)

    def test_domain_and_mailbox_overrides_retain_inheritance(self):
        self.mail.save(self.native.authorize('admin','alice'), 'alice.test', '', {'enabled': True, 'spam_threshold': 6})
        self.mail.save(self.context, 'alice.test', 'first', {'spam_action': 'tag'})
        self.mail.save(self.native.authorize('admin','alice'), 'alice.test', '', {'enabled': True, 'spam_threshold': 8})
        value = self.mail.get(self.context, 'alice.test', 'first')
        self.assertEqual({'spam_action': 'tag'}, value['overrides'])
        self.assertEqual(8, value['effective']['spam_threshold'])
        self.assertTrue(value['effective']['enabled'])
        self.assertEqual('junk', self.mail.get(self.context, 'alice.test', 'second')['effective']['spam_action'])
        self.mail.save(self.context, 'alice.test', 'first', None, reset=True)
        self.assertEqual('junk', self.mail.get(self.context, 'alice.test', 'first')['effective']['spam_action'])

    def test_domain_change_cannot_invalidate_mailbox_thresholds(self):
        self.mail.save(self.context, 'alice.test', 'first', {'spam_high_threshold': 8})
        with self.assertRaises(ClamShieldError):
            self.mail.save(self.context, 'alice.test', '', {'spam_threshold': 9})
        self.assertEqual(5, self.mail.get(self.context, 'alice.test')['effective']['spam_threshold'])

    def test_admin_controls_tenant_policy_and_exception_permissions(self):
        admin = self.native.authorize('admin', 'alice')
        self.mail.save_permissions(admin, dict.fromkeys(PERMISSIONS,True) | {'manage_policy': False})
        with self.assertRaises(AccessDenied):
            self.mail.save(self.context, 'alice.test', '', {'enabled': True})
        with self.assertRaises(AccessDenied):
            self.mail.save_permissions(self.context, PERMISSIONS)
        self.mail.save_permissions(admin, dict.fromkeys(PERMISSIONS,True) | {'manage_exceptions': False})
        self.mail.save(self.context, 'alice.test', '', {'spam_threshold': 6})
        with self.assertRaises(AccessDenied):
            self.mail.save(self.context, 'alice.test', '', {'exceptions': [self.exception()]})
        self.mail.save(admin, 'alice.test', '', {'exceptions': [self.exception()]})

    def exception(self):
        return {'engine': 'clamav', 'signature': 'Fixture.Signature', 'sha256': 'a' * 64, 'expires': 200, 'reason': 'Verified fixture false positive'}

    def test_spam_allowlist_never_suppresses_malware_or_phishing(self):
        for category, expected in (('malware', 'reject'), ('phishing', 'quarantine')):
            verdict = self.verdict(scan(category, score=1000), allow_senders=['*@remote.test'])
            self.assertEqual(expected, verdict['action'])
        self.assertEqual('allowlisted', self.verdict(scan(score=1000), allow_senders=['*@remote.test'])['classification'])
        self.assertEqual('quarantine', self.verdict(scan(), allow_senders=['*@remote.test'], block_senders=['sender@remote.test'])['action'])

    def test_signature_scoring_thresholds_and_action_precedence(self):
        self.assertEqual('junk', self.verdict(scan('spam'))['action'])
        self.assertEqual('reject', self.verdict(scan(score=16))['action'])
        self.assertEqual('tag', self.verdict(scan('spam'), spam_action='tag')['action'])
        result = scan('phishing', score=50)
        self.assertEqual('reject', self.verdict(result)['action'])

    def test_unavailable_checks_deliver_without_being_marked_clean(self):
        for value in (scan() | {'complete': False}, scan() | {'errors': ['timeout']},
                      scan() | {'spam_score': float('nan')}, scan() | {'spam_score': None},
                      scan() | {'detections': [{}]}, scan() | {'detections': [{'engine': 'clamav', 'signature': 'x', 'category': 'unknown'}]}):
            verdict = self.verdict(value, allow_senders=['*@remote.test'])
            self.assertEqual('deliver', verdict['action']); self.assertFalse(verdict['scan_complete'])
            self.assertEqual('incomplete', verdict['classification'])

    def test_partial_scan_preserves_verified_detection_and_selected_delivery_action(self):
        partial = scan('malware') | {'complete': False, 'errors': ['EngineError'], 'spam_score': None}
        self.assertEqual('reject', self.verdict(partial)['action'])
        result = self.verdict(partial, malware_action='tag')
        self.assertEqual('tag', result['action']); self.assertFalse(result['scan_complete'])
        self.assertEqual('malware', result['classification']); self.assertIsNone(result['spam_score'])

    def test_false_positive_exception_requires_same_hash_engine_rule_and_unexpired_time(self):
        policy = self.policy(exceptions=[self.exception()])
        result = evaluate(policy, scan('malware'), sender='', sha256='a' * 64, now=100)
        self.assertEqual('excepted', result['classification']); self.assertEqual(1, len(result['suppressed']))
        for digest, now in (('b' * 64, 100), ('a' * 64, 201)):
            self.assertEqual('reject', evaluate(policy, scan('malware'), sender='', sha256=digest, now=now)['action'])
        changed = scan('malware'); changed['detections'][0]['signature'] = 'Other.Signature'
        self.assertEqual('reject', evaluate(policy, changed, sender='', sha256='a' * 64, now=100)['action'])

    def test_policy_and_decisions_scope_survives_account_recreation(self):
        self.mail.save(self.native.authorize('admin','alice'), 'alice.test', '', {'enabled': True})
        target = mail_inventory.resolve(self.mail.targets(self.context), 'first@alice.test')
        request = SimpleNamespace(message_id='native-exim-id', sender='sender@remote.test', recipients=('first@alice.test', 'other@bob.test'))
        self.mail.record(self.context, target, request, 'a' * 64, self.verdict(scan('malware')))
        history = self.mail.decisions(self.context)
        self.assertEqual(1, history['total']); self.assertNotIn('other@bob.test', str(history))
        self.assertEqual(0, self.mail.decisions(self.native.authorize('bob'))['total'])
        self.assertEqual(0, self.mail.decisions(self.context, search='%')['total'])
        self.ids['alice'] = 'new-generation'
        with self.assertRaises(AccessDenied):
            self.mail.decisions(self.context)
        recreated = self.native.authorize('alice')
        self.assertEqual(0, self.mail.decisions(recreated)['total'])
        self.assertFalse(self.mail.get(recreated, 'alice.test')['effective']['enabled'])

    def test_root_api_rejects_forged_owner_domain_mailbox_and_internal_verdict_endpoint(self):
        app = Application(self.settings, self.store, self.native)
        for value in ({'action': 'mail-dashboard', 'owner': 'bob'},
                      {'action': 'mail-policy-get', 'domain': 'bob.test'},
                      {'action': 'mail-policy-save', 'domain': 'alice.test', 'mailbox': 'not-a-mailbox', 'policy': {}},
                      {'action': 'mail-verdict', 'scan': scan()}):
            with self.assertRaises(AccessDenied):
                app.dispatch({'actor': 'alice', **value})
        result = app.dispatch({'actor': 'alice', 'action': 'mail-policy-save', 'domain': 'alice.test', 'policy': {'spam_threshold': 6}})
        self.assertEqual(6,result['effective']['spam_threshold'])
        with patch('clamshield.mail_service.transport_active',return_value=False):
            self.assertFalse(app.dispatch({'actor': 'alice', 'action': 'mail-dashboard'})['transport_active'])

    def test_invalid_policy_values_are_rejected(self):
        for value in ({'enabled': 'true'}, {'spam_threshold': float('inf')}, {'spam_threshold': True},
                      {'spam_threshold': 10 ** 1000}, {'malware_action': []}, {'allow_senders': ['*@remote.test\nBcc:x']},
                      {'exceptions': [self.exception() | {'sha256': '*'}]}, {'unknown': True}):
            with self.assertRaises(ClamShieldError):
                validate(value)

    def test_native_permitted_local_names_and_single_label_domains_are_not_guessed_away(self):
        self.domain_rows['alice']['mailhost'] = {}
        self.account_rows['mailhost'] = {'.native-name': {}}
        rows = self.mail.targets(self.context)
        self.assertEqual('.native-name', mail_inventory.resolve(rows, '.native-name@mailhost')['mailbox'])
        self.domain_rows['alice']['mailhost']['SUSPENDED'] = 'yes'
        with self.assertRaises(AccessDenied):
            self.mail.get(self.context, 'mailhost')

    def test_history_pages_are_byte_bounded_and_do_not_omit_following_records(self):
        target = mail_inventory.resolve(self.mail.targets(self.context), 'first@alice.test')
        request = SimpleNamespace(message_id='native-exim-id', sender='sender@remote.test', recipients=('first@alice.test',))
        decision = self.verdict() | {'evidence': 'x' * 200000}
        for _ in range(20):
            self.mail.record(self.context, target, request, 'a' * 64, decision)
        first = self.mail.decisions(self.context)
        self.assertLess(len(first['decisions']), 20); self.assertGreater(len(first['decisions']), 0)
        second = self.mail.decisions(self.context, offset=first['next_offset'])
        self.assertEqual(20, len(first['decisions']) + len(second['decisions']))
        self.assertIsNone(second['next_offset'])
        with self.assertRaises(AccessDenied):
            self.mail.record(self.context, target | {'recipient': 'other@bob.test'}, request, 'a' * 64, decision)

    def test_mixed_recipient_rejection_cannot_cancel_sibling_handling(self):
        decisions = [{'action': 'junk'}, {'action': 'deliver'}, {'action': 'quarantine'}]
        self.assertEqual({'smtp': 'accept', 'custody': [0, 2], 'native': [1]}, transaction_plan(decisions))
        mixed=decisions+[{'action':'reject','classification':'malware'}]
        self.assertEqual({'smtp': 'accept', 'custody': [0, 2, 3], 'native': [1]}, transaction_plan(mixed))
        normalized=transaction_decisions(mixed)
        self.assertEqual(decisions,normalized[:3]);self.assertEqual('reject',mixed[-1]['action'])
        self.assertEqual('quarantine',normalized[-1]['action']);self.assertEqual('reject',normalized[-1]['policy_action'])
        self.assertIn('SMTP cannot reject one recipient',normalized[-1]['transport_note'])
        self.assertEqual(normalized,transaction_decisions(normalized))
        self.assertEqual({'smtp':'reject','custody':[],'native':[]},transaction_plan([{'action':'reject'}]*2))
        self.assertEqual({'smtp': 'defer', 'custody': [], 'native': []}, transaction_plan(decisions + [{'action': 'reject'}, {'action': 'defer'}]))
