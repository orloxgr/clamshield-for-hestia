from copy import deepcopy
import json
import time
import unittest
from unittest.mock import Mock,patch

from clamshield.errors import ClamShieldError,EngineError
from clamshield.rbl_mail import MessageRbl
from clamshield.rbl_runtime import Applied
from clamshield.rbl_decision import Snapshot
from test_rbl import DnsFixture,reply
from test_rbl_decision import policy,request,REVISION
from test_rbl_subjects import evidence
from clamshield.rbl_meta_replay import Replay
from test_rbl_inventory import catalog,rule


class MessageRblTests(unittest.TestCase):
    def test_native_wire_rounding_and_threshold_clamp_keep_the_exact_owned_score(self):
        from clamshield.mail_policy import evaluate,DEFAULTS
        for score,required,metric in ((1.96,5,2.0),(-2.36,5,-2.3),(5.01,5.04,4.9),(1.94,5,1.9)):
            with self.subTest(score=score):
                subjects=self.uri_fixture();subjects.update(hosts=[],domains=[])
                subjects['meta'].update(schema=2,engine_score=score,required_score=required,native_score_int=round(metric*10))
                self.request.native_spam_score=metric;self.request.native_rbl_subjects=json.dumps(subjects)
                self.scan.update(complete=True,errors=[],spam_score=score,spam_threshold=required)
                self.scan['spam_report'].update(score=score,threshold=required,rules=[dict(name='BODY',score=score,description='Inert',hits=1)])
                current=self.runtime.load.return_value
                self.runtime.load.return_value=Applied(Snapshot(policy(),{},REVISION),'b'*64,
                    native_replay=current.native_replay,owned_replay=current.owned_replay)
                message=self.message();native=message.native(Mock(),threshold={'required_score':10},deadline=time.monotonic()+2)
                with patch('clamshield.rbl_mail.Resolver.system'):
                    message.finish(self.scan,native)
                self.assertNotIn('rbl_error',self.scan);self.assertTrue(self.scan['complete']);self.assertTrue(native['complete'])
                self.assertEqual(score,self.scan['spam_score']);self.assertEqual(metric,native['score'])
                decision=evaluate(DEFAULTS|dict(enabled=True),self.scan,sender='',sha256='a'*64)
                self.assertTrue(decision['scan_complete']);self.assertEqual(score,decision['spam_score'])
                self.assertEqual('spam' if score>=5 else 'clean',decision['classification'])

    def test_verification_diagnostics_survive_policy_recording_without_raw_exception_text(self):
        from clamshield.mail_policy import evaluate,DEFAULTS
        subjects=self.meta_fixture();subjects['meta']['weights']['ABSENT']=5;subjects['meta']['charges']['ABSENT']=5
        self.message().finish(self.scan,None)
        diagnostic=self.scan['rbl_error']['diagnostic']
        self.assertEqual(dict(stage='owned-inputs',code='rule-weight-mismatch',rule='ABSENT',expected=6,observed=5),diagnostic)
        decision=evaluate(DEFAULTS|dict(enabled=True),self.scan,sender='',sha256='a'*64)
        self.assertEqual(self.scan['rbl_error'],decision['rbl_error']);self.assertFalse(decision['scan_complete'])
        self.assertIsNone(decision['spam_score']);self.assertEqual('deliver',decision['action'])
        # Diagnostics are a bounded vocabulary, not a path for keyed DNS names.
        self.scan['rbl_error']['diagnostic']['code']='private-key.zen.dq.spamhaus.net'
        self.assertNotIn('rbl_error',evaluate(DEFAULTS|dict(enabled=True),self.scan,sender='',sha256='a'*64))

    def test_native_domain_exclusions_are_not_replaced_by_the_owned_host_view(self):
        from test_rbl_uri_rules import handler
        subjects=self.uri_fixture();subjects['hosts']=[dict(host='owned.example.org',domain='example.org')]
        native_subjects=deepcopy(subjects);native_subjects['hosts']=[dict(host='native.example.org',domain='example.org')]
        self.request.native_spam_score=1.5;self.request.native_rbl_subjects=json.dumps(native_subjects)
        current=self.runtime.load.return_value;profile=policy('psbl','spamhaus-zen','spamhaus-dbl')
        profile['lists']['spamhaus-dbl']['scores']['phishing']=4
        self.runtime.load.return_value=Applied(Snapshot(profile,{'spamhaus':'fixture-key'},REVISION),'b'*64,
            native_replay=current.native_replay,owned_replay=current.owned_replay,native_uri=current.native_uri,owned_uri=current.owned_uri)
        def dns_reply(data,name,*args):
            if name.endswith('.surriel.com'):return reply(data,['127.0.0.2'])
            if '.dbl.dq.spamhaus.net' in name:return reply(data,rcode=3) if name.startswith('owned.') else reply(data,['127.0.1.4'])
            return handler(data,name,*args)
        message=self.message();native=message.native(Mock(),threshold={},deadline=time.monotonic()+2)
        with DnsFixture(dns_reply) as dns,patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver()):
            message.finish(self.scan,native)
            self.assertEqual(1,sum(name.endswith('.surriel.com') for _,name in dns.events))
            self.assertEqual(1,sum(name.endswith('.zen.dq.spamhaus.net') for _,name in dns.events))
        self.assertEqual(['owned.example.org'],self.scan['rbl_report']['context']['domains'])
        self.assertEqual(['native.example.org'],native['rbl']['context']['domains'])
        self.assertAlmostEqual(2.7,self.scan['rbl_report']['score']);self.assertAlmostEqual(6.7,native['rbl']['score'])

    def uri_fixture(self):
        from test_rbl_uri_rules import plan,HOSTS
        replay=Replay(catalog())
        meta=dict(schema=1,plans=[replay.digest],score_set=1,complete=True,reason=None,engine_score=1.5,
            counts={},weights={},hits={},charges={})
        subjects=evidence(schema=3,revision=REVISION,hosts=HOSTS,hosts_complete=True,hosts_reason=None,meta=meta)
        self.runtime.load.return_value=Applied(Snapshot(policy('psbl','spamhaus-zen'),{'spamhaus':'fixture-key'},REVISION),
            'b'*64,native_replay=replay,owned_replay=replay,native_uri=plan(),owned_uri=plan())
        self.scan.update(spam_threshold=5,spam_symbols=['BODY'],spam_report=dict(version=1,complete=1,score=1.5,threshold=5,
            engine_version='4.0.2',rules_version='fixture',reporter_sha256='e'*64,
            rules=[dict(name='BODY',score=1.5,description='Inert body',hits=1)],rbl_subjects=subjects))
        return subjects

    def test_broker_uri_results_share_queries_and_policy_adds_one_bound_contribution(self):
        from test_rbl_uri_rules import handler
        from clamshield.mail_policy import evaluate,DEFAULTS
        subjects=self.uri_fixture();self.request.native_spam_score=1.5;self.request.native_rbl_subjects=json.dumps(subjects)
        message=self.message();native=message.native(Mock(),threshold={},deadline=time.monotonic()+2)
        def dns_reply(data,name,*args):return reply(data,['127.0.0.2']) if name.endswith('.surriel.com') else handler(data,name,*args)
        with DnsFixture(dns_reply) as dns,patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver()):
            message.finish(self.scan,native);self.assertEqual(6,len(dns.events))
            self.assertEqual(1,sum(name.endswith('.zen.dq.spamhaus.net') for _,name in dns.events))
        self.assertEqual(1.5,self.scan['spam_score']);self.assertEqual(2.4,self.scan['rbl_uri']['score'])
        self.assertEqual(6.6,native['score']);self.assertTrue(all(not row['queried'] for row in native['rbl_uri']['observations']))
        decision=evaluate(DEFAULTS|dict(enabled=True),self.scan,sender='',sha256='a'*64)
        self.assertAlmostEqual(6.6,decision['spam_score']);self.assertEqual('junk',decision['action'])
        self.assertEqual(self.scan['rbl_uri'],decision['rbl_uri']);self.assertTrue(decision['scan_complete'])

    def test_invalid_uri_channel_cannot_erase_independent_malware_or_base_ip_points(self):
        from test_rbl_uri_rules import handler
        from clamshield.mail_policy import evaluate,DEFAULTS
        self.uri_fixture()
        def dns_reply(data,name,*args):return reply(data,['127.0.0.2']) if name.endswith('.surriel.com') else handler(data,name,*args)
        with DnsFixture(dns_reply) as dns,patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver()):self.message().finish(self.scan,None)
        self.scan['rbl_uri']['score']=99
        self.scan['detections']=[dict(engine='clamav',signature='Inert',category='malware')]
        decision=evaluate(DEFAULTS|dict(enabled=True,malware_action='tag'),self.scan,sender='',sha256='a'*64)
        self.assertEqual(('tag','malware'),(decision['action'],decision['classification']));self.assertFalse(decision['scan_complete'])
        self.assertAlmostEqual(4.2,decision['spam_score']);self.assertIn('InvalidUriRbl',decision['scan_errors'])

    def test_uri_binding_failure_does_not_discard_proven_base_rbl_or_attachment_result(self):
        self.uri_fixture();self.scan['detections']=[dict(engine='yara',signature='Inert',category='malware')]
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns,patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver()), \
                patch('clamshield.rbl_runtime.Applied.uri',side_effect=EngineError('Private diagnostic')):
            self.message().finish(self.scan,None)
        self.assertEqual(2.7,self.scan['rbl_report']['score']);self.assertEqual(1.5,self.scan['spam_score'])
        self.assertEqual(1,len(self.scan['detections']));self.assertFalse(self.scan['complete'])
        self.assertEqual('unverified-uri-policy',self.scan['rbl_uri_error']);self.assertNotIn('Private',str(self.scan))

    def test_meta_existing_only_in_other_engine_is_unknown_and_cannot_bind_wrong_scope(self):
        subjects=self.meta_fixture();current=self.runtime.load.return_value
        other=Replay(catalog(rule('SC',rbl=['check_rbl',['s','bl.spamcop.net']]),
            rule('OTHER',[0,1,0,1],meta='SC',dependencies=['SC'])))
        meta=subjects['meta'];meta.update(plans=sorted([current.native_replay.digest,other.digest]),complete=False,reason='unavailable-rule')
        meta['weights']['OTHER']=None;meta['hits']['OTHER']=0;meta['charges']['OTHER']=0
        applied=Applied(current.snapshot,'b'*64,native_replay=current.native_replay,owned_replay=other)
        self.assertEqual(current.native_replay.digest,applied.prove_inputs('native',subjects,6.7).digest)
        with self.assertRaises(ClamShieldError):applied.prove_inputs('owned',subjects,6.7)

    def meta_fixture(self,*,dnswl=False):
        name,zone=('WL','list.dnswl.org') if dnswl else ('SC','bl.spamcop.net')
        plan=Replay(catalog(rule(name,rbl=['check_rbl',['fixture',zone]]),
            rule('ABSENT',[0,6,0,6],meta='HEADER && !'+name,dependencies=['HEADER',name])))
        metadata=dict(schema=1,plans=[plan.digest],score_set=1,complete=True,reason=None,engine_score=6.7,
            counts={'HEADER':1},weights={'ABSENT':6},hits={'ABSENT':1},charges={'ABSENT':6})
        subjects=evidence(schema=2,revision=REVISION,domains=[],meta=metadata)
        self.runtime.load.return_value=Applied(Snapshot(policy('dnswl') if dnswl else policy('psbl','spamcop'),{},REVISION),
            'b'*64,native_replay=plan,owned_replay=plan)
        self.scan.update(spam_score=6.7,spam_report={'rbl_subjects':subjects})
        return subjects

    def test_owned_and_native_replay_share_one_root_query_and_preserve_original_scores(self):
        subjects=self.meta_fixture();self.request.native_spam_score=6.7
        self.request.native_rbl_subjects=json.dumps(subjects)
        message=self.message();native=message.native(Mock(),threshold={},deadline=time.monotonic()+1)
        with (DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns,
                patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver())):
            message.finish(self.scan,native)
        self.assertEqual(1,len(dns.events));self.assertEqual(6.7,self.scan['spam_score'])
        self.assertEqual(-6,self.scan['rbl_meta']['adjustment']);self.assertFalse(self.scan['rbl_meta']['complete'])
        self.assertAlmostEqual(3.4,native['score']);self.assertEqual(6.7,native['content_score'])
        self.assertEqual(self.scan['rbl_meta'],native['rbl_meta']);self.assertFalse(native['complete'])

    def test_unavailable_system_resolver_corrects_negated_rules_without_network_or_av_loss(self):
        self.meta_fixture(dnswl=True);self.scan['detections']=[{'engine':'yara','signature':'Inert','category':'malware'}]
        with patch('clamshield.rbl_mail.Resolver.system',side_effect=OSError('private keyed query')):
            self.message().finish(self.scan,None)
        self.assertEqual(6.7,self.scan['spam_score']);self.assertEqual(-6,self.scan['rbl_meta']['adjustment'])
        self.assertEqual(0,self.scan['rbl_report']['score']);self.assertFalse(self.scan['rbl_report']['complete'])
        self.assertEqual(1,len(self.scan['detections']));self.assertNotIn('private',str(self.scan))
        self.assertFalse(self.scan['rbl_report']['checks'][0]['observations'][0]['queried'])

    def test_disabled_dnswl_keeps_both_engine_views_and_final_policy_complete(self):
        from clamshield.mail_policy import evaluate,DEFAULTS
        subjects=self.meta_fixture(dnswl=True);current=self.runtime.load.return_value
        self.runtime.load.return_value=Applied(Snapshot(policy('psbl','spamcop'),{},REVISION),'b'*64,
            native_replay=current.native_replay,owned_replay=current.owned_replay)
        self.request.native_spam_score=6.7;self.request.native_rbl_subjects=json.dumps(subjects)
        self.scan.update(spam_threshold=5,spam_symbols=['HEADER','ABSENT'])
        self.scan['spam_report'].update(version=1,complete=1,score=6.7,threshold=5,engine_version='4.0.2',
            rules_version='fixture',reporter_sha256='e'*64,rules=[
                dict(name='HEADER',score=.7,description='Inert header',hits=1),
                dict(name='ABSENT',score=6,description='Inert mixed rule',hits=1)])
        message=self.message();native=message.native(Mock(),threshold={},deadline=time.monotonic()+2)
        with DnsFixture(lambda data,*_:reply(data,rcode=3)) as dns,patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver()):
            message.finish(self.scan,native)
            self.assertEqual(2,len(dns.events))
            self.assertTrue(all(not name.endswith('.dnswl.org') for _,name in dns.events))
        self.assertTrue(native['complete']);self.assertEqual(6.7,native['score'])
        self.assertTrue(self.scan['rbl_meta']['complete']);self.assertEqual(0,self.scan['rbl_meta']['adjustment'])
        decision=evaluate(DEFAULTS|dict(enabled=True),self.scan,sender='',sha256='a'*64)
        self.assertTrue(decision['scan_complete']);self.assertNotIn('RblMetaUnavailable',decision.get('scan_errors',[]))
        self.assertEqual(6.7,decision['spam_score']);self.assertEqual('junk',decision['action'])

    def test_unbound_plan_or_wrong_engine_score_issues_no_queries_and_keeps_av(self):
        for missing in (False,True):
            with self.subTest(missing=missing):
                self.meta_fixture();self.scan['detections']=[{'engine':'clamav','signature':'Inert','category':'malware'}]
                if missing:self.runtime.load.return_value=Applied(Snapshot(policy('psbl'),{},REVISION),'b'*64)
                else:self.scan['spam_score']=7.7
                with patch('clamshield.rbl_mail.Resolver.system') as resolver:
                    self.message().finish(self.scan,None);resolver.assert_not_called()
                self.assertIsNone(self.scan['spam_score']);self.assertEqual(1,len(self.scan['detections']))
                self.assertEqual('meta-unverified',self.scan['rbl_error']['reason'])
                self.assertEqual('owned-inputs',self.scan['rbl_error']['diagnostic']['stage'])
                self.assertEqual('missing-plan' if missing else 'engine-score-mismatch',self.scan['rbl_error']['diagnostic']['code'])
                if not missing:self.assertEqual((6.7,7.7),(self.scan['rbl_error']['diagnostic']['expected'],self.scan['rbl_error']['diagnostic']['observed']))

    def setUp(self):
        self.request=request(native_spam_score=None,native_rbl_subjects='',fd=99)
        self.subjects=evidence(revision=REVISION,domains=[])
        self.runtime=Mock();self.runtime.required.return_value=True
        self.runtime.load.return_value=Applied(Snapshot(policy('psbl','spamcop'),{},REVISION),'b'*64)
        replacement=patch('clamshield.rbl_mail.RblRuntime',return_value=self.runtime)
        replacement.start();self.addCleanup(replacement.stop)
        self.scan=dict(complete=True,spam_score=1.5,detections=[],errors=[],
                       spam_report=dict(rbl_subjects=self.subjects))

    def message(self):return MessageRbl(None,self.request,deadline=time.monotonic()+25)

    def test_local_message_skips_peer_ip_but_keeps_domain_content_and_malware(self):
        from clamshield.mail_bridge import MailRequest
        for flags in (0,2,3):
            with self.subTest(flags=flags):
                self.request=MailRequest('native-local','', '', '', 'local',('inbox@example.test',),flags,99,
                                         peer_pid=123,peer_start=1)
                current=policy('psbl','spamcop','spamhaus-dbl')
                self.runtime.load.return_value=Applied(Snapshot(current,{'spamhaus':'fixture-key'},REVISION),'b'*64)
                self.subjects['domains']=['example.com']
                scan=deepcopy(self.scan);scan['detections']=[dict(engine='clamav',signature='Inert',category='malware')]
                with DnsFixture(lambda data,*_:reply(data,['127.0.1.2'])) as dns,patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver()):
                    message=self.message();message.finish(scan,None)
                self.assertNotIn('rbl_error',scan)
                self.assertEqual('local-submission',scan['rbl_report']['context']['peer_status'])
                self.assertEqual(1,len(dns.events));self.assertIn('.dbl.dq.spamhaus.net',dns.events[0][1])
                self.assertEqual(1.5,scan['spam_score']);self.assertEqual(1,len(scan['detections']))
                self.assertEqual('',self.request.native_rbl_revision)
                self.assertEqual(('exempt',),message.context.native_rbl_eligibility)

    def test_runtime_verification_and_slow_dns_share_the_original_native_deadline(self):
        deadline=time.monotonic()+120
        message=MessageRbl(None,self.request,deadline=deadline)
        def delayed(data,*_):time.sleep(.65);return reply(data,['127.0.0.2'])
        with DnsFixture(delayed) as dns,patch('clamshield.rbl_mail.Resolver.system',return_value=__import__('clamshield.rbl_dns',fromlist=['Resolver']).Resolver([dns.address],timeout=2)):
            message.finish(self.scan,None)
        self.assertEqual(deadline,message.deadline)
        self.assertEqual(deadline,self.runtime.load.call_args.kwargs['deadline'])
        self.assertTrue(self.scan['complete']);self.assertEqual(2.7,self.scan['rbl_report']['score'])

    def test_one_real_query_and_separate_content_score_with_no_repeat(self):
        with (DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns,
                patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver())):
            message=self.message();message.finish(self.scan,None)
            self.assertEqual(1.5,self.scan['spam_score']);self.assertEqual(2.7,self.scan['rbl_report']['score'])
            self.assertEqual(1,len(dns.events));self.assertEqual('owned-spamd',self.scan['rbl_subject_source'])
            with self.assertRaises(EngineError):message.finish(self.scan,None)
            self.assertEqual(1,len(dns.events));self.runtime.load.assert_called_once()

    def test_old_early_native_score_is_neither_rescanned_nor_reused(self):
        self.request.native_spam_score=50
        message=self.message();native_scan=Mock()
        native=message.native(native_scan,threshold={},deadline=time.monotonic()+1)
        message.finish(self.scan,native)
        native_scan.assert_not_called()
        self.assertIsNone(self.scan['spam_score']);self.assertFalse(native['complete'])
        self.assertEqual('native-session-unbound',self.scan['rbl_error']['reason'])
        self.runtime.load.assert_not_called()

    def test_unused_early_native_scan_still_requires_its_own_proof(self):
        self.request.native_spam_score=2
        message=self.message()
        with patch('clamshield.rbl_mail.Resolver.system') as resolver:
            message.finish(self.scan,None);resolver.assert_not_called()
        self.assertEqual('native-session-unbound',self.scan['rbl_error']['reason'])

    def test_proven_native_score_is_reused_and_adds_same_report_once(self):
        self.request.native_spam_score=1.5
        self.request.native_rbl_subjects=json.dumps(self.subjects)
        message=self.message();native_scan=Mock()
        native=message.native(native_scan,threshold={'required_score':5},deadline=time.monotonic()+1)
        with (DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns,
                patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver())):
            message.finish(self.scan,native)
        native_scan.assert_not_called();self.assertEqual(1,len(dns.events))
        self.assertAlmostEqual(4.2,native['score']);self.assertEqual(1.5,native['content_score'])
        self.assertEqual(native['rbl'],self.scan['rbl_report']);self.assertNotIn('_rbl_payload',native)

    def test_proven_early_subjects_remain_available_when_owned_spam_scan_fails(self):
        self.request.native_spam_score=1.5;self.request.native_rbl_subjects=json.dumps(self.subjects)
        self.scan.update(complete=False,spam_score=None,errors=['EngineError']);self.scan.pop('spam_report')
        with (DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns,
                patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver())):
            self.message().finish(self.scan,None)
        self.assertEqual(2.7,self.scan['rbl_report']['score']);self.assertFalse(self.scan['complete'])
        self.assertEqual('native-spamd',self.scan['rbl_subject_source']);self.assertIsNone(self.scan['spam_score'])

    def test_resolver_failure_keeps_verified_content_and_malware(self):
        self.scan['detections']=[dict(engine='yara',signature='Inert',category='malware')]
        with patch('clamshield.rbl_mail.Resolver.system',side_effect=OSError('private keyed query')):
            self.message().finish(self.scan,None)
        self.assertEqual(1.5,self.scan['spam_score']);self.assertFalse(self.scan['complete'])
        self.assertEqual('evaluation-unavailable',self.scan['rbl_error']['reason'])
        self.assertEqual(1,len(self.scan['detections']));self.assertNotIn('private',str(self.scan))

    def test_dns_unknown_reply_adds_zero_and_does_not_mark_clean(self):
        with (DnsFixture(lambda data,*_:reply(data,['127.255.255.252'])) as dns,
                patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver())):
            self.message().finish(self.scan,None)
        self.assertEqual(0,self.scan['rbl_report']['score']);self.assertFalse(self.scan['rbl_report']['complete'])
        self.assertEqual(1.5,self.scan['spam_score']);self.assertEqual(2,len(dns.events))

    def test_unverified_runtime_preserves_malware_but_discards_unbound_spam(self):
        self.runtime.load.side_effect=EngineError('private credentials')
        self.scan['detections']=[dict(engine='clamav',signature='Inert',category='malware')]
        with patch('clamshield.rbl_mail.Resolver.system') as resolver:
            self.message().finish(self.scan,None);resolver.assert_not_called()
        self.assertIsNone(self.scan['spam_score']);self.assertFalse(self.scan['complete'])
        self.assertEqual(1,len(self.scan['detections']));self.assertNotIn('private',str(self.scan))

    def test_wrong_metadata_and_exhausted_budget_issue_no_dns_queries(self):
        for expired in (False,True):
            with self.subTest(expired=expired),patch('clamshield.rbl_mail.Resolver.system') as resolver:
                scan=deepcopy(self.scan);scan['spam_report']['rbl_subjects']['revision']='f'*64
                message=self.message()
                if expired:message.deadline=time.monotonic()-1
                message.finish(scan,None);resolver.assert_not_called()
                self.assertFalse(scan['complete']);self.assertIsNone(scan['spam_score'])

    def test_legacy_message_does_not_load_runtime_or_change_scores(self):
        self.runtime.required.return_value=False;self.request.native_rbl_revision=''
        self.scan.pop('spam_report');original=deepcopy(self.scan)
        self.message().finish(self.scan,None)
        self.assertEqual(original,self.scan);self.runtime.load.assert_not_called()


if __name__=='__main__':unittest.main()
