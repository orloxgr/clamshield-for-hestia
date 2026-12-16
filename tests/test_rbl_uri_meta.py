from copy import deepcopy
import json
import time
import unittest
from unittest.mock import Mock,patch

from clamshield.errors import ClamShieldError
from clamshield.rbl_decision import Snapshot
from clamshield.rbl_dns import MessageResolver
from clamshield.rbl_meta_replay import Replay,validate_correction
from clamshield.rbl_runtime import Applied,RblRuntime,require_capacity
from clamshield.rbl_uri_rules import UriRules
from test_rbl import DnsFixture,reply
from test_rbl_decision import policy,request,REVISION
from test_rbl_inventory import catalog,rule
from test_rbl_subjects import evidence as subjects
from test_rbl_uri_rules import HOSTS,handler
import test_rbl_mail as mail_fixtures


def source(base=0):
    uri=dict(zone='fixture-key.zen.dq.spamhaus.net',type='A',is_rhsbl=0,subtest='2130706434-2130706434')
    return catalog(rule('URL_ZERO',[0,base,0,base],uri=uri,flags='net a'),
        rule('URI_WRAP',[0,3,0,3],meta='URL_ZERO',dependencies=['URL_ZERO']),
        rule('URI_HIGH',[0,4,0,4],meta='URI_WRAP',dependencies=['URI_WRAP']),
        rule('URI_MIX',[0,1.2,0,1.2],meta='HEADER && URL_ZERO',dependencies=['HEADER','URL_ZERO']),
        rule('URI_ABSENT',[0,6,0,6],meta='HEADER && !URL_ZERO',dependencies=['HEADER','URL_ZERO']))


def evidence(plan):
    weights={name:row['scores'][1] for name,row in plan.plan['rules'].items()}
    hits={name:int(name=='URI_ABSENT') for name in weights}
    return dict(schema=1,plans=[plan.digest],score_set=1,complete=True,reason=None,engine_score=6.7,
        counts={'HEADER':1},weights=weights,hits=hits,charges={name:weights[name]*hits[name] for name in weights})


def results(dns,raw=None,*,enabled=True,hosts=HOSTS,complete=True):
    raw=raw or source();uri=UriRules.from_catalog(raw);plan=Replay(raw,uri=uri)
    profile=policy('spamhaus-zen') if enabled else policy()
    resolver=MessageResolver(dns.resolver());snapshot=Snapshot(profile,{'spamhaus':'fixture-key'},REVISION)
    root=snapshot.check(request(),domains=[],domains_complete=True,resolver=resolver,deadline=time.monotonic()+2)
    found=uri.evaluate(revision=REVISION,hosts=hosts,hosts_complete=complete,score_set=1,enabled=enabled,
        resolver=resolver,key='fixture-key',deadline=time.monotonic()+2,required=plan.uri_inputs)
    return plan,root,found,plan.correct(root,evidence(plan),uri=found)


class UriMetaTests(unittest.TestCase):
    def test_zero_weight_required_input_and_nested_wrappers_count_greatest_once(self):
        with DnsFixture(handler) as dns:plan,root,uri,result=results(dns);queries=list(dns.events)
        self.assertEqual(['URL_ZERO'],plan.uri_inputs);self.assertEqual(['HEADER'],plan.request['inputs'])
        self.assertEqual('uri-signal',plan.plan['rules']['URI_HIGH']['kind']);self.assertEqual('mixed',plan.plan['rules']['URI_MIX']['kind'])
        self.assertEqual(['URL_ZERO'],uri['required']);self.assertTrue(uri['rules'][0]['truth']);self.assertEqual(0,uri['score'])
        self.assertEqual(4,result['uri']['score']);self.assertAlmostEqual(-.8,result['adjustment'])
        self.assertAlmostEqual(5.9,result['corrected_score']);self.assertTrue(result['complete'])
        self.assertEqual(1,sum(name.endswith('.zen.dq.spamhaus.net') for _,name in queries))
        self.assertEqual(result,validate_correction(result,root,uri=uri));self.assertNotIn('fixture-key',json.dumps(result))

    def test_base_uri_weight_is_part_of_the_same_maximum_not_added_twice(self):
        with DnsFixture(handler) as dns:_plan,_root,uri,result=results(dns,source(1.5))
        self.assertEqual(1.5,uri['score']);self.assertEqual(4,result['uri']['score'])
        self.assertEqual(2.5,next(row['after'] for row in result['rules'] if row['name']=='URI_HIGH'))
        self.assertAlmostEqual(5.9,result['corrected_score']+uri['score'])

    def test_disabled_uri_is_inactive_but_provider_error_stays_unknown(self):
        def negative(data,name,*args):return reply(data,rcode=3) if name.endswith('.zen.dq.spamhaus.net') else handler(data,name,*args)
        def failed(data,name,*args):return reply(data,rcode=2) if name.endswith('.zen.dq.spamhaus.net') else handler(data,name,*args)
        with DnsFixture(negative) as dns:_p,_r,_u,clear=results(dns)
        self.assertEqual(0,clear['adjustment']);self.assertTrue(clear['complete'])
        with DnsFixture(failed) as dns:_p,_r,_u,unavailable=results(dns)
        with DnsFixture(handler) as dns:plan,root,uri,disabled=results(dns,enabled=False);self.assertEqual([],dns.events)
        self.assertEqual(0,disabled['adjustment']);self.assertTrue(disabled['complete'])
        self.assertIs(next(row['truth'] for row in disabled['rules'] if row['name']=='URI_ABSENT'),True)
        self.assertEqual(disabled,validate_correction(disabled,root,uri=uri))
        self.assertEqual(-6,unavailable['adjustment']);self.assertFalse(unavailable['complete'])
        self.assertIsNone(next(row['truth'] for row in unavailable['rules'] if row['name']=='URI_ABSENT'))
        for schema in (1,2):
            old=plan.correct(root,evidence(plan),uri=uri,schema=schema)
            self.assertEqual(-6,old['adjustment']);self.assertFalse(old['complete'])
            self.assertEqual(old,validate_correction(old,root,uri=uri))

    def test_empty_hosts_are_negative_and_incomplete_host_discovery_is_unknown(self):
        with DnsFixture(handler) as dns:_p,_r,_u,empty=results(dns,hosts=[])
        with DnsFixture(handler) as dns:_p,_r,_u,missing=results(dns,hosts=None,complete=False)
        self.assertEqual(0,empty['adjustment']);self.assertTrue(empty['complete'])
        self.assertEqual(-6,missing['adjustment']);self.assertFalse(missing['complete'])

    def test_frozen_correction_requires_matching_uri_plan_context_and_required_inputs(self):
        with DnsFixture(handler) as dns:plan,root,uri,result=results(dns)
        with self.assertRaises(ClamShieldError):validate_correction(result,root)
        for change in ('weight','required','revision','enabled','score','kind'):
            altered=deepcopy(uri);correction=deepcopy(result)
            if change=='weight':altered['plan']['rules']['URL_ZERO']['scores'][1]=9
            elif change=='required':altered.pop('required')
            elif change=='revision':altered['revision']='f'*64
            elif change=='enabled':altered['enabled']=False
            elif change=='score':correction['uri']['score']=99
            else:correction['plan']['rules']['URI_HIGH']['kind']='mixed'
            with self.subTest(change=change),self.assertRaises(ClamShieldError):validate_correction(correction,root,uri=altered)
        self.assertEqual(plan.digest,Replay.from_plan(plan.plan).digest)

    def test_uri_and_peer_zen_are_independent_subjects_in_a_mixed_rule(self):
        from clamshield.rbl_inventory import summarize
        raw=source();raw['rules']+= [rule('PEER',rbl=['check_rbl',['peer','zen.spamhaus.org']]),
            rule('BOTH',[0,2,0,2],meta='PEER && URL_ZERO',dependencies=['PEER','URL_ZERO'])]
        plan=Replay(raw);self.assertEqual('mixed',plan.plan['rules']['BOTH']['kind'])
        self.assertNotIn('id',plan.plan['leaves']['URL_ZERO']);self.assertEqual('spamhaus-zen',plan.plan['leaves']['PEER']['id'])
        inventory=summarize(raw);self.assertEqual('uri-signal',inventory['meta_rules']['URI_HIGH']['kind'])
        self.assertEqual('mixed',inventory['meta_rules']['BOTH']['kind'])
        self.assertEqual(0,inventory['lists']['spamhaus-zen']['category_scores']['sbl'][1])

    def test_frozen_uri_baseline_survives_owned_dns_deny_and_is_required_for_storage(self):
        raw=source();uri=UriRules.from_catalog(raw);plan=Replay(raw,uri=uri)
        denied=deepcopy(raw);denied['dns_query_blocked']={'zen.spamhaus.org':1,'fixture-key.zen.dq.spamhaus.net':1}
        RblRuntime.validate_frozen(denied,plan,uri)
        record=dict(schema=1,generation='b'*64,policy=policy('spamhaus-zen'),keys={'spamhaus':'fixture-key'})
        with self.assertRaises(ClamShieldError):require_capacity(record,[],replay={scope:plan.plan for scope in ('native','owned')})
        require_capacity(record,[],replay={scope:plan.plan for scope in ('native','owned')},uri={scope:uri.plan for scope in ('native','owned')})

    def test_negative_pure_uri_weight_requires_review(self):
        raw=source();raw['rules'][1]['scores']=[0,-1,0,-1]
        with self.assertRaises(ClamShieldError):Replay(raw)

    def test_administrative_uri_input_cannot_trigger_negation_points(self):
        raw=source();raw['rules'][0]['uri']['subtest']='2147483647-2147483647'
        with DnsFixture(handler) as dns:_p,_r,uri,result=results(dns,raw)
        self.assertEqual('administrative-no-points',uri['rules'][0]['reason'])
        self.assertFalse(result['complete']);self.assertEqual(-6,result['adjustment'])
        self.assertIsNone(next(row['truth'] for row in result['rules'] if row['name']=='URI_ABSENT'))

    def test_known_positive_survives_partial_discovery_without_becoming_complete(self):
        with DnsFixture(handler) as dns:_p,_r,_uri,result=results(dns,complete=False)
        self.assertEqual(4,result['uri']['score']);self.assertAlmostEqual(-.8,result['adjustment'])
        self.assertFalse(result['complete'])


class BrokerUriMetaTests(unittest.TestCase):
    setUp=mail_fixtures.MessageRblTests.setUp
    message=mail_fixtures.MessageRblTests.message

    def setup_uri(self):
        raw=source();uri=UriRules.from_catalog(raw);plan=Replay(raw,uri=uri);meta=evidence(plan)
        discovery=subjects(schema=3,revision=REVISION,hosts=HOSTS,hosts_complete=True,hosts_reason=None,meta=meta)
        self.runtime.load.return_value=Applied(Snapshot(policy('spamhaus-zen'),{'spamhaus':'fixture-key'},REVISION),'b'*64,
            native_replay=plan,owned_replay=plan,native_uri=uri,owned_uri=uri)
        self.scan.update(spam_score=6.7,spam_threshold=5,spam_symbols=['HEADER','URI_ABSENT'],
            spam_report=dict(version=1,complete=1,score=6.7,threshold=5,engine_version='4.0.2',rules_version='fixture',reporter_sha256='e'*64,
                rules=[dict(name='HEADER',score=.7,description='Inert header',hits=1),dict(name='URI_ABSENT',score=6,description='Inert absence rule',hits=1)],
                rbl_subjects=discovery))
        return discovery

    def test_both_engine_views_share_uri_dns_and_policy_counts_maximum_once(self):
        from clamshield.mail_policy import evaluate,DEFAULTS
        discovery=self.setup_uri();self.request.native_spam_score=6.7;self.request.native_rbl_subjects=json.dumps(discovery)
        message=self.message();native=message.native(Mock(),threshold={},deadline=time.monotonic()+2)
        with DnsFixture(handler) as dns,patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver()):
            message.finish(self.scan,native);packets=list(dns.events)
        self.assertEqual(1,sum(name.endswith('.zen.dq.spamhaus.net') for _,name in packets))
        self.assertAlmostEqual(-.8,self.scan['rbl_meta']['adjustment']);self.assertEqual(0,self.scan['rbl_uri']['score'])
        self.assertTrue(all(not row['queried'] for row in native['rbl_uri']['observations']))
        result=evaluate(dict(DEFAULTS,enabled=True),self.scan,sender='',sha256='a'*64)
        self.assertAlmostEqual(5.9+result['rbl']['score'],result['spam_score']);self.assertTrue(result['scan_complete'])
        self.assertAlmostEqual(result['spam_score'],native['score']);self.assertEqual(6.7,self.scan['spam_score'])

    def test_unbound_uri_metadata_cannot_keep_absence_points_or_hide_malware(self):
        from clamshield.mail_policy import evaluate,DEFAULTS
        self.setup_uri()
        with DnsFixture(handler) as dns,patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver()):self.message().finish(self.scan,None)
        self.scan['rbl_uri']['hosts']=[]
        self.scan['detections']=[dict(engine='clamav',signature='Inert',category='malware')]
        result=evaluate(dict(DEFAULTS,enabled=True,malware_action='tag'),self.scan,sender='',sha256='a'*64)
        self.assertEqual('malware',result['classification']);self.assertEqual('tag',result['action'])
        self.assertFalse(result['scan_complete']);self.assertIn('InvalidRblMeta',result['scan_errors'])
        self.assertLessEqual(result['spam_score'],result['rbl']['score'])


if __name__=='__main__':unittest.main()
