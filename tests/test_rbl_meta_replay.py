from copy import deepcopy
import json
import time
import unittest

from clamshield.errors import ClamShieldError
from clamshield.rbl_decision import Snapshot
from clamshield.rbl_meta_replay import Replay,validate_correction
from test_rbl import DnsFixture,reply
from test_rbl_decision import policy,request,REVISION
from test_rbl_inventory import catalog,rule
from test_rbl_subjects import evidence as subjects


def leaf(name,identifier,condition=None):
    zones={'PSBL':'psbl.surriel.com','SC':'bl.spamcop.net','WL':'list.dnswl.org'}
    return rule(name,rbl=['check_rbl',[identifier,zones[name]]+([condition] if condition else [])])


def meta(name,text,dependencies,score=1):
    return rule(name,[0,score,0,score],dependencies=dependencies,meta=text)


def check(dns,*enabled,domains=(),complete=True):
    return Snapshot(policy(*enabled),{'spamhaus':'fixture-key'},REVISION).check(
        request(),domains=domains,domains_complete=complete,resolver=dns.resolver(),deadline=time.monotonic()+2)


class ReplayTests(unittest.TestCase):
    def policy_fixture(self,dns):
        plan=Replay(catalog(leaf('SC','s'),meta('NO_SC','HEADER && !SC',['HEADER','SC'],6)))
        report=check(dns,'psbl','spamcop')
        evidence=dict(schema=1,plans=[plan.digest],score_set=1,complete=True,reason=None,engine_score=6.7,
            counts={'HEADER':1},weights={'NO_SC':6},hits={'NO_SC':1},charges={'NO_SC':6})
        metadata=subjects(schema=2,revision=REVISION,domains=[],meta=evidence)
        detail=dict(score=6.7,threshold=5,engine_version='fixture',rules_version='fixture',reporter_sha256='b'*64,
            rules=[dict(name='HEADER',score=.7,description='Inert content signal',hits=1),
                   dict(name='NO_SC',score=6,description='Inert mixed rule',hits=1)],rbl_subjects=metadata)
        return dict(complete=True,errors=[],spam_score=6.7,spam_threshold=5,spam_symbols=['HEADER','NO_SC'],
            spam_report=detail,detections=[],rbl_report=report,rbl_meta=plan.correct(report,evidence))

    def test_mail_policy_consumes_correction_once_without_rewriting_original_engine_report(self):
        from clamshield.mail_policy import effective,evaluate
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:scan=self.policy_fixture(dns)
        original=deepcopy(scan);policy=effective({'enabled':True})
        first=evaluate(policy,scan,sender='',sha256='a'*64);second=evaluate(policy,scan,sender='',sha256='a'*64)
        self.assertEqual(original,scan);self.assertEqual(first,second)
        self.assertAlmostEqual(3.4,first['spam_score']);self.assertEqual('deliver',first['action'])
        self.assertEqual('incomplete',first['classification']);self.assertFalse(first['scan_complete'])
        self.assertEqual(6.7,first['spamassassin']['score']);self.assertAlmostEqual(.7,first['spamassassin']['effective_score'])
        self.assertEqual(6,first['spamassassin']['rules'][1]['score']);self.assertEqual(2.7,first['rbl']['score'])

    def test_true_negative_preserves_configured_rule_but_unverified_correction_adds_no_points_or_hides_av(self):
        from clamshield.mail_policy import effective,evaluate
        with DnsFixture(lambda data,*_:reply(data,rcode=3)) as dns:scan=self.policy_fixture(dns)
        self.assertEqual(0,scan['rbl_meta']['adjustment'])
        result=evaluate(effective({'enabled':True}),scan,sender='',sha256='a'*64)
        self.assertEqual('junk',result['action']);self.assertEqual(6.7,result['spam_score'])
        for mismatch in ('adjustment','engine_score','missing-report','malformed-metadata'):
            invalid=deepcopy(scan)
            if mismatch=='adjustment':invalid['rbl_meta']['adjustment']=10
            elif mismatch=='engine_score':invalid['spam_report']['rbl_subjects']['meta']['engine_score']=7.7
            elif mismatch=='malformed-metadata':invalid['spam_report']['rbl_subjects']['meta']['weights']['NO_SC']=True
            else:invalid.pop('spam_report')
            result=evaluate(effective({'enabled':True}),invalid,sender='',sha256='a'*64)
            self.assertEqual('deliver',result['action']);self.assertIn(result['spam_score'],(0,None))
            self.assertFalse(result['scan_complete']);self.assertIn('InvalidRblMeta',result['scan_errors'])
            invalid['detections']=[dict(engine='clamav',signature='Inert',category='malware')]
            result=evaluate(effective({'enabled':True,'malware_action':'tag'}),invalid,sender='',sha256='a'*64)
            self.assertEqual('tag',result['action']);self.assertEqual('malware',result['classification'])

    def test_unavailable_spam_score_does_not_discard_independent_malware_policy(self):
        from clamshield.mail_policy import effective,evaluate
        scan=dict(complete=True,errors=[],spam_score=None,detections=[dict(engine='clamav',signature='Inert',category='malware')])
        result=evaluate(effective({'enabled':True,'malware_action':'tag'}),scan,sender='',sha256='a'*64)
        self.assertEqual('tag',result['action']);self.assertEqual('malware',result['classification'])
        self.assertFalse(result['scan_complete']);self.assertIn('SpamUnavailable',result['scan_errors'])

    def test_trusted_producer_charge_correction_is_bound_to_plan_and_score_set(self):
        plan=Replay(catalog(leaf('WL','w'),meta('NO_WL','HEADER && !WL',['HEADER','WL'])))
        self.assertEqual({'sha256':plan.digest,'inputs':['HEADER'],'rules':['NO_WL']},plan.request)
        evidence=dict(schema=1,plans=[plan.digest],score_set=1,complete=True,reason=None,engine_score=1.7,
            counts={'HEADER':1},weights={'NO_WL':1},hits={'NO_WL':1},charges={'NO_WL':1})
        with DnsFixture(lambda data,*_:reply(data,rcode=2)) as dns:report=check(dns,'dnswl')
        result=plan.correct(report,evidence)
        self.assertEqual(result,validate_correction(result,report))
        stored=deepcopy(result);stored['adjustment']=4
        with self.assertRaises(ClamShieldError):validate_correction(stored,report)
        stored=deepcopy(result);stored['schema']=True
        with self.assertRaises(ClamShieldError):validate_correction(stored,report)
        self.assertAlmostEqual(.7,result['corrected_score']);self.assertEqual(-1,result['adjustment'])
        self.assertFalse(result['complete']);self.assertEqual(1.7,evidence['engine_score'])
        for changes in ({'plans':['f'*64]},{'weights':{'NO_WL':2},'charges':{'NO_WL':2}},
                {'counts':{}},{'complete':False,'reason':'evidence-limit','counts':{},'weights':{},'hits':{},'charges':{}}):
            with self.subTest(changes=changes),self.assertRaises(ClamShieldError):plan.correct(report,evidence|changes)

    def evaluate(self,plan,report,*,counts=None,hits=None,complete=True):
        return plan.evaluate(report,counts=counts or dict.fromkeys(plan.plan['inputs'],0),
            original_hits=hits or dict.fromkeys(plan.plan['rules'],0),score_set=1,engine_complete=complete)

    def test_first_match_does_not_manufacture_negated_later_list_hit(self):
        plan=Replay(catalog(leaf('PSBL','p'),leaf('SC','s'),
            meta('NO_SC','HEADER && !SC',['HEADER','SC']),
            meta('BULK','HEADER && PSBL',['HEADER','PSBL'],2),
            meta('WRAP','PSBL',['PSBL'],.01),
            meta('NEXT','NO_SC || BULK',['NO_SC','BULK'],3)))
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:
            report=check(dns,'psbl','spamcop')
            result=self.evaluate(plan,report,counts={'HEADER':1},hits={'NO_SC':1,'BULK':0,'WRAP':0,'NEXT':1})
            self.assertEqual(1,len(dns.events))
        rows={row['name']:row for row in result['rules']}
        self.assertIsNone(rows['NO_SC']['truth']);self.assertEqual(0,rows['NO_SC']['after'])
        self.assertTrue(rows['NEXT']['truth']);self.assertEqual(3,rows['NEXT']['after'])
        self.assertEqual(0,rows['WRAP']['after']);self.assertEqual(1,result['adjustment'])
        self.assertFalse(result['complete']);self.assertEqual(2.7,report['score'])

    def test_actual_negative_can_support_absence_rule_but_dns_error_cannot(self):
        plan=Replay(catalog(leaf('WL','w'),meta('NO_WL','HEADER && !WL',['HEADER','WL'])))
        for code,expected,adjustment in ((3,True,0),(2,None,-1)):
            with DnsFixture(lambda data,*_:reply(data,rcode=code)) as dns:
                result=self.evaluate(plan,check(dns,'dnswl'),counts={'HEADER':1},hits={'NO_WL':1})
            self.assertIs(result['rules'][0]['truth'],expected)
            self.assertEqual(adjustment,result['adjustment'])
            self.assertEqual(code==3,result['complete'])

    def test_pure_wrappers_do_not_make_first_match_or_disabled_coverage_incomplete(self):
        plan=Replay(catalog(leaf('SC','s'),leaf('WL','w'),
            meta('WRAP_SC','SC',['SC'],.01),meta('WRAP_WL','WL',['WL'],-.01)))
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:
            report=check(dns,'psbl','spamcop')
            result=self.evaluate(plan,report,hits={'WRAP_SC':0,'WRAP_WL':0})
            self.assertEqual(1,len(dns.events))
        self.assertTrue(result['complete']);self.assertEqual(3,result['schema'])
        rows={row['name']:row for row in result['rules']}
        self.assertIsNone(rows['WRAP_SC']['truth']);self.assertIs(rows['WRAP_WL']['truth'],False)
        self.assertTrue(all(row['after']==0 for row in result['rules']))
        # The report still says skipped, rather than pretending SpamCop was
        # queried and negative; a genuinely failed selected check stays partial.
        self.assertEqual('skipped-after-match',report['checks'][0]['observations'][1]['state'])
        with DnsFixture(lambda data,*_:reply(data,rcode=2)) as dns:
            self.assertFalse(self.evaluate(plan,check(dns,'spamcop'))['complete'])

    def test_old_frozen_wrapper_corrections_keep_their_original_completeness(self):
        plan=Replay(catalog(leaf('WL','w'),meta('WRAP_WL','WL',['WL'],-.01)))
        evidence=dict(schema=1,plans=[plan.digest],score_set=1,complete=True,reason=None,engine_score=1.7,
            counts={},weights={'WRAP_WL':-.01},hits={'WRAP_WL':0},charges={'WRAP_WL':0})
        with DnsFixture(lambda data,*_:reply(data,rcode=3)) as dns:report=check(dns)
        old=plan.correct(report,evidence,schema=1);current=plan.correct(report,evidence)
        self.assertFalse(old['complete']);self.assertTrue(current['complete'])
        self.assertEqual(old,validate_correction(old,report))
        self.assertEqual(current,validate_correction(current,report))
        altered=deepcopy(old);altered['complete']=True
        with self.assertRaises(ClamShieldError):validate_correction(altered,report)

    def test_unexecuted_content_rule_is_unknown_even_when_engine_finished(self):
        plan=Replay(catalog(leaf('PSBL','p'),meta('NO_HEADER','PSBL && !HEADER',['PSBL','HEADER'])))
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:
            result=self.evaluate(plan,check(dns,'psbl'),counts={'HEADER':None})
        self.assertIsNone(result['rules'][0]['truth']);self.assertEqual(0,result['adjustment'])
        self.assertFalse(result['complete'])

    def test_disabled_list_is_inactive_but_ineligible_and_partial_inputs_remain_unknown(self):
        plan=Replay(catalog(leaf('WL','w'),meta('NO_WL','HEADER && !WL',['HEADER','WL'])))
        with DnsFixture(lambda data,*_:reply(data,rcode=3)) as dns:
            disabled=self.evaluate(plan,check(dns),counts={'HEADER':1},hits={'NO_WL':1})
            partial=self.evaluate(plan,check(dns,'dnswl'),counts={'HEADER':1},hits={'NO_WL':1},complete=False)
            local=Snapshot(policy('dnswl'),{},REVISION).check(request(flags=0),domains=[],
                domains_complete=True,resolver=dns.resolver(),deadline=time.monotonic()+2)
            ineligible=self.evaluate(plan,local,counts={'HEADER':1},hits={'NO_WL':1})
        self.assertTrue(disabled['complete']);self.assertIs(disabled['rules'][0]['truth'],True)
        self.assertEqual(0,disabled['adjustment'])
        for result in (partial,ineligible):
            self.assertFalse(result['complete']);self.assertIsNone(result['rules'][0]['truth'])
            self.assertEqual(-1,result['adjustment'])

    def test_disabled_dnswl_keeps_real_khop_rule_complete_without_a_lookup(self):
        value=catalog(leaf('WL','w'),
            meta('__RCVD_IN_DNSWL','WL',['WL'],0),
            meta('KHOP_HELO_FCRDNS','__HELO_NOT_RDNS && ! (__VIA_ML || __freemail_safe || __RCVD_IN_DNSWL || __NOT_SPOOFED || __RDNS_SHORT)',
                 ['__HELO_NOT_RDNS','__VIA_ML','__freemail_safe','__RCVD_IN_DNSWL','__NOT_SPOOFED','__RDNS_SHORT']))
        plan=Replay(value)
        counts=dict.fromkeys(plan.plan['inputs'],0);counts['__HELO_NOT_RDNS']=1
        evidence=dict(schema=1,plans=[plan.digest],score_set=1,complete=True,reason=None,engine_score=1.7,
            counts=counts,weights={name:row['scores'][1] for name,row in plan.plan['rules'].items()},
            hits={'KHOP_HELO_FCRDNS':1,'__RCVD_IN_DNSWL':0},charges={'KHOP_HELO_FCRDNS':1,'__RCVD_IN_DNSWL':0})
        with DnsFixture(lambda *_:self.fail('Disabled DNSWL must not be queried')) as dns:
            report=check(dns);current=plan.correct(report,evidence)
            self.assertEqual([],dns.events)
        self.assertTrue(current['complete']);self.assertEqual(1.7,current['corrected_score'])
        self.assertEqual(current,validate_correction(current,report))
        for schema in (1,2):
            old=plan.correct(report,evidence,schema=schema)
            self.assertFalse(old['complete']);self.assertAlmostEqual(.7,old['corrected_score'])
            self.assertEqual(old,validate_correction(old,report))

    def test_disabled_positive_list_is_false_and_other_unknown_inputs_stay_unknown(self):
        plan=Replay(catalog(leaf('WL','w'),meta('HAS_WL','HEADER && WL',['HEADER','WL']),
            meta('NO_WL','HEADER && !WL',['HEADER','WL'])))
        with DnsFixture(lambda *_:self.fail('Disabled list must not be queried')) as dns:
            report=check(dns)
            result=self.evaluate(plan,report,counts={'HEADER':1},hits={'HAS_WL':1,'NO_WL':0})
            partial=self.evaluate(plan,report,counts={'HEADER':None})
        rows={row['name']:row for row in result['rules']}
        self.assertIs(rows['HAS_WL']['truth'],False);self.assertIs(rows['NO_WL']['truth'],True)
        self.assertEqual(0,result['adjustment']);self.assertTrue(result['complete'])
        self.assertFalse(partial['complete'])
        self.assertIsNone(next(row for row in partial['rules'] if row['name']=='NO_WL')['truth'])

    def test_domain_hits_are_one_signal_even_with_multiple_domains_and_categories(self):
        plan=Replay(catalog(rule('DBL',uri=dict(zone='fixture-key.dbl.dq.spamhaus.net',
            type='A',is_rhsbl=1),flags='domains_only'),meta('CONTENT','HEADER && DBL',['HEADER','DBL'],1.5),
            meta('WRAP','DBL',['DBL'],.01)))
        with DnsFixture(lambda data,*_:reply(data,['127.0.1.2','127.0.1.5'])) as dns:
            report=check(dns,'spamhaus-dbl',domains=['a.example','b.example'])
            result=self.evaluate(plan,report,counts={'HEADER':1})
            self.assertEqual(2,len(dns.events))
        self.assertEqual(2.5,report['score']);self.assertEqual(1.5,result['adjustment'])
        self.assertTrue(result['complete']);self.assertNotIn('fixture-key',json.dumps(plan.plan))

    def test_empty_and_truncated_domain_discovery_have_different_meaning(self):
        plan=Replay(catalog(rule('DBL',uri=dict(zone='dbl.spamhaus.org',type='A',is_rhsbl=1),flags='domains_only'),
            meta('NO_DBL','HEADER && !DBL',['HEADER','DBL'])))
        with DnsFixture(lambda data,*_:reply(data,rcode=3)) as dns:
            full=self.evaluate(plan,check(dns,'spamhaus-dbl'),counts={'HEADER':1})
            partial=self.evaluate(plan,check(dns,'spamhaus-dbl',complete=False),counts={'HEADER':1})
            self.assertEqual([],dns.events)
        self.assertTrue(full['rules'][0]['truth']);self.assertTrue(full['complete'])
        self.assertIsNone(partial['rules'][0]['truth']);self.assertFalse(partial['complete'])

    def test_component_alias_cannot_inherit_other_zen_component_hits(self):
        value=catalog(rule('SBL',rbl=['check_rbl',['s','private-key.sbl.dq.spamhaus.net']]),
            meta('CONTENT','SBL && HEADER',['SBL','HEADER']))
        plan=Replay(value)
        self.assertNotIn('xbl',plan.plan['leaves']['SBL']['categories'])
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.4'])) as dns:
            result=self.evaluate(plan,check(dns,'spamhaus-zen'),counts={'HEADER':1})
        self.assertFalse(result['rules'][0]['truth']);self.assertEqual(0,result['adjustment'])

    def test_unsupported_cycles_dynamic_counts_and_missing_weights_require_review(self):
        cases=[catalog(leaf('PSBL','p'),meta('BAD','system(PSBL)',['PSBL'])),
            catalog(leaf('PSBL','p'),meta('A','PSBL || B',['PSBL','B']),meta('B','A',['A'])),
            catalog(leaf('PSBL','p'),rule('MULTI',[0,1,0,1],meta='PSBL',dependencies=['PSBL'],flags='multiple')),
            catalog(rule('PSBL',rbl=['check_rbl',['p','psbl.surriel.com','(?{code})']]),meta('WRAP','PSBL',['PSBL'])),
            catalog(leaf('PSBL','p'),rule('MISS',[0,None,0,None],meta='PSBL',dependencies=['PSBL']))]
        for value in cases:
            with self.subTest(value=value),self.assertRaises(ClamShieldError):Replay(value)

    def test_engine_evidence_is_exact_bounded_and_plan_does_not_follow_later_mutation(self):
        value=catalog(leaf('PSBL','p'),meta('CONTENT','HEADER && PSBL',['HEADER','PSBL'],2))
        plan=Replay(value);digest=plan.digest;value['rules'][-1]['scores'][1]=90
        exposed=plan.plan;exposed['rules']['CONTENT']['scores'][1]=80
        self.assertEqual(2,plan.plan['rules']['CONTENT']['scores'][1]);self.assertEqual(digest,plan.digest)
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:report=check(dns,'psbl')
        valid=dict(counts={'HEADER':1},original_hits={'CONTENT':0},score_set=1,engine_complete=True)
        for fields in ({'counts':{}},{'counts':{'HEADER':True}},{'counts':{'HEADER':1001}},
                {'original_hits':{}},{'original_hits':{'CONTENT':2}},{'score_set':True},{'engine_complete':1}):
            with self.subTest(fields=fields),self.assertRaises(ClamShieldError):plan.evaluate(report,**(valid|fields))
        changed=deepcopy(report);changed['checks'][0]['observations'][0]['codes']=['127.0.0.38']
        with self.assertRaises(ClamShieldError):plan.evaluate(changed,**valid)

    def test_frozen_plan_roundtrip_never_uses_current_weights_and_rejects_false_dependencies(self):
        value=Replay(catalog(leaf('PSBL','p'),meta('CONTENT','HEADER && PSBL',['HEADER','PSBL'],2)))
        saved=value.plan;restored=Replay.from_plan(saved);self.assertEqual(value.digest,restored.digest)
        self.assertEqual(['spam'],saved['leaves']['PSBL']['categories'])
        mutations=[]
        for change in ('weight','kind','order','input','code','expression','cycle'):
            item=deepcopy(saved)
            if change=='weight':item['rules']['CONTENT']['scores']=[0,None,0,0]
            elif change=='kind':item['rules']['CONTENT']['kind']='category-signal'
            elif change=='order':item['order']=[]
            elif change=='input':item['inputs']=[]
            elif change=='code':item['leaves']['PSBL']={'id':'psbl','codes':['127.0.0.38']}
            elif change=='expression':item['rules']['CONTENT']['expression']='system(HEADER)'
            else:item['rules']['CONTENT']['expression']='CONTENT && PSBL'
            mutations.append(item)
        for item in mutations:
            with self.assertRaises(ClamShieldError):Replay.from_plan(item)


if __name__=='__main__':unittest.main()
