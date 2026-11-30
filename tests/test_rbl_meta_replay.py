from copy import deepcopy
import json
import time
import unittest

from clamshield.errors import ClamShieldError
from clamshield.rbl_decision import Snapshot
from clamshield.rbl_meta_replay import Replay
from test_rbl import DnsFixture,reply
from test_rbl_decision import policy,request,REVISION
from test_rbl_inventory import catalog,rule


def leaf(name,identifier,condition=None):
    zones={'PSBL':'psbl.surriel.com','SC':'bl.spamcop.net','WL':'list.dnswl.org'}
    return rule(name,rbl=['check_rbl',[identifier,zones[name]]+([condition] if condition else [])])


def meta(name,text,dependencies,score=1):
    return rule(name,[0,score,0,score],dependencies=dependencies,meta=text)


def check(dns,*enabled,domains=(),complete=True):
    return Snapshot(policy(*enabled),{'spamhaus':'fixture-key'},REVISION).check(
        request(),domains=domains,domains_complete=complete,resolver=dns.resolver(),deadline=time.monotonic()+2)


class ReplayTests(unittest.TestCase):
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

    def test_unexecuted_content_rule_is_unknown_even_when_engine_finished(self):
        plan=Replay(catalog(leaf('PSBL','p'),meta('NO_HEADER','PSBL && !HEADER',['PSBL','HEADER'])))
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:
            result=self.evaluate(plan,check(dns,'psbl'),counts={'HEADER':None})
        self.assertIsNone(result['rules'][0]['truth']);self.assertEqual(0,result['adjustment'])
        self.assertFalse(result['complete'])

    def test_disabled_ineligible_and_partial_engine_inputs_remain_unknown(self):
        plan=Replay(catalog(leaf('WL','w'),meta('NO_WL','HEADER && !WL',['HEADER','WL'])))
        with DnsFixture(lambda data,*_:reply(data,rcode=3)) as dns:
            disabled=self.evaluate(plan,check(dns),counts={'HEADER':1},hits={'NO_WL':1})
            partial=self.evaluate(plan,check(dns,'dnswl'),counts={'HEADER':1},hits={'NO_WL':1},complete=False)
            local=Snapshot(policy('dnswl'),{},REVISION).check(request(flags=0),domains=[],
                domains_complete=True,resolver=dns.resolver(),deadline=time.monotonic()+2)
            ineligible=self.evaluate(plan,local,counts={'HEADER':1},hits={'NO_WL':1})
        for result in (disabled,partial,ineligible):
            self.assertFalse(result['complete']);self.assertIsNone(result['rules'][0]['truth'])
            self.assertEqual(-1,result['adjustment'])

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
        self.assertNotIn('127.0.0.4',plan.plan['leaves']['SBL']['codes'])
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


if __name__=='__main__':unittest.main()
