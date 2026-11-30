from copy import deepcopy
import json
import time
import unittest

from clamshield.errors import ClamShieldError
from clamshield.rbl_dns import MessageResolver,name_at
from clamshield.rbl_uri_rules import UriRules,validate_result
from test_rbl import DnsFixture,reply
from test_rbl_inventory import catalog,rule
from test_rbl_uri_dns import response
from test_rbl_decision import REVISION


HOSTS=[dict(host='one.example.org',domain='example.org'),dict(host='two.example.org',domain='example.org')]


def plan(*,flags='net a'):
    return UriRules.from_catalog(catalog(
        rule('URL_SBL',[0,1.5,0,1.8],uri=dict(zone='fixture-key.zen.dq.spamhaus.net',type='A',is_rhsbl=0,subtest='2130706434-2130706434'),flags=flags),
        rule('URL_CSS',[0,2.4,0,3.2],uri=dict(zone='zen.spamhaus.org',type='A',is_rhsbl=0,subtest='2130706435-2130706435'),flags='net ns'),
        rule('URL_BLOCKED',[0,4,0,4],uri=dict(zone='zen.spamhaus.org',type='A',is_rhsbl=0,subtest='2147483647-2147483647'),flags='net')))


def handler(data,name,*_):
    _,at=name_at(data,12)
    if data[at:at+2]==b'\0\2':return response(data,['ns.example.net'])
    return reply(data,['127.0.0.2','127.0.0.3'] if name.endswith('.zen.dq.spamhaus.net') else ['8.8.8.8'])


def run(current,dns,**changes):
    fields=dict(revision=REVISION,hosts=HOSTS,hosts_complete=True,score_set=1,enabled=True,
        resolver=dns.resolver(),key='fixture-key',deadline=time.monotonic()+2)
    return current.evaluate(**(fields|changes))


class UriRuleTests(unittest.TestCase):
    def test_real_host_ns_and_provider_lookups_are_shared_and_count_one_greatest_weight(self):
        current=plan()
        with DnsFixture(handler) as dns:
            result=run(current,dns)
            self.assertEqual(5,len(dns.events));self.assertEqual(1,sum(name.endswith('.zen.dq.spamhaus.net') for _,name in dns.events))
        self.assertEqual({'URL_SBL':True,'URL_CSS':True,'URL_BLOCKED':False},{row['name']:row['truth'] for row in result['rules']});self.assertEqual(2.4,result['score'])
        self.assertTrue(result['complete']);self.assertEqual(result,validate_result(result));self.assertNotIn('fixture-key',json.dumps(result))
        self.assertEqual(current.plan,UriRules(current.plan).plan)

    def test_native_and_owned_plan_runs_share_message_answers_without_second_network_queries(self):
        with DnsFixture(handler) as dns:
            resolver=MessageResolver(dns.resolver());first=run(plan(),dns,resolver=resolver)
            packets=len(dns.events);second=run(plan(),dns,resolver=resolver,score_set=3)
            self.assertEqual(packets,len(dns.events));self.assertTrue(all(not row['queried'] for row in second['observations']))
        self.assertEqual(2.4,first['score']);self.assertEqual(3.2,second['score']);self.assertEqual(second,validate_result(second))

    def test_provider_errors_or_partial_discovery_never_become_clean_or_admin_points(self):
        with DnsFixture(lambda data,name,*args:reply(data,['127.255.255.252']) if name.endswith('.zen.dq.spamhaus.net') else handler(data,name,*args)) as dns:
            result=run(plan(),dns)
        self.assertFalse(result['complete']);self.assertEqual(0,result['score']);self.assertIsNone(next(row['truth'] for row in result['rules'] if row['name']=='URL_SBL'))
        with DnsFixture(handler) as dns:
            positive=run(plan(),dns,hosts_complete=False)
        self.assertFalse(positive['complete']);self.assertEqual(2.4,positive['score'])
        self.assertEqual(positive,validate_result(positive))

    def test_literal_ips_never_supply_sender_identity_and_non_public_ips_do_not_reach_provider(self):
        current=plan(flags='net a')
        with DnsFixture(handler) as dns:
            result=run(current,dns,hosts=[dict(host='127.0.0.1',domain=None),dict(host='8.8.8.8',domain=None)])
            self.assertEqual(['8.8.8.8.fixture-key.zen.dq.spamhaus.net'],[name for _,name in dns.events])
        self.assertEqual(1.5,result['score']);self.assertFalse(result['rules'][1]['truth']);self.assertTrue(result['complete'])

    def test_unavailable_hosts_disabled_profile_and_missing_key_are_distinct(self):
        with DnsFixture(handler) as dns:
            missing=run(plan(),dns,hosts=None,hosts_complete=False)
            disabled=run(plan(),dns,hosts=None,hosts_complete=False,enabled=False)
            self.assertEqual(0,len(dns.events))
            bad_key=run(plan(),dns,key=None)
            self.assertFalse(any(name.endswith('.zen.dq.spamhaus.net') for _,name in dns.events))
        self.assertFalse(missing['complete']);self.assertTrue(disabled['complete']);self.assertEqual(0,bad_key['score'])
        self.assertFalse(bad_key['complete']);self.assertIn('configuration-required',[row['reason'] for row in bad_key['observations']])
        self.assertEqual(bad_key,validate_result(bad_key))

    def test_truncated_address_or_nameserver_coverage_is_bounded_and_explicit(self):
        def many(data,name,*_):
            _,at=name_at(data,12)
            if data[at:at+2]==b'\0\2':return response(data,['ns%d.example.net'%i for i in range(6)])
            return reply(data,['127.0.0.2']) if name.endswith('.zen.dq.spamhaus.net') else reply(data,['8.8.8.%d'%i for i in range(1,12)])
        with DnsFixture(many) as dns:result=run(plan(),dns)
        self.assertFalse(result['complete']);self.assertTrue(any(row['truncated'] for row in result['observations']))
        self.assertLessEqual(len(result['observations']),64);self.assertEqual(result,validate_result(result))

    def test_frozen_result_refuses_changed_scores_responses_host_bindings_and_extra_queries(self):
        with DnsFixture(handler) as dns:original=run(plan(),dns)
        changed=[]
        for field,value in (('score',99),('complete',False)):
            item=deepcopy(original);item[field]=value;changed.append(item)
        item=deepcopy(original);item['hosts'][0]['domain']='foreign.org';changed.append(item)
        item=deepcopy(original);item['observations'].append(item['observations'][0]);changed.append(item)
        item=deepcopy(original);item['observations'][0]['values']=['not-an-address'];changed.append(item)
        for value in changed:
            with self.assertRaises(ClamShieldError):validate_result(value)

    def test_unknown_uri_forms_and_ip_policy_components_require_review(self):
        for changes in (dict(type='TXT'),dict(is_rhsbl=1),dict(subtest='2130706442-2130706442'),dict(subtest='(?{code})')):
            raw=catalog(rule('CUSTOM',uri=dict(zone='zen.spamhaus.org',type='A',is_rhsbl=0,subtest='2130706434-2130706434')|changes))
            with self.assertRaises(ClamShieldError):UriRules.from_catalog(raw)


if __name__=='__main__':unittest.main()
