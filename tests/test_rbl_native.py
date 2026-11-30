from copy import deepcopy
import json
import time
import unittest

from clamshield.errors import ClamShieldError
from clamshield.rbl_decision import Snapshot
from clamshield.rbl_inventory import exim_lists
from clamshield.rbl_native import NativePolicy,validate_result
from test_rbl import DnsFixture,reply
from test_rbl_decision import policy,request,REVISION


def compile_policy(text):return NativePolicy.from_inventory(exim_lists(text)[0])


def report(dns,*enabled,native=None):
    return Snapshot(policy(*enabled),{'spamhaus':'fixture-key'},REVISION).check(native or request(),
        domains=[],domains_complete=True,resolver=dns.resolver(),deadline=time.monotonic()+2)


class NativePolicyTests(unittest.TestCase):
    def test_native_equals_is_any_but_not_equals_requires_none_of_the_reply_records(self):
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2','127.0.0.4'])) as dns:
            observed=report(dns,'spamhaus-zen');packets=len(dns.events)
            for suffix,matched in (('=127.0.0.2',1),('=127.0.0.3',None),
                    ('!=127.0.0.4',None),('!=127.0.0.3',1),('!=127.0.0.3,127.0.0.4',None),('',1)):
                result=compile_policy('zen.spamhaus.org'+suffix).evaluate(observed,'eligible')
                self.assertEqual(matched,result['matched'],suffix);self.assertTrue(result['complete'])
                self.assertEqual(0,result['score_contribution'])
            self.assertEqual(packets,len(dns.events))

    def test_first_root_match_skips_later_provider_without_inventing_native_rejection(self):
        native=compile_policy('zen.spamhaus.org\npsbl.surriel.com')
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:
            observed=report(dns,'psbl','spamhaus-zen');result=native.evaluate(observed,'eligible')
            self.assertEqual(1,len(dns.events))
        self.assertEqual(2,result['matched']);self.assertFalse(result['complete'])
        self.assertEqual('skipped-after-match',result['entries'][0]['reason'])
        only=compile_policy('zen.spamhaus.org').evaluate(observed,'eligible')
        self.assertIsNone(only['matched']);self.assertFalse(only['complete'])
        self.assertEqual(2.7,observed['score'])

    def test_component_projection_precedes_negated_return_filter_and_needs_a_reply(self):
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2','127.0.0.4'])) as dns:observed=report(dns,'spamhaus-zen')
        native=compile_policy('private-key.sbl.dq.spamhaus.net!=127.0.0.4')
        result=native.evaluate(observed,'eligible');self.assertEqual(1,result['matched'])
        self.assertEqual(['127.0.0.2'],result['entries'][0]['codes']);self.assertNotIn('private-key',json.dumps(result))
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.4'])) as dns:observed=report(dns,'spamhaus-zen')
        result=native.evaluate(observed,'eligible');self.assertIsNone(result['matched'])
        self.assertFalse(result['entries'][0]['matched']);self.assertTrue(result['complete'])

    def test_negative_error_and_mixed_administrative_reply_are_never_a_native_positive(self):
        native=compile_policy('zen.spamhaus.org!=127.255.255.252')
        cases=[lambda data,*_:reply(data,rcode=3),lambda data,*_:reply(data,rcode=2),
            lambda data,*_:reply(data,['127.255.255.252']),lambda data,*_:reply(data,['127.0.0.2','127.255.255.252'])]
        for index,handler in enumerate(cases):
            with DnsFixture(handler) as dns:observed=report(dns,'spamhaus-zen')
            result=native.evaluate(observed,'eligible');self.assertIsNone(result['matched'])
            self.assertEqual(index==0,result['complete'])

    def test_native_whitelist_is_an_exemption_not_an_untrusted_header_or_provider_credit(self):
        native=compile_policy('psbl.surriel.com')
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:observed=report(dns,'psbl')
        exempt=native.evaluate(observed,'exempt');self.assertIsNone(exempt['matched']);self.assertTrue(exempt['complete'])
        self.assertEqual('native-whitelist',exempt['entries'][0]['reason'])
        unknown=native.evaluate(observed,'unknown');self.assertFalse(unknown['complete']);self.assertIsNone(unknown['matched'])
        for value in ('yes','eligible\n',True,None):
            with self.assertRaises(ClamShieldError):native.evaluate(observed,value)

    def test_local_authenticated_private_peers_and_disabled_lists_do_not_become_negatives(self):
        native=compile_policy('psbl.surriel.com')
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:
            for context in (request(flags=0),request(authenticated_id='native'),request(remote_ip='127.0.0.1')):
                result=native.evaluate(report(dns,'psbl',native=context),'eligible')
                self.assertIsNone(result['matched']);self.assertEqual('inapplicable',result['entries'][0]['state'])
            result=native.evaluate(report(dns),'unknown')
            self.assertEqual('disabled',result['entries'][0]['state']);self.assertTrue(result['complete'])
            self.assertEqual([],dns.events)

    def test_frozen_native_policy_results_are_exact_and_independent_entries_remain_native(self):
        native=compile_policy('custom.example\nbl.spamcop.net=127.0.0.2')
        self.assertEqual([2],[row['position'] for row in native.plan['entries']])
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:observed=report(dns,'spamcop')
        result=native.evaluate(observed,'eligible');self.assertEqual(result,validate_result(result,observed))
        exposed=native.plan;exposed['entries'].clear();self.assertTrue(native.plan['entries'])
        for change in ({'matched':None},{'schema':True},{'score_contribution':2},{'eligibility':'exempt'}):
            with self.assertRaises(ClamShieldError):validate_result(result|change,observed)
        for text in ('zen.spamhaus.org==127.0.0.2','zen.spamhaus.org&127.0.0.2','dbl.spamhaus.org'):
            with self.assertRaises(ClamShieldError):compile_policy(text)

    def test_first_confirmed_native_match_needs_no_later_native_condition(self):
        native=compile_policy('psbl.surriel.com\nzen.spamhaus.org')
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:observed=report(dns,'psbl','spamhaus-zen')
        result=native.evaluate(observed,'eligible');self.assertEqual(1,result['matched']);self.assertTrue(result['complete'])
        self.assertEqual('skipped-after-match',result['entries'][1]['state'])


if __name__=='__main__':unittest.main()
