from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from clamshield.errors import ClamShieldError,Conflict
from clamshield.rbl_access import RblAccess,checked,FILE,VALID_FOR
from clamshield.rbl_info import catalog,controls,RFC
from clamshield.rbl_settings import RblSettings
from clamshield.rbl_dns import DnsError
from clamshield.rbl_catalog import CATALOG,decode,query_name
from clamshield.rbl_chain import evaluate
from clamshield.rbl_policy import CATEGORIES
from test_rbl import DnsFixture,reply
from test_rbl_decision import policy


@unittest.skipUnless(os.geteuid()==0,'Root-private access records')
class AccessTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.settings=SimpleNamespace(state=Path(temp.name));self.settings.state.chmod(0o700)
        self.store=RblSettings(self.settings);self.saved=self.store.initialize(policy('psbl'))
        self.access=RblAccess(self.settings)
        discovery=patch('clamshield.rbl_access.candidates',return_value=[]);discovery.start();self.addCleanup(discovery.stop)

    def run_test(self,identifier='psbl',**changes):
        return self.access.test(identifier,**(dict(expected_revision=self.saved['revision'],acknowledged=True)|changes))

    def test_real_positive_negative_controls_and_gate_use_same_resolver(self):
        with (DnsFixture(lambda data,name,*_:reply(data,rcode=3) if name.startswith('1.0.0.127.') else reply(data,['127.0.0.2'])) as dns,
                patch('clamshield.rbl_access.Resolver.system',side_effect=lambda **_:dns.resolver())):
            result=self.run_test();self.assertEqual('passed',result['state'])
            self.assertEqual(2,result['queries']);self.assertTrue(result['current']);self.assertTrue(result['fresh'])
            self.assertEqual([name for _,name in dns.events],['2.0.0.127.psbl.surriel.com','1.0.0.127.psbl.surriel.com'])
            with self.store.locked() as directory:record=self.store._read(directory)
            self.access.require(record,resolver=dns.resolver())
            with self.assertRaises(Conflict):self.run_test()
            self.assertEqual(2,len(dns.events));self.assertNotIn('resolver',result);self.assertNotIn('token',result)

    def test_score_save_reuses_only_same_key_resolver_and_unexpired_access(self):
        with (DnsFixture(lambda data,name,*_:reply(data,rcode=3) if name.startswith('1.0.0.127.') else reply(data,['127.0.0.2'])) as dns,
                patch('clamshield.rbl_access.Resolver.system',return_value=dns.resolver())):
            self.run_test()
            with self.store.locked() as directory:previous=self.store._read(directory)
            changed=deepcopy(self.saved['policy']);changed['lists']['psbl']['scores']['spam']=4.25
            saved=self.store.save(changed,expected_revision=self.saved['revision'])
            with self.store.locked() as directory:current=self.store._read(directory)
            self.access.carry(previous,current)
            self.assertTrue(self.access.current('psbl',saved['revision']))
            self.assertEqual(2,len(dns.events))
            with patch('clamshield.rbl_access.Resolver.system',return_value=type('R',(),{'servers':[('127.0.0.2',53,2)]})()):
                self.assertFalse(self.access.current('psbl',saved['revision']))

    def test_nxdomain_positive_wildcard_negative_and_admin_codes_never_pass(self):
        for kind in ('all-negative','wildcard','access-error','unknown'):
            with self.subTest(kind=kind):
                def handler(data,name,*_):
                    if kind=='all-negative':return reply(data,rcode=3)
                    if kind=='access-error':return reply(data,['127.255.255.254'])
                    if kind=='unknown':return reply(data,['127.0.0.99'])
                    return reply(data,['127.0.0.2'])
                with (DnsFixture(handler) as dns,patch('clamshield.rbl_access.Resolver.system',return_value=dns.resolver())):
                    with self.store.locked() as directory:self.store._write_json(directory,FILE,dict(owner='clamshield',schema=1,lists={}))
                    result=self.run_test();self.assertEqual('failed',result['state'])
                    if kind=='wildcard':self.assertEqual('negative-control-failed',result['reason'])
                    if kind=='access-error':self.assertEqual('invalid',result['observations']['positive']['state'])

    def test_key_is_frozen_and_never_published_and_later_save_invalidates_access(self):
        self.saved=self.store.save(policy('psbl'),expected_revision=self.saved['revision'],credentials={'spamrats':'fixture-secret'})
        with (DnsFixture(lambda data,name,*_:reply(data,rcode=3) if name.startswith('1.0.0.127.') else reply(data,['127.0.0.36'])) as dns,
                patch('clamshield.rbl_access.Resolver.system',return_value=dns.resolver())):
            result=self.run_test('spamrats-dyna')
        self.assertEqual('passed',result['state']);self.assertIn('.fixture-secret.',dns.events[0][1])
        self.assertNotIn('fixture-secret',json.dumps(result)+json.dumps(self.access.status(self.saved['revision'])))
        later=self.store.save(policy('psbl'),expected_revision=self.saved['revision'])
        self.assertFalse(self.access.status(later['revision'])['spamrats-dyna']['current'])

    def test_authorization_acknowledgment_revision_and_key_fail_before_dns(self):
        with patch('clamshield.rbl_access.Resolver.system') as resolver:
            for kwargs in (dict(acknowledged=False),dict(expected_revision='f'*64)):
                with self.assertRaises(ClamShieldError):self.run_test(**kwargs)
            with self.assertRaises(ClamShieldError):self.run_test('spamrats-spam')
            with self.assertRaises(ClamShieldError):self.run_test('custom.example')
            resolver.assert_not_called()

    def test_spamrats_spam_uses_exact_category_control_with_real_udp_queries(self):
        self.saved=self.store.save(policy('spamrats-spam'),expected_revision=self.saved['revision'],credentials={'spamrats':'fixture-secret'})
        def handler(data,name,*_):
            if name.startswith('1.0.0.127.'):return reply(data,rcode=3)
            if name.startswith('38.0.0.127.'):return reply(data,['127.0.0.38'])
            if name.startswith('2.0.0.127.'):return reply(data,['127.0.0.2','127.0.0.38'])
            raise AssertionError('Unexpected control subject')
        with (DnsFixture(handler) as dns,patch('clamshield.rbl_access.Resolver.system',return_value=dns.resolver())):
            result=self.run_test('spamrats-spam')
            self.assertEqual('passed',result['state']);self.assertTrue(result['current'])
            self.assertEqual(2,result['queries'])
            self.assertEqual(['38.0.0.127.fixture-secret.spam.spamrats.com','1.0.0.127.fixture-secret.spam.spamrats.com'],[name for _,name in dns.events])
            with self.store.locked() as directory:record=self.store._read(directory)
            self.access.require(record,resolver=dns.resolver())
        self.assertNotIn('fixture-secret',json.dumps(result))
        self.assertEqual('invalid',decode('spamrats-spam',['127.0.0.2','127.0.0.38'])['state'])

    def test_spamrats_category_control_rejects_extra_or_unrecognized_records(self):
        self.saved=self.store.save(policy('spamrats-spam'),expected_revision=self.saved['revision'],credentials={'spamrats':'fixture-secret'})
        for codes in (['127.0.0.2','127.0.0.38'],['127.0.0.38','127.255.255.254'],['127.0.0.99']):
            with self.subTest(codes=codes):
                with self.store.locked() as directory:self.store._write_json(directory,FILE,dict(owner='clamshield',schema=1,lists={}))
                with (DnsFixture(lambda data,name,*_:reply(data,rcode=3) if name.startswith('1.0.0.127.') else reply(data,codes)) as dns,
                        patch('clamshield.rbl_access.Resolver.system',return_value=dns.resolver())):
                    result=self.run_test('spamrats-spam')
                    self.assertEqual('failed',result['state']);self.assertEqual('positive-control-failed',result['reason'])
                    with self.store.locked() as directory:record=self.store._read(directory)
                    with self.assertRaises(ClamShieldError):self.access.require(record,resolver=dns.resolver())

    def test_ipv6_capable_list_checks_both_mapped_controls(self):
        self.saved=self.store.save(policy('psbl'),expected_revision=self.saved['revision'],credentials={'spamhaus':'fixture-secret'})
        with (DnsFixture(lambda data,name,*_:reply(data,rcode=3) if name.startswith('1.') else reply(data,['127.0.0.2'])) as dns,
                patch('clamshield.rbl_access.Resolver.system',return_value=dns.resolver())):
            result=self.run_test('spamhaus-zen')
        self.assertEqual('passed',result['state'],json.dumps(result));self.assertEqual(4,result['queries'])
        self.assertEqual({'positive','negative','positive-v6','negative-v6'},set(result['observations']))
        self.assertEqual(4,len(dns.events));self.assertNotIn('fixture-secret',json.dumps(result))

    def test_all_provider_control_contracts_through_udp_and_activation_gate(self):
        profiles={
            'spamrats-spam':('127.0.0.38','127.0.0.1',['127.0.0.38']),
            'spamrats-noptr':('127.0.0.37','127.0.0.1',['127.0.0.37']),
            'spamrats-dyna':('127.0.0.36','127.0.0.1',['127.0.0.36']),
            'spamhaus-zen':('127.0.0.2','127.0.0.1',['127.0.0.2','127.0.0.4','127.0.0.10']),
            'spamhaus-dbl':('dbltest.com','example.com',['127.0.1.2']),
            'dnswl':('127.0.0.2','127.0.0.1',['127.0.10.0']),
            'psbl':('127.0.0.2','127.0.0.1',['127.0.0.2']),
            'spamcop':('127.0.0.2','127.0.0.1',['127.0.0.2']),
            'mailspike-bl':('127.0.0.2','127.0.0.1',['127.0.0.2','127.0.0.10','127.0.0.11','127.0.0.12','127.0.0.13']),
            'mailspike-wl':('127.0.0.2','127.0.0.1',['127.0.0.2','127.0.0.17','127.0.0.18','127.0.0.19','127.0.0.20']),
            'iadb':('127.0.0.2','127.0.0.1',['127.0.0.1']),
        }
        self.assertEqual(set(CATALOG),set(profiles))
        for identifier,(positive,negative,codes) in profiles.items():
            with self.subTest(identifier=identifier):
                selected=policy();row=CATALOG[identifier]
                selected['lists'][identifier]=dict(enabled=True,scores=dict.fromkeys(CATEGORIES[identifier],-1 if row.group=='ip-reputation' else 1))
                self.saved=self.store.save(selected,expected_revision=self.saved['revision'],credentials={'spamrats':'fixture-secret','spamhaus':'fixture-secret'})
                key='fixture-secret' if row.keyed else None
                expected={query_name(identifier,positive,key):codes,query_name(identifier,negative,key):None}
                if row.ipv6:expected.update({query_name(identifier,'::ffff:127.0.0.2',key):codes,query_name(identifier,'::ffff:127.0.0.1',key):None})
                def handler(data,name,*_):
                    self.assertIn(name,expected)
                    return reply(data,expected[name]) if expected[name] else reply(data,rcode=3)
                with DnsFixture(handler) as dns,patch('clamshield.rbl_access.Resolver.system',return_value=dns.resolver()):
                    result=self.run_test(identifier);self.assertEqual('passed',result['state'])
                    self.assertEqual(set(expected),{name for _,name in dns.events})
                    self.assertEqual(len(expected),result['queries'])
                    with self.store.locked() as directory:record=self.store._read(directory)
                    self.access.require(record,resolver=dns.resolver())
                self.assertNotIn('fixture-secret',json.dumps(result))

    def test_mailspike_synthetic_profile_never_broadens_real_mail_decoding(self):
        for identifier,codes in (
                ('mailspike-bl',['127.0.0.2','127.0.0.10','127.0.0.11','127.0.0.12','127.0.0.13']),
                ('mailspike-wl',['127.0.0.2','127.0.0.17','127.0.0.18','127.0.0.19','127.0.0.20'])):
            with self.subTest(identifier=identifier):
                self.saved=self.store.save(policy(),expected_revision=self.saved['revision'])
                with DnsFixture(lambda data,name,*_:reply(data,rcode=3) if name.startswith('1.0.0.127.') else reply(data,codes)) as dns,patch('clamshield.rbl_access.Resolver.system',return_value=dns.resolver()):
                    self.assertEqual('passed',self.run_test(identifier)['state'])
                    report=evaluate('8.8.8.8',[identifier],{identifier:dict.fromkeys(CATEGORIES[identifier],-1 if identifier.endswith('-wl') else 1)},dns.resolver(),deadline=time.monotonic()+2)
                    self.assertFalse(report['complete']);self.assertEqual(0,report['score'])
                    self.assertEqual('invalid',report['observations'][0]['state'])

    def test_mailspike_profiles_reject_missing_extra_admin_and_wildcard_answers(self):
        codes=['127.0.0.2','127.0.0.17','127.0.0.18','127.0.0.19','127.0.0.20']
        for positive,negative in ((codes[:-1],None),(codes+['127.0.0.99'],None),(codes+['127.255.255.254'],None),(codes,codes)):
            with self.subTest(positive=positive,negative=negative):
                with self.store.locked() as directory:self.store._write_json(directory,FILE,dict(owner='clamshield',schema=1,lists={}))
                with DnsFixture(lambda data,name,*_:reply(data,negative) if name.startswith('1.0.0.127.') and negative else reply(data,rcode=3) if name.startswith('1.0.0.127.') else reply(data,positive)) as dns,patch('clamshield.rbl_access.Resolver.system',return_value=dns.resolver()):
                    result=self.run_test('mailspike-wl');self.assertEqual('failed',result['state'])
                    self.assertEqual('negative-control-failed' if negative else 'positive-control-failed',result['reason'])

    def test_dns_reply_errors_are_recorded_without_corrupting_access_state_or_retrying(self):
        for code,reason in ((1,'formerr'),(2,'servfail'),(4,'notimp'),(5,'refused'),(6,'dns-error')):
            with self.subTest(reason=reason):
                with self.store.locked() as directory:self.store._write_json(directory,FILE,dict(owner='clamshield',schema=1,lists={}))
                with DnsFixture(lambda data,*_:reply(data,rcode=code)) as dns,patch('clamshield.rbl_access.Resolver.system',return_value=dns.resolver()):
                    result=self.run_test();self.assertEqual('failed',result['state']);self.assertEqual('dns-unavailable',result['reason'])
                    self.assertEqual({reason},{row['reason'] for row in result['observations'].values()})
                    self.assertFalse(self.access.current('psbl',self.saved['revision']))
                    with self.store.locked() as directory:record=self.store._read(directory)
                    with self.assertRaises(ClamShieldError):self.access.require(record,resolver=dns.resolver())
                    with self.assertRaises(Conflict):self.run_test()
                    self.assertEqual(2,len(dns.events))

    def test_resolver_failure_has_fixed_diagnostics_and_no_automatic_retry(self):
        with patch('clamshield.rbl_access.Resolver.system',side_effect=DnsError('private-key.query')) as resolver:
            result=self.run_test();self.assertEqual('dns-unavailable',result['reason']);self.assertEqual(0,result['queries'])
            with self.assertRaises(Conflict):self.run_test()
            resolver.assert_called_once()
        self.assertNotIn('private-key',json.dumps(result))

    def test_positive_controls_have_published_sources_and_no_arbitrary_target(self):
        for row in catalog():
            positive,negative,url,_=controls(row['id'])
            self.assertTrue(url.startswith('https://'));self.assertNotEqual(positive,negative)
            self.assertTrue(row['requirements']);self.assertTrue(row['risk_basis'])
        self.assertEqual('dbltest.com',controls('spamhaus-dbl')[0])
        self.assertEqual(RFC,controls('psbl')[2])

    def test_corrupted_access_record_cannot_claim_verification(self):
        for value in ([],{'owner':'foreign','schema':1,'lists':{}},
                      {'owner':'clamshield','schema':1,'lists':{'psbl':{'state':'passed'}}}):
            with self.assertRaises(ClamShieldError):checked(value)

    def test_stale_tests_and_resolver_changes_block_activation(self):
        with (DnsFixture(lambda data,name,*_:reply(data,rcode=3) if name.startswith('1.0.0.127.') else reply(data,['127.0.0.2'])) as dns,
                patch('clamshield.rbl_access.Resolver.system',return_value=dns.resolver())):
            self.run_test()
            with self.store.locked() as directory:record=self.store._read(directory)
            with patch('clamshield.rbl_access.time.time',return_value=time.time()+VALID_FOR+1):
                with self.assertRaises(ClamShieldError):self.access.require(record,resolver=dns.resolver())
            other=dns.resolver();other.servers=[('127.0.0.1',1,2)]
            with self.assertRaises(ClamShieldError):self.access.require(record,resolver=other)

    def test_all_disabled_profile_requires_no_resolver_or_provider_test(self):
        self.saved=self.store.save(policy(),expected_revision=self.saved['revision'])
        with self.store.locked() as directory:record=self.store._read(directory)
        with patch('clamshield.rbl_access.Resolver.system',side_effect=AssertionError('No query path needed')):
            self.access.require(record)


if __name__=='__main__':unittest.main()
