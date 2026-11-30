from copy import deepcopy
from dataclasses import FrozenInstanceError
import json
import os
import time
from types import SimpleNamespace
import unittest

from clamshield.errors import AccessDenied, ClamShieldError
from clamshield.rbl_decision import DOMAIN_LIMIT, Snapshot, validate_report
from clamshield.rbl_policy import CATEGORIES, draft
from test_rbl import DnsFixture, reply


REVISION = 'c' * 64


def policy(*enabled):
    scores = {'psbl': {'spam': 2.7}, 'spamcop': {'spam': 1.246},
              'spamrats-spam': {'spam': 2},
              'spamhaus-zen': dict.fromkeys(CATEGORIES['spamhaus-zen'], 2.596),
              'spamhaus-dbl': dict.fromkeys(CATEGORIES['spamhaus-dbl'], 2.5),
              'dnswl': {'none': 0, 'low': -.7, 'medium': -2.3, 'high': -5}}
    value = draft(scores, fresh=False)
    for identifier in enabled:
        value['lists'][identifier]['enabled'] = True
    return value


def request(**changes):
    values = dict(native_rbl_revision=REVISION, peer_pid=os.getpid(), peer_start=1,
                  flags=1, authenticated_id='', remote_ip='8.8.8.8')
    return SimpleNamespace(**(values | changes))


class DecisionTests(unittest.TestCase):
    def test_two_engine_views_preserve_uri_exclusions_with_one_shared_peer_and_domain_query(self):
        from test_rbl_subjects import evidence
        current=policy('psbl','spamhaus-dbl');current['lists']['spamhaus-dbl']['scores']['phishing']=4
        snapshot=Snapshot(current,{'spamhaus':'fixture-key'},REVISION)
        def discovery(names):return evidence(schema=3,revision=REVISION,hosts_complete=True,hosts_reason=None,
            domains=['example.org'],hosts=[dict(host=name,domain='example.org') for name in names])
        def handler(data,name,*_):
            if name.endswith('.surriel.com'):return reply(data,['127.0.0.2'])
            if name.startswith('owned.'):return reply(data,rcode=3)
            return reply(data,['127.0.1.4'] if name.startswith('native.') else ['127.0.1.2'])
        with DnsFixture(handler) as dns:
            views=snapshot.check_views(request(),dict(owned=discovery(['owned.example.org','shared.example.org']),
                native=discovery(['native.example.org','shared.example.org'])),producer_sha256='b'*64,resolver=dns.resolver(),deadline=time.monotonic()+2)
            self.assertEqual(4,len(dns.events))
        self.assertAlmostEqual(5.2,views['owned']['score']);self.assertAlmostEqual(6.7,views['native']['score'])
        self.assertEqual(['owned.example.org','shared.example.org'],views['owned']['context']['domains'])
        self.assertEqual(['native.example.org','shared.example.org'],views['native']['context']['domains'])
        self.assertEqual(views['owned']['checks'][0],views['native']['checks'][0])
        views['native']['checks'][0]['observations'][0]['codes'].clear()
        self.assertEqual(['127.0.0.2'],views['owned']['checks'][0]['observations'][0]['codes'])

    def test_all_engine_views_are_bound_before_any_network_query(self):
        from test_rbl_subjects import evidence
        snapshot=Snapshot(policy('psbl'),{},REVISION)
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns:
            with self.assertRaises(ClamShieldError):snapshot.check_views(request(),dict(owned=evidence(revision=REVISION),
                native=evidence(revision='f'*64)),producer_sha256='b'*64,resolver=dns.resolver(),deadline=time.monotonic()+2)
            self.assertEqual([],dns.events)

    def test_dbl_queries_full_hosts_and_keeps_host_truncation_incomplete(self):
        from test_rbl_subjects import evidence
        snapshot=Snapshot(policy('spamhaus-dbl'),{'spamhaus':'fixture-key'},REVISION)
        subjects=evidence(schema=3,revision=REVISION,domains=['example.org'],hosts_complete=True,hosts_reason=None,
            hosts=[dict(host='bad.sub.example.org',domain='example.org'),dict(host='good.example.org',domain='example.org')])
        with DnsFixture(lambda data,name,*_:reply(data,['127.0.1.5']) if name.startswith('bad.sub.') else reply(data,rcode=3)) as dns:
            result=snapshot.check_discovered(request(),subjects,producer_sha256='b'*64,resolver=dns.resolver(),deadline=time.monotonic()+2)
            self.assertEqual(['bad.sub.example.org','good.example.org'],result['context']['domains'])
            self.assertEqual(2,len(dns.events));self.assertEqual(2.5,result['score']);self.assertTrue(result['complete'])
        subjects.update(hosts_complete=False,hosts_reason='discovery-limit')
        with DnsFixture(lambda data,*_:reply(data,rcode=3)) as dns:
            result=snapshot.check_discovered(request(),subjects,producer_sha256='b'*64,resolver=dns.resolver(),deadline=time.monotonic()+2)
        self.assertFalse(result['complete']);self.assertFalse(result['context']['domains_complete'])

    def check(self, dns, *enabled, native=None, domains=(), domains_complete=True, resolver=None):
        snapshot = Snapshot(policy(*enabled), {'spamrats': 'fixture-key', 'spamhaus': 'fixture-key'}, REVISION)
        return snapshot.check(native or request(), domains=domains, domains_complete=domains_complete,
                              resolver=resolver or dns.resolver(), deadline=time.monotonic() + 2)

    def test_first_ip_hit_stops_network_chain_and_weights_are_not_summed(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.2'])) as dns:
            result = self.check(dns, 'psbl', 'spamrats-spam', 'spamcop')
            self.assertEqual(result['score'], 2.7)
            self.assertTrue(result['complete'])
            self.assertEqual(dns.events, [('udp', '8.8.8.8.psbl.surriel.com')])
            self.assertEqual([x['state'] for x in result['checks'][0]['observations']],
                             ['listed', 'skipped-after-match', 'skipped-after-match'])

    def test_negative_advances_to_actual_rats_peer_query(self):
        with DnsFixture(lambda data, name, _: reply(data, rcode=3) if name.endswith('.surriel.com')
                        else reply(data, ['127.0.0.38'])) as dns:
            result = self.check(dns, 'psbl', 'spamrats-spam', 'spamcop')
            self.assertEqual(result['score'], 2)
            self.assertEqual([name for _, name in dns.events], ['8.8.8.8.psbl.surriel.com',
                             '8.8.8.8.fixture-key.spam.spamrats.com'])
            self.assertNotIn('fixture-key', json.dumps(result))

    def test_independent_reputation_and_url_checks_continue_after_ip_match(self):
        def handler(data, name, _):
            return reply(data, ['127.0.0.2' if name.endswith('.surriel.com') else
                                '127.0.2.3' if name.endswith('.dnswl.org') else '127.0.1.2'])
        with DnsFixture(handler) as dns:
            result = self.check(dns, 'psbl', 'spamrats-spam', 'dnswl', 'spamhaus-dbl',
                                domains=['bad.example', 'BAD.example.', 'other.example'])
            self.assertAlmostEqual(result['score'], .2)  # 2.7 - 5 + 2.5, not one charge per URL
            self.assertEqual(len(dns.events), 4)
            self.assertEqual(result['context']['domains'], ['bad.example', 'other.example'])
            self.assertTrue(result['complete'])

    def test_native_context_excludes_submission_and_private_peers_only_from_ip_groups(self):
        contexts = [dict(flags=0, remote_ip=''), dict(flags=3), dict(authenticated_id='native-user'),
                    dict(remote_ip='127.0.0.1'), dict(remote_ip='fd00::1')]
        for values in contexts:
            with self.subTest(values=values), DnsFixture(lambda data, *_: reply(data, ['127.0.1.2'])) as dns:
                result = self.check(dns, 'spamrats-spam', 'spamhaus-dbl', native=request(**values), domains=['bad.example'])
                self.assertEqual(result['score'], 2.5)
                self.assertEqual(len(dns.events), 1)
                self.assertTrue(dns.events[0][1].endswith('.dbl.dq.spamhaus.net'))
                self.assertIsNone(result['context']['peer'])
                if values.get('flags')==3:self.assertEqual('local-submission',result['context']['peer_status'])
                self.assertTrue(result['complete'])

    def test_revision_or_native_identity_mismatch_never_sends_a_query(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.2'])) as dns:
            for values in (dict(native_rbl_revision='f'*64), dict(native_rbl_revision=''),
                           dict(peer_pid=None), dict(peer_start=0)):
                with self.subTest(values=values), self.assertRaises(AccessDenied):
                    self.check(dns, 'psbl', native=request(**values))
            self.assertEqual(dns.events, [])

    def test_discovery_binding_is_required_before_any_query_and_partial_coverage_is_retained(self):
        from test_rbl_subjects import evidence
        snapshot = Snapshot(policy('psbl', 'spamhaus-dbl'), {'spamhaus': 'fixture-key'}, REVISION)
        with DnsFixture(lambda data, name, _: reply(data, ['127.0.1.2'] if '.dbl.' in name else ['127.0.0.2'])) as dns:
            for changes in (dict(revision='f'*64), dict(producer_sha256='f'*64),
                            dict(delegated=False,complete=False,reason='delegation-unverified')):
                with self.subTest(changes=changes),self.assertRaises(ClamShieldError):
                    snapshot.check_discovered(request(), evidence(**(dict(revision=REVISION) | changes)),
                        producer_sha256='b'*64, resolver=dns.resolver(), deadline=time.monotonic()+2)
            self.assertEqual(dns.events, [])
            with self.assertRaises(ClamShieldError):
                snapshot.check_discovered(request(),evidence(revision=REVISION),producer_sha256=None,
                    resolver=dns.resolver(),deadline=time.monotonic()+2)
            result=snapshot.check_discovered(request(), evidence(revision=REVISION,complete=False,reason='discovery-limit'),
                producer_sha256='b'*64,resolver=dns.resolver(),deadline=time.monotonic()+2)
            self.assertEqual(result['score'],5.2)
            self.assertFalse(result['complete'])
            self.assertEqual(len(dns.events),2)

    def test_snapshot_is_immutable_and_does_not_reuse_changed_keys_or_policy(self):
        value = policy('spamrats-spam')
        keys = {'spamrats': 'fixture-key'}
        snapshot = Snapshot(value, keys, REVISION)
        value['lists']['spamrats-spam']['scores']['spam'] = 99
        keys['spamrats'] = 'replacement-key'
        with self.assertRaises(FrozenInstanceError): snapshot.revision = 'f'*64
        self.assertNotIn('fixture-key', repr(snapshot))
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.38'])) as dns:
            result = snapshot.check(request(), domains=[], domains_complete=True, resolver=dns.resolver(),
                                    deadline=time.monotonic()+2)
            self.assertEqual(result['score'], 2)
            self.assertEqual(dns.events[0][1], '8.8.8.8.fixture-key.spam.spamrats.com')

    def test_unsupported_ipv6_is_incomplete_but_does_not_hide_later_zen_hit(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.2'])) as dns:
            result = self.check(dns, 'psbl', 'spamhaus-zen', native=request(remote_ip='2001:4860:4860::8888'))
            self.assertFalse(result['complete'])
            self.assertEqual(result['score'], 2.596)
            self.assertEqual(result['checks'][0]['observations'][0]['reason'], 'unsupported-ip-family')
            self.assertFalse(result['checks'][0]['observations'][0]['queried'])
            self.assertEqual(len(dns.events), 1)

    def test_ipv4_mapped_peer_queries_the_actual_ipv4_address(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.38'])) as dns:
            result = self.check(dns, 'spamrats-spam', native=request(remote_ip='::ffff:8.8.8.8'))
            self.assertEqual(result['context']['peer'], '8.8.8.8')
            self.assertEqual(len(dns.events), 1)

    def test_exhausted_budget_is_not_reported_as_a_sent_query_or_negative(self):
        with DnsFixture(lambda data, *_: reply(data, rcode=3)) as dns:
            result = self.check(dns, 'psbl', 'spamrats-spam', resolver=dns.resolver(maximum_queries=1))
            failed = result['checks'][0]['observations'][1]
            self.assertEqual((failed['state'], failed['reason'], failed['queried']), ('failed', 'query-budget', False))
            self.assertEqual(result['score'], 0)
            self.assertFalse(result['complete'])
            self.assertEqual(len(dns.events), 1)

    def test_access_notice_cannot_score_even_when_reply_also_has_listing_code(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.2', '127.255.255.252'])) as dns:
            result = self.check(dns, 'spamhaus-zen')
            self.assertEqual(result['score'], 0)
            self.assertFalse(result['complete'])
            self.assertEqual(result['checks'][0]['observations'][0]['state'], 'blocked')

    def test_missing_invalid_and_truncated_domain_discovery_are_not_clean(self):
        for domains in (None, ['http://private.invalid/?secret'],
                        [f'site{i:02}.example' for i in range(DOMAIN_LIMIT+1)]):
            with self.subTest(domains=str(domains)[:20]), DnsFixture(lambda data, *_: reply(data, rcode=3)) as dns:
                result = self.check(dns, 'spamhaus-dbl', domains=domains)
                self.assertFalse(result['complete'])
                self.assertFalse(result['context']['domains_complete'])
                self.assertLessEqual(len(dns.events), DOMAIN_LIMIT)
                self.assertNotIn('secret', json.dumps(result))

    def test_empty_verified_uri_discovery_does_not_invent_queries(self):
        with DnsFixture(lambda data, *_: reply(data, rcode=3)) as dns:
            result = self.check(dns, 'spamhaus-dbl', domains=[])
            self.assertTrue(result['complete'])
            self.assertEqual(result['checks'][0]['reason'], 'no-domains')
            self.assertEqual(dns.events, [])

    def test_decision_evidence_rejects_double_scores_extra_secrets_and_missing_checks(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.2'])) as dns:
            original = self.check(dns, 'psbl', 'spamcop')
        for mutation in ('total', 'points', 'continued', 'missing', 'secret', 'subject', 'weights'):
            result = deepcopy(original)
            if mutation == 'total': result['score'] *= 2
            if mutation == 'points': result['checks'][0]['observations'][0]['score'] *= 2
            if mutation == 'continued': result['checks'][0]['observations'][1]['queried'] = True
            if mutation == 'missing': result['checks'] = []
            if mutation == 'secret': result['checks'][0]['observations'][0]['key'] = 'secret'
            if mutation == 'subject': result['checks'][0]['subject'] = '1.1.1.1'
            if mutation == 'weights': result['weights']['psbl']['spam'] = 99
            with self.subTest(mutation=mutation), self.assertRaises(ClamShieldError): validate_report(result)

    def test_failed_coverage_cannot_be_relabelled_complete(self):
        with DnsFixture(lambda data, *_: reply(data, rcode=2)) as dns:
            result = self.check(dns, 'psbl')
        result['complete'] = True
        with self.assertRaises(ClamShieldError): validate_report(result)


@unittest.skipUnless(os.name == 'posix', 'Mail policy uses the Linux root bridge')
class MailPolicyIntegrationTests(unittest.TestCase):
    def setUp(self):
        from clamshield.mail_policy import effective
        self.policy = effective(dict(enabled=True, spam_action='tag', malware_action='tag'))

    def decide(self, report, *, detections=None, content=0):
        from clamshield.mail_policy import evaluate
        scan = dict(complete=True, errors=[], spam_score=content, spam_threshold=5,
                    spam_symbols=['CONTENT_FIXTURE'] if content else [], detections=detections or [],
                    rbl_report=report)
        if content:
            scan['spam_report'] = dict(score=content, threshold=5, rules=[dict(name='CONTENT_FIXTURE',
                score=content, hits=1, description='Inert content rule')], engine_version='4.0.2',
                rules_version='20261130', reporter_sha256='a'*64)
        return evaluate(self.policy, scan, sender='sender@remote.invalid', sha256='a'*64)

    def test_rbl_is_added_once_without_rewriting_spamassassin_contributions(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.2'])) as dns:
            report = Snapshot(policy('psbl'), {}, REVISION).check(request(), domains=[], domains_complete=True,
                                 resolver=dns.resolver(), deadline=time.monotonic()+2)
        result = self.decide(report, content=2.5)
        self.assertEqual((result['action'], result['classification']), ('tag', 'spam'))
        self.assertEqual(result['spam_score'], 5.2)
        self.assertEqual(result['spamassassin']['score'], 2.5)
        self.assertEqual(result['rbl']['score'], 2.7)
        report['weights']['psbl']['spam'] = 99
        self.assertEqual(result['rbl']['weights']['psbl']['spam'], 2.7)

    def test_dns_error_or_bad_snapshot_never_erases_confirmed_malware_or_blocks_selected_delivery(self):
        hit = [dict(engine='clamav', signature='Inert.Control', category='malware')]
        with DnsFixture(lambda data, *_: reply(data, rcode=2)) as dns:
            report = Snapshot(policy('psbl'), {}, REVISION).check(request(), domains=[], domains_complete=True,
                                 resolver=dns.resolver(), deadline=time.monotonic()+2)
        for value in (report, dict(report, key='not-allowed')):
            with self.subTest(valid=value is report):
                result = self.decide(value, detections=hit)
                self.assertEqual((result['action'], result['classification']), ('tag', 'malware'))
                self.assertFalse(result['scan_complete'])
                self.assertEqual(result['spam_score'], 0)
                self.assertEqual(self.decide(value)['classification'], 'incomplete')
                self.assertEqual(self.decide(value)['action'], 'deliver')

    def test_good_reputation_cannot_skip_confirmed_malware_policy(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.2.3'])) as dns:
            report = Snapshot(policy('dnswl'), {}, REVISION).check(request(), domains=[], domains_complete=True,
                                 resolver=dns.resolver(), deadline=time.monotonic()+2)
        self.policy['malware_action'] = 'reject'
        result = self.decide(report, detections=[dict(engine='clamav', signature='Inert.Control', category='malware')])
        self.assertEqual((result['action'], result['classification']), ('reject', 'malware'))
        self.assertEqual(result['spam_score'], -5)


if __name__ == '__main__':
    unittest.main()
