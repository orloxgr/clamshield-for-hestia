from copy import deepcopy
import json
import unittest

from clamshield.errors import ClamShieldError
from clamshield.rbl_subjects import PREFIX, ZONES_SHA256, parse, validate


def evidence(**changes):
    return dict(schema=1, revision='a'*64, producer_sha256='b'*64, zones_sha256=ZONES_SHA256,
                delegated=True, complete=True, reason=None, domains=['example.org']) | changes


class SubjectTests(unittest.TestCase):
    def test_full_hosts_and_literal_ips_are_distinct_from_trimmed_domains(self):
        original=evidence(schema=3,hosts=[dict(host='8.8.8.8',domain=None),dict(host='sub.example.org',domain='example.org')],hosts_complete=True,hosts_reason=None)
        result=validate(original);original['hosts'].clear()
        self.assertEqual(2,len(result['hosts']));self.assertEqual(['example.org'],result['domains'])
        for hosts in ([dict(host='https://example.org/private?key=secret',domain='example.org')],
                [dict(host='other.example.net',domain='example.org')],[dict(host='8.8.8.8',domain='example.org')],
                [dict(host='EXAMPLE.org',domain='example.org')],[dict(host='sub.example.org',domain=None)],
                [dict(host='a.example.net',domain='example.net')],[dict(host='fe80::1%eth0',domain=None)],
                [dict(host='a.example.org',domain='example.org')]*2):
            with self.subTest(hosts=hosts),self.assertRaises(ClamShieldError):validate(dict(result,hosts=hosts))

    def test_host_coverage_is_independent_but_never_fabricates_parser_success(self):
        value=evidence(schema=3,hosts=[],hosts_complete=False,hosts_reason='discovery-limit')
        result=validate(value);self.assertTrue(result['complete']);self.assertFalse(result['hosts_complete'])
        for changes in (dict(hosts_complete=True),dict(hosts_reason='private raw error'),dict(hosts_complete=1),
                dict(schema=2),dict(complete=False,reason='parser-incomplete',hosts_complete=True,hosts_reason=None)):
            with self.subTest(changes=changes),self.assertRaises(ClamShieldError):validate(value|changes)
        missing=dict(value);missing.pop('hosts_reason')
        with self.assertRaises(ClamShieldError):validate(missing)

    def test_valid_bound_metadata_is_detached_and_private_paths_are_not_accepted(self):
        original=evidence()
        result=validate(original,revision='a'*64,producer_sha256='b'*64,require_delegation=True)
        original['domains'].clear()
        self.assertEqual(result['domains'],['example.org'])
        for domains in (['https://example.org/private?token=secret'],['8.8.8.8'],['EXAMPLE.org'],
                        ['example.org','example.org'],['z.example','a.example'],['a.example']*21):
            with self.subTest(domains=domains[:2]),self.assertRaises(ClamShieldError):
                validate(evidence(domains=domains))

    def test_parser_requires_terminal_unique_metadata_from_the_bound_producer(self):
        line=PREFIX+json.dumps(evidence())
        value=parse('Native report\n'+line+'\n\n',revision='a'*64,producer_sha256='b'*64)
        self.assertEqual(value,evidence())
        for text in (line+'\nNative footer',line+'\n'+line,'Native report only',PREFIX+'{broken',
                     PREFIX+json.dumps(evidence())[:-1]+',"schema":1}'):
            with self.subTest(text=text[:30]),self.assertRaises(ClamShieldError):
                parse(text,revision='a'*64,producer_sha256='b'*64)
        for expected in (dict(revision='c'*64,producer_sha256='b'*64),
                         dict(revision='a'*64,producer_sha256='c'*64)):
            with self.assertRaises(ClamShieldError):parse(line,**expected)

    def test_incomplete_discovery_is_valid_evidence_but_not_clean_or_verified_delegation(self):
        for reason in ('parser-incomplete','discovery-limit','invalid-domain'):
            self.assertFalse(validate(evidence(complete=False,reason=reason))['complete'])
        unverified=evidence(delegated=False,complete=False,reason='delegation-unverified')
        self.assertFalse(validate(unverified)['delegated'])
        with self.assertRaises(ClamShieldError):validate(unverified,require_delegation=True)
        for changes in (dict(complete=True,reason='parser-incomplete'),dict(delegated=False),
                        dict(complete=False,reason='raw private key'),dict(zones_sha256='f'*64),
                        dict(complete=1),dict(private_key='not-allowed')):
            with self.subTest(changes=changes),self.assertRaises(ClamShieldError):validate(evidence(**changes))


if __name__=='__main__':unittest.main()
