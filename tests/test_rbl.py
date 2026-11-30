"""Actual loopback DNS traffic for ordered queries, bounds and reply semantics."""
import json
import os
import socket
import struct
import threading
import time
import unittest
from unittest.mock import Mock,patch
from pathlib import Path
from types import SimpleNamespace
import stat
import tempfile

from clamshield.errors import ClamShieldError
from clamshield.rbl_catalog import decode, domain, query_name
from clamshield.rbl_chain import evaluate
from clamshield.rbl_dns import Answer, DnsError, Resolver, name_at, parse, question
from clamshield.rbl_dns import _resolver_owner


def wire_name(name):
    return b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\0'


def reply(request, addresses=(), *, rcode=0, truncated=False):
    _, at = name_at(request, 12)
    prefix = request[12:at + 4]
    flags = 0x8180 | rcode | (0x0200 if truncated else 0)
    result = request[:2] + struct.pack('!HHHHH', flags, 1, len(addresses), 0, 0) + prefix
    for address in addresses:
        result += b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 37, 4) + socket.inet_aton(address)
    return result


class DnsFixture:
    def __init__(self, handler, *, tcp=False):
        self.handler = handler
        self.events = []
        self.errors = []
        self.stop = threading.Event()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(('127.0.0.1', 0))
        self.address = self.udp.getsockname()
        self.udp.settimeout(.05)
        self.tcp = None
        if tcp:
            self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.tcp.bind(self.address)
            self.tcp.listen(2)
            self.tcp.settimeout(.05)
        self.threads = [threading.Thread(target=self.run_udp, daemon=True)]
        if self.tcp:
            self.threads.append(threading.Thread(target=self.run_tcp, daemon=True))

    def respond(self, data, protocol):
        name, _ = name_at(data, 12)
        self.events.append((protocol, name))
        return self.handler(data, name, protocol)

    def run_udp(self):
        while not self.stop.is_set():
            try:
                data, peer = self.udp.recvfrom(4096)
                result = self.respond(data, 'udp')
                if result is not None:
                    self.udp.sendto(result, peer)
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception as error:
                self.errors.append(type(error).__name__)

    def run_tcp(self):
        while not self.stop.is_set():
            try:
                client, _ = self.tcp.accept()
                with client:
                    client.settimeout(1)
                    length = struct.unpack('!H', client.recv(2))[0]
                    data = bytearray()
                    while len(data) < length:
                        part = client.recv(length - len(data))
                        if not part:
                            raise ValueError('Truncated fixture request')
                        data.extend(part)
                    result = self.respond(bytes(data), 'tcp')
                    if result is not None:
                        client.sendall(struct.pack('!H', len(result)) + result)
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception as error:
                self.errors.append(type(error).__name__)

    def __enter__(self):
        for thread in self.threads:
            thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.udp.close()
        if self.tcp:
            self.tcp.close()
        for thread in self.threads:
            thread.join(2)
        if self.errors:
            raise AssertionError(self.errors)

    def resolver(self, **kwargs):
        return Resolver([self.address], timeout=.15, **kwargs)


class CatalogTests(unittest.TestCase):
    @unittest.skipUnless(os.name=='posix' and getattr(os,'geteuid',lambda:1)()==0,'Guarded root resolver paths')
    def test_special_resolver_target_is_rejected_without_waiting_for_a_writer(self):
        with tempfile.TemporaryDirectory() as folder:
            source=Path(folder)/'resolv.conf';os.mkfifo(source)
            with patch('clamshield.rbl_dns.Path',return_value=source),self.assertRaises(DnsError):Resolver.system()
            source.unlink();source.write_text('nameserver 127.0.0.1\n')
            with patch('clamshield.rbl_dns.Path',return_value=source):
                resolver=Resolver.system();self.assertEqual(0,resolver.sent_queries)
                self.assertEqual('127.0.0.1',resolver.servers[0][0])

    @unittest.skipUnless(os.name=='posix','Ubuntu service-owned resolver files')
    def test_only_canonical_service_owned_resolver_outputs_are_trusted(self):
        source=Mock();source.lstat.return_value=SimpleNamespace(st_uid=0,st_mode=stat.S_IFLNK|0o777)
        source.resolve.return_value=Path('/run/systemd/resolve/stub-resolv.conf')
        info=SimpleNamespace(st_uid=989,st_dev=1,st_ino=2)
        def entry(path):
            return SimpleNamespace(st_uid=989 if str(path).endswith('/resolve') else 0,
                st_mode=stat.S_IFREG|0o644 if str(path).endswith('.conf') else stat.S_IFDIR|0o755,st_dev=1,st_ino=2)
        with patch('pwd.getpwnam',return_value=SimpleNamespace(pw_uid=989)),patch.object(Path,'lstat',entry):
            self.assertTrue(_resolver_owner(source,info))
            source.resolve.return_value=Path('/tmp/foreign-resolver.conf');self.assertFalse(_resolver_owner(source,info))
            source.resolve.return_value=Path('/run/systemd/resolve/resolv.conf')
            source.lstat.return_value.st_uid=1000;self.assertFalse(_resolver_owner(source,info))
            source.lstat.return_value.st_uid=0;info.st_uid=1000;self.assertFalse(_resolver_owner(source,info))

    def test_exact_provider_subject_formats(self):
        self.assertEqual(query_name('spamrats-spam', '192.0.2.40', 'FixtureKey'),
                         '40.2.0.192.fixturekey.spam.spamrats.com')
        self.assertEqual(query_name('spamhaus-dbl', 'Example.COM.', 'fixturekey'),
                         'example.com.fixturekey.dbl.dq.spamhaus.net')
        self.assertEqual(query_name('spamhaus-zen', '2001:db8::45', 'fixturekey'),
                         '.'.join(reversed('20010db8000000000000000000000045')) + '.fixturekey.zen.dq.spamhaus.net')
        self.assertEqual(query_name('spamhaus-zen','::ffff:127.0.0.2','fixturekey'),
                         '.'.join(reversed('00000000000000000000ffff7f000002'))+'.fixturekey.zen.dq.spamhaus.net')
        self.assertIsNone(query_name('spamrats-spam', '2001:db8::45', 'fixturekey'))

    def test_inputs_are_not_generic_query_or_expansion_fields(self):
        for value in ('https://example.com/a', '127.0.0.1', 'a..com', '${run{x}}.com', 'a\n.example', '-a.example'):
            with self.subTest(value=value), self.assertRaises(ClamShieldError):
                domain(value)
        for key in (None, '', 'a.b', 'x' * 64, 'a\n', '${readfile{x}}'):
            with self.subTest(key=key), self.assertRaises(ClamShieldError):
                query_name('spamhaus-zen', '192.0.2.1', key)
        self.assertEqual(domain('bücher.example'), 'xn--bcher-kva.example')

    def test_all_records_are_interpreted_before_positive(self):
        result = decode('spamhaus-zen', ['127.0.0.2', '127.0.0.3', '127.0.0.9'])
        self.assertEqual(result['categories'], ['css', 'drop', 'sbl'])
        for values in (['127.0.0.2', '127.255.255.250'], ['127.255.255.250', '127.0.0.2']):
            self.assertEqual(decode('spamhaus-zen', values)['state'], 'blocked')
        self.assertEqual(decode('spamhaus-dbl', ['127.0.1.255'])['state'], 'blocked')
        self.assertEqual(decode('dnswl', ['127.0.0.255'])['state'], 'blocked')
        self.assertEqual(decode('dnswl', ['127.0.10.2'])['categories'], ['medium'])

    def test_no_wildcard_loopback_listing(self):
        for identifier, values in (('spamrats-spam', ['127.0.0.36']),
                                   ('spamcop', ['127.0.0.99']),
                                   ('psbl', ['192.0.2.10']),
                                   ('spamhaus-zen', ['127.0.0.2', '127.0.0.99']),
                                   ('iadb', ['127.9.9.9']), ('dnswl', [])):
            with self.subTest(identifier=identifier):
                result = decode(identifier, values)
                self.assertEqual(result['state'], 'invalid')
                self.assertEqual(result['categories'], [])

    def test_supported_public_replies_keep_their_categories(self):
        cases = [('spamrats-noptr', ['127.0.0.37'], ['missing-ptr']),
                 ('psbl', ['127.0.0.2'], ['spam']),
                 ('mailspike-bl', ['127.0.0.2', '127.0.0.11'], ['l4', 'zero-hour']),
                 ('mailspike-wl', ['127.0.0.19'], ['h4']),
                 ('iadb', ['127.0.0.1', '127.0.1.255'], ['listed', 'vouched']),
                 ('iadb', ['127.2.255.5', '127.3.100.214'], ['dmarc', 'email-service-provider'])]
        for identifier, codes, categories in cases:
            with self.subTest(identifier=identifier):
                self.assertEqual(decode(identifier, codes)['categories'], categories)


class DnsTests(unittest.TestCase):
    def test_bounded_actual_udp_answer_and_nxdomain(self):
        with DnsFixture(lambda data, name, _: reply(data, ['127.0.0.2']) if name.startswith('yes.') else reply(data, rcode=3)) as dns:
            resolver = dns.resolver()
            hit = resolver.lookup('yes.fixture.invalid', deadline=time.monotonic() + 2)
            self.assertEqual(hit, Answer('answered', ('127.0.0.2',), 37))
            self.assertEqual(resolver.lookup('no.fixture.invalid', deadline=time.monotonic() + 2).state, 'not-listed')
            self.assertEqual(len(dns.events), 2)

    def test_dns_failure_is_not_a_negative_and_budget_stops_sending(self):
        with DnsFixture(lambda data, *_: reply(data, rcode=2)) as dns:
            resolver = dns.resolver(maximum_queries=1)
            self.assertEqual(resolver.lookup('first.fixture.invalid', deadline=time.monotonic() + 2).reason, 'servfail')
            self.assertEqual(resolver.lookup('second.fixture.invalid', deadline=time.monotonic() + 2).reason, 'query-budget')
            self.assertEqual(len(dns.events), 1)
        with DnsFixture(lambda data, *_: reply(data)) as dns:
            self.assertEqual(dns.resolver().lookup('empty.fixture.invalid', deadline=time.monotonic() + 2).reason, 'no-data')

    def test_udp_truncation_falls_back_to_actual_tcp_with_same_question(self):
        with DnsFixture(lambda data, name, protocol: reply(data, truncated=True) if protocol == 'udp' else reply(data, ['127.0.0.2']), tcp=True) as dns:
            result = dns.resolver().lookup('tcp.fixture.invalid', deadline=time.monotonic() + 2)
            self.assertEqual(result.addresses, ('127.0.0.2',))
            self.assertEqual(dns.events, [('udp', 'tcp.fixture.invalid'), ('tcp', 'tcp.fixture.invalid')])

    def test_timeout_is_bounded_without_threads_per_lookup(self):
        with DnsFixture(lambda *_: None) as dns:
            started = time.monotonic()
            result = dns.resolver().lookup('silent.fixture.invalid', deadline=started + .1)
            self.assertEqual(result.state, 'failed')
            self.assertLess(time.monotonic() - started, .7)
            self.assertEqual(len(dns.events), 1)

    def test_mismatched_transaction_or_question_never_becomes_a_hit(self):
        request = question('fixture.invalid', 7)
        packet = reply(request, ['127.0.0.2'])
        with self.assertRaises(DnsError):
            parse(packet, 'fixture.invalid', 8)
        with self.assertRaises(DnsError):
            parse(packet, 'different.invalid', 7)
        with self.assertRaises(DnsError):
            parse(packet + b'garbage', 'fixture.invalid', 7)

    def test_answer_owner_and_cname_chain_are_bound(self):
        request = question('fixture.invalid', 7)
        prefix = request[12:]
        header = request[:2] + struct.pack('!HHHHH', 0x8180, 1, 2, 0, 0)
        alias = wire_name('alias.fixture.invalid')
        cname = b'\xc0\x0c' + struct.pack('!HHIH', 5, 1, 20, len(alias)) + alias
        address = alias + struct.pack('!HHIH', 1, 1, 30, 4) + socket.inet_aton('127.0.0.2')
        self.assertEqual(parse(header + prefix + cname + address, 'fixture.invalid', 7),
                         Answer('answered', ('127.0.0.2',), 20))
        alien = wire_name('unrelated.invalid') + struct.pack('!HHIH', 1, 1, 30, 4) + socket.inet_aton('127.0.0.2')
        with self.assertRaises(DnsError):
            parse(header + prefix + cname + alien, 'fixture.invalid', 7)
        with self.assertRaises(DnsError):
            name_at(b'\xc0\x00', 0)


class ChainTests(unittest.TestCase):
    def chain(self, dns, *, identifiers=None, scores=None, keys=None, subject='192.0.2.15'):
        return evaluate(subject, identifiers or ['spamrats-spam', 'psbl', 'spamcop'],
                        scores or {'spamrats-spam': {'spam': 2}, 'psbl': {'spam': 2.7}, 'spamcop': {'spam': 1.246}},
                        dns.resolver(), keys={'spamrats': 'fixturekey'} if keys is None else keys,
                        deadline=time.monotonic() + 2)

    def test_first_positive_really_suppresses_later_network_queries(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.38'])) as dns:
            result = self.chain(dns)
            self.assertEqual(len(dns.events), 1)
            self.assertEqual(result['score'], 2)
            self.assertEqual(result['matched'], 'spamrats-spam')
            self.assertEqual([r['state'] for r in result['observations']],
                             ['listed', 'skipped-after-match', 'skipped-after-match'])
            self.assertTrue(result['complete'])
            self.assertNotIn('fixturekey', json.dumps(result))

    def test_negative_and_provider_error_advance_then_stop_at_positive(self):
        for error in (3, 2):
            with self.subTest(error=error), DnsFixture(lambda data, name, _: reply(data, rcode=error) if '.spam.spamrats.com' in name else reply(data, ['127.0.0.2'])) as dns:
                result = self.chain(dns)
                self.assertEqual(len(dns.events), 2)
                self.assertEqual(result['matched'], 'psbl')
                self.assertEqual(result['score'], 2.7)
                self.assertEqual(result['complete'], error == 3)
                self.assertEqual(result['observations'][-1]['state'], 'skipped-after-match')

    def test_invalid_key_does_not_query_provider_or_block_fallback(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.2'])) as dns:
            result = self.chain(dns, keys={})
            self.assertEqual(len(dns.events), 1)
            self.assertTrue(dns.events[0][1].endswith('.psbl.surriel.com'))
            self.assertEqual(result['observations'][0]['state'], 'unavailable')
            self.assertFalse(result['observations'][0]['queried'])
            self.assertFalse(result['complete'])

    def test_multi_category_match_counts_once_not_sum(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.2', '127.0.0.3', '127.0.0.9'])) as dns:
            result = self.chain(dns, identifiers=['spamhaus-zen', 'psbl'],
                                scores={'spamhaus-zen': {'sbl': 2.596, 'css': 3.558, 'drop': 3.558}, 'psbl': {'spam': 2.7}},
                                keys={'spamhaus': 'fixturekey'})
            self.assertEqual(result['score'], 3.558)
            self.assertEqual(len(dns.events), 1)
            self.assertEqual(result['observations'][0]['categories'], ['css', 'drop', 'sbl'])

    def test_access_error_even_with_listing_record_has_zero_points(self):
        with DnsFixture(lambda data, name, _: reply(data, ['127.0.0.2', '127.255.255.254']) if '.zen.' in name else reply(data, rcode=3)) as dns:
            result = self.chain(dns, identifiers=['spamhaus-zen', 'psbl'],
                                scores={'spamhaus-zen': {'sbl': 2.596}, 'psbl': {'spam': 2.7}}, keys={'spamhaus': 'fixturekey'})
            self.assertEqual(len(dns.events), 2)
            self.assertEqual(result['score'], 0)
            self.assertIsNone(result['matched'])
            self.assertFalse(result['complete'])
            self.assertEqual(result['observations'][0]['state'], 'blocked')

    def test_timeout_advances_to_next_provider_and_domain_group_is_independent(self):
        with DnsFixture(lambda data, name, _: None if '.spam.spamrats.com' in name else reply(data, ['127.0.0.2'])) as dns:
            result = self.chain(dns)
            self.assertEqual(len(dns.events), 2)
            self.assertEqual(result['matched'], 'psbl')
            self.assertFalse(result['complete'])
        with DnsFixture(lambda data, *_: reply(data, ['127.0.1.4', '127.0.1.5'])) as dns:
            result = self.chain(dns, identifiers=['spamhaus-dbl'], subject='example.invalid',
                                scores={'spamhaus-dbl': {'phishing': 2.5, 'malware': 2.5}}, keys={'spamhaus': 'fixturekey'})
            self.assertEqual(result['group'], 'domain-blocklist')
            self.assertEqual(result['score'], 2.5)
            self.assertEqual(result['observations'][0]['categories'], ['malware', 'phishing'])

    def test_reputation_attributes_are_one_credit_and_separate_from_blocklists(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.1', '127.0.1.255'])) as dns:
            result = self.chain(dns, identifiers=['iadb', 'dnswl'],
                                scores={'iadb': {'listed': 0, 'vouched': -2.2}, 'dnswl': {'high': -5}})
            self.assertEqual(result['score'], -2.2)
            self.assertEqual(len(dns.events), 1)
        with self.assertRaises(ClamShieldError):
            evaluate('192.0.2.1', ['psbl', 'dnswl'], {}, None, deadline=time.monotonic() + 2)

    def test_missing_category_score_is_explicit_uncertainty(self):
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.38'])) as dns:
            result = self.chain(dns, identifiers=['spamrats-spam', 'psbl'],
                                scores={'spamrats-spam': {}, 'psbl': {'spam': 2.7}})
            self.assertEqual(result['score'], 0)
            self.assertFalse(result['complete'])
            self.assertEqual(result['observations'][0]['reason'], 'category-score-required')
            self.assertEqual(result['matched'], 'spamrats-spam')
            self.assertEqual(len(dns.events), 1)
            self.assertEqual(result['observations'][1]['state'], 'skipped-after-match')

    def test_bad_policy_and_elapsed_deadline_do_not_send_queries(self):
        for identifiers, scores in (([{}], {}), (['psbl', 'psbl'], {}), (['psbl'], {'psbl': {'spam': True}})):
            with self.subTest(identifiers=identifiers), self.assertRaises(ClamShieldError):
                evaluate('192.0.2.1', identifiers, scores, None, deadline=time.monotonic() + 2)
        with DnsFixture(lambda data, *_: reply(data, ['127.0.0.2'])) as dns:
            result = evaluate('192.0.2.1', ['psbl'], {'psbl': {'spam': 1}}, dns.resolver(), deadline=time.monotonic() - 1)
            self.assertEqual(result['observations'][0]['reason'], 'deadline')
            self.assertEqual(dns.events, [])


if __name__ == '__main__':
    unittest.main()
