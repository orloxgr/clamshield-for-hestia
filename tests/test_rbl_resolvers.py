"""Real native DNS packets, saved selection and per-list request routing."""
from copy import deepcopy
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from clamshield.errors import ClamShieldError
from clamshield.rbl_dns import MessageResolver
from clamshield.rbl_resolvers import DirectedResolver,RoutedResolver,preferences,candidates
from clamshield.rbl_access import RblAccess
from clamshield.rbl_settings import RblSettings,public
from clamshield.rbl_chain import evaluate
from test_rbl import DnsFixture,reply
from test_rbl_decision import policy


class ResolverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.library=Path(cls.temp.name)/'resolver.so'
        source=Path(__file__).resolve().parents[1]/'native/rbl_resolver.c'
        subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',str(source),'-lresolv','-o',str(cls.library)],check=True,capture_output=True)

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def setUp(self):
        p=patch('clamshield.rbl_resolvers.LIBRARY',self.library);p.start();self.addCleanup(p.stop)

    def test_native_explicit_resolver_uses_selected_address_and_tcp_fallback(self):
        def handler(data,_name,protocol):return reply(data,truncated=True) if protocol=='udp' else reply(data,['127.0.10.0'])
        with DnsFixture(handler,tcp=True) as dns:
            resolver=DirectedResolver(dns.address[0],port=dns.address[1])
            found=resolver.lookup('2.0.0.127.list.dnswl.org',deadline=float('inf'))
            self.assertEqual('answered',found.state);self.assertEqual(('127.0.10.0',),found.addresses)
            self.assertEqual(['udp','tcp'],[event[0] for event in dns.events])

    def test_native_negative_is_distinct_from_provider_failure(self):
        for rcode,state in ((3,'not-listed'),(2,'failed')):
            with self.subTest(rcode=rcode),DnsFixture(lambda data,*_:reply(data,rcode=rcode)) as dns:
                result=DirectedResolver(dns.address[0],port=dns.address[1]).lookup('test.list.dnswl.org',deadline=float('inf'))
                self.assertEqual(state,result.state)

    def test_explicit_ipv6_nameserver_uses_native_transport(self):
        sock=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
        self.addCleanup(sock.close);sock.bind(('::1',0));sock.settimeout(5)
        events=[]
        def serve():
            packet,peer=sock.recvfrom(4096);events.append(packet);sock.sendto(reply(packet,['127.0.10.0']),peer)
        worker=threading.Thread(target=serve,daemon=True);worker.start()
        result=DirectedResolver('::1',port=sock.getsockname()[1]).lookup('2.0.0.127.list.dnswl.org',deadline=float('inf'))
        worker.join(5);self.assertEqual('answered',result.state);self.assertEqual(1,len(events))

    @unittest.skipUnless(getattr(os,'geteuid',lambda:1)()==0,'Root private settings')
    def test_auto_fallback_persists_route_and_runtime_first_match_uses_it(self):
        def positive(data,name,*_):return reply(data,rcode=3) if name.startswith('1.0.0.127.') else reply(data,['127.0.0.2'])
        with tempfile.TemporaryDirectory() as folder,DnsFixture(lambda data,*_:reply(data,rcode=2)) as bad,DnsFixture(positive) as good:
            settings=SimpleNamespace(state=Path(folder));settings.state.chmod(0o700)
            store=RblSettings(settings);saved=store.initialize(policy('psbl','spamcop'));access=RblAccess(settings)
            factory=lambda _address,**kw:DirectedResolver('127.0.0.1',port=good.address[1],**kw)
            with patch('clamshield.rbl_access.Resolver.system',return_value=bad.resolver()),patch('clamshield.rbl_access.candidates',return_value=['127.0.0.1']),patch('clamshield.rbl_access.DirectedResolver',side_effect=factory):
                result=access.test('psbl',expected_revision=saved['revision'],acknowledged=True)
                self.assertEqual('passed',result['state']);self.assertEqual('127.0.0.1',result['selected'])
                self.assertEqual(['failed','passed'],[row['state'] for row in result['attempts']])
                self.assertTrue(access.current('psbl',saved['revision']))
            with store.locked() as directory:record=store._read(directory)
            self.assertEqual('127.0.0.1',record['routes']['psbl']);self.assertEqual(saved['revision'],public(record)['revision'])
            good.events.clear();bad.events.clear()
            with patch('clamshield.rbl_resolvers.DirectedResolver',side_effect=factory):
                router=RoutedResolver(bad.resolver(),record['routes'])
                report=evaluate('8.8.8.8',['psbl','spamcop'],{'psbl':{'spam':2},'spamcop':{'spam':3}},router,deadline=float('inf'))
            self.assertEqual('psbl',report['matched']);self.assertEqual(2,report['score'])
            self.assertEqual(1,len(good.events));self.assertEqual([],bad.events)
            self.assertEqual('skipped-after-match',report['observations'][1]['state'])
            from clamshield.rbl_runtime import RblRuntime
            source=Path(folder)/'producer.pm';source.write_text('Inert producer fixture')
            runtime=RblRuntime(settings,source=source)
            runtime.activate(expected_revision=saved['revision'],zones=[])
            before=(Path(folder)/'rbl-applied.json').read_bytes()
            # Reading/retaining a saved route does not retest or require an
            # access receipt, nor adopt a newer manual draft.
            with patch('clamshield.rbl_access.RblAccess.test',side_effect=AssertionError('No restart probes')):
                runtime.retain();loaded=runtime.load(SimpleNamespace(peer_pid=1,peer_start=1,native_rbl_revision=saved['revision']),deadline=float('inf'))
            self.assertEqual(record['routes'],json.loads(loaded.snapshot._routes))
            self.assertEqual(before,(Path(folder)/'rbl-applied.json').read_bytes())
            # Saving unrelated scores retains the selected route. Explicit
            # manual override invalidates only its old route, not other choices.
            changed=deepcopy(saved['policy']);changed['lists']['psbl']['scores']['spam']=4
            retained=store.save(changed,expected_revision=saved['revision'])
            self.assertEqual(record['routes'],retained['routes'])
            manual=store.save(changed,expected_revision=retained['revision'],dns={'psbl':dict(mode='manual',address='192.0.2.53')})
            self.assertNotIn('psbl',manual['routes'])
            loaded=runtime.load(SimpleNamespace(peer_pid=1,peer_start=1,native_rbl_revision=saved['revision']),deadline=float('inf'))
            self.assertEqual(record['routes'],json.loads(loaded.snapshot._routes))

    @unittest.skipUnless(getattr(os,'geteuid',lambda:1)()==0,'Root private settings')
    def test_manual_override_never_discovers_or_uses_system_and_errors_never_pass(self):
        with tempfile.TemporaryDirectory() as folder,DnsFixture(lambda data,*_:reply(data,['127.0.0.255'])) as dns:
            settings=SimpleNamespace(state=Path(folder));settings.state.chmod(0o700)
            store=RblSettings(settings);saved=store.initialize(policy('dnswl'))
            saved=store.save(saved['policy'],expected_revision=saved['revision'],dns={'dnswl':dict(mode='manual',address='127.0.0.1')})
            with patch('clamshield.rbl_access.Resolver.system') as system,patch('clamshield.rbl_access.candidates') as discover,patch('clamshield.rbl_access.DirectedResolver',side_effect=lambda _address,**kw:DirectedResolver('127.0.0.1',port=dns.address[1],**kw)):
                result=RblAccess(settings).test('dnswl',expected_revision=saved['revision'],acknowledged=True)
            system.assert_not_called();discover.assert_not_called();self.assertEqual('failed',result['state'])
            self.assertIsNone(result['selected']);self.assertNotIn('dnswl',store.read()['routes'])

    @unittest.skipUnless(getattr(os,'geteuid',lambda:1)()==0,'Root private settings')
    def test_corrected_resolver_save_is_not_blocked_by_previous_test_cooldown(self):
        def good(data,name,*_):return reply(data,rcode=3) if name.startswith('1.0.0.127.') else reply(data,['127.0.10.0'])
        with tempfile.TemporaryDirectory() as folder,DnsFixture(lambda data,*_:reply(data,rcode=2)) as bad,DnsFixture(good) as healthy:
            settings=SimpleNamespace(state=Path(folder));settings.state.chmod(0o700)
            store=RblSettings(settings);saved=store.initialize(policy('dnswl'));access=RblAccess(settings)
            saved=store.save(saved['policy'],expected_revision=saved['revision'],dns={'dnswl':dict(mode='manual',address='127.0.0.76')})
            factory=lambda selected,**kw:DirectedResolver('127.0.0.1',port=(bad if selected.endswith('.76') else healthy).address[1],**kw)
            with patch('clamshield.rbl_access.DirectedResolver',side_effect=factory):
                failed=access.test('dnswl',expected_revision=saved['revision'],acknowledged=True)
                self.assertEqual('failed',failed['state'])
                corrected=store.save(saved['policy'],expected_revision=saved['revision'],dns={'dnswl':dict(mode='manual',address='127.0.0.77')})
                result=access.test('dnswl',expected_revision=corrected['revision'],acknowledged=True)
                self.assertEqual('passed',result['state']);self.assertEqual('127.0.0.77',result['selected'])

    @unittest.skipUnless(getattr(os,'geteuid',lambda:1)()==0,'Root private settings')
    def test_auto_checks_every_candidate_and_keeps_first_success_after_later_failure(self):
        def good(data,name,*_):return reply(data,rcode=3) if name.startswith('1.0.0.127.') else reply(data,['127.0.10.0'])
        with tempfile.TemporaryDirectory() as folder,DnsFixture(good) as healthy,DnsFixture(lambda data,*_:reply(data,rcode=2)) as bad:
            settings=SimpleNamespace(state=Path(folder));settings.state.chmod(0o700)
            store=RblSettings(settings);saved=store.initialize(policy('dnswl'));access=RblAccess(settings)
            addresses=['127.0.0.77','127.0.0.78']
            factory=lambda selected,**kw:DirectedResolver('127.0.0.1',port=(healthy if selected.endswith('.77') else bad).address[1],**kw)
            with patch('clamshield.rbl_access.Resolver.system',return_value=healthy.resolver()),patch('clamshield.rbl_access.candidates',return_value=addresses),patch('clamshield.rbl_access.DirectedResolver',side_effect=factory):
                result=access.test('dnswl',expected_revision=saved['revision'],acknowledged=True)
            self.assertEqual('passed',result['state']);self.assertEqual('system',result['selected'])
            self.assertEqual(['system',*addresses],[item['selected'] for item in result['attempts']])
            self.assertEqual(['passed','passed','failed'],[item['state'] for item in result['attempts']])
            self.assertEqual(4,len(healthy.events));self.assertGreaterEqual(len(bad.events),2)
            self.assertEqual('system',store.read()['routes']['dnswl'])

    @unittest.skipUnless(getattr(os,'geteuid',lambda:1)()==0,'Root private settings')
    def test_probe_uses_unsaved_manual_address_without_writing_any_settings_or_receipts(self):
        def good(data,name,*_):return reply(data,rcode=3) if name.startswith('1.0.0.127.') else reply(data,['127.0.10.0'])
        with tempfile.TemporaryDirectory() as folder,DnsFixture(good) as healthy:
            settings=SimpleNamespace(state=Path(folder));settings.state.chmod(0o700)
            store=RblSettings(settings);saved=store.initialize(policy('dnswl'));access=RblAccess(settings)
            def files():return {p.name:p.read_bytes() for p in settings.state.iterdir() if p.is_file()}
            before=files()
            with patch('clamshield.rbl_access.Resolver.system',side_effect=AssertionError('Manual uses only entered address')),patch('clamshield.rbl_access.candidates',side_effect=AssertionError('No discovery in manual')),patch('clamshield.rbl_access.DirectedResolver',side_effect=lambda address,**kw:DirectedResolver(address,port=healthy.address[1],**kw)):
                for _ in range(2):
                    result=access.probe('dnswl',expected_revision=saved['revision'],acknowledged=True,dns={'dnswl':dict(mode='manual',address='127.0.0.1')})
                    self.assertTrue(result['preview']);self.assertEqual('passed',result['state']);self.assertEqual('127.0.0.1',result['selected'])
            self.assertEqual(4,len(healthy.events));self.assertEqual(before,files());self.assertNotIn('token',result);self.assertNotIn('resolver',result)

    def test_discovery_only_uses_configured_dns_and_listening_loopback_services(self):
        def run(argv,**_):return SimpleNamespace(stdout='Link 2 (eth0): 192.0.2.53 2001:db8::53\n' if 'resolvectl' in argv[0] else 'UNCONN 0 0 127.0.0.1:53 0.0.0.0:*\nUNCONN 0 0 0.0.0.0:53 0.0.0.0:*\n')
        with patch('clamshield.rbl_resolvers.subprocess.run',side_effect=run):
            result=candidates(SimpleNamespace(servers=[('127.0.0.53',53,socket.AF_INET)]))
        self.assertEqual(['127.0.0.1','192.0.2.53','2001:db8::53'],result)
        for value in ('host.example','0.0.0.0','224.0.0.1','127.0.0.1;command'):
            with self.subTest(value=value),self.assertRaises(ClamShieldError):preferences({'dnswl':dict(mode='manual',address=value)})
