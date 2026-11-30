import socket
import struct
import time
import unittest

from clamshield.rbl_dns import DnsError,MessageResolver,Resolver,name_at,parse,question
from test_rbl import DnsFixture,reply,wire_name


def rr(owner,kind,payload,ttl=37):
    return wire_name(owner)+struct.pack('!HHIH',kind,1,ttl,len(payload))+payload


def response(request,names=(),*,owner=None,aliases=(),rcode=0,extra=b'',authority=0):
    name,at=name_at(request,12);rows=b''.join(rr(source,5,wire_name(target),19) for source,target in aliases)
    rows+=b''.join(rr(owner or name,2,wire_name(target)) for target in names)
    return request[:2]+struct.pack('!HHHHH',0x8180|rcode,1,len(aliases)+len(names),authority,0)+request[12:at+4]+rows+extra


class UriDnsTests(unittest.TestCase):
    def test_ns_answers_are_typed_deduplicated_and_cname_bound(self):
        request=question('site.invalid',12,2)
        value=parse(response(request,['ns2.invalid','ns1.invalid','ns1.invalid'],owner='target.invalid',
            aliases=[('site.invalid','target.invalid')]),'site.invalid',12,2)
        self.assertEqual(('ns1.invalid','ns2.invalid'),value.names);self.assertEqual((),value.addresses);self.assertEqual(19,value.ttl)
        self.assertEqual('not-listed',parse(response(request,rcode=3),'site.invalid',12,2).state)
        # Authority-section referrals/glue do not prove an answered NS query.
        referral=response(request,extra=rr('site.invalid',2,wire_name('ns.invalid')),authority=1)
        self.assertEqual('no-data',parse(referral,'site.invalid',12,2).reason)

    def test_wrong_type_owner_id_cycles_and_malformed_ns_records_are_rejected(self):
        request=question('site.invalid',12,2)
        for packet,identifier,kind in ((response(request,['ns.invalid']),13,2),
                (response(request,['ns.invalid']),12,1),(response(request,['ns.invalid'],owner='foreign.invalid'),12,2),
                (response(request,['ns.invalid'],aliases=[('site.invalid','other.invalid'),('other.invalid','site.invalid')]),12,2),
                (response(request,['ns.invalid'],rcode=3),12,2),(reply(request,['8.8.8.8'],rcode=3),12,2)):
            with self.subTest(identifier=identifier,kind=kind),self.assertRaises(DnsError):parse(packet,'site.invalid',identifier,kind)
        malformed=request[:2]+struct.pack('!HHHHH',0x8180,1,1,0,0)+request[12:]+rr('site.invalid',2,b'\0trailing')
        with self.assertRaises(DnsError):parse(malformed,'site.invalid',12,2)
        for kind in (True,5,16,'NS'):
            with self.assertRaises(DnsError):question('site.invalid',12,kind)

    def test_actual_ns_udp_tcp_fallback_and_shared_query_budget(self):
        def handler(data,name,protocol):
            _,at=name_at(data,12);self.assertEqual(b'\0\2\0\1',data[at:at+4])
            return reply(data,truncated=True) if protocol=='udp' else response(data,['ns.invalid'])
        with DnsFixture(handler,tcp=True) as dns:
            resolver=dns.resolver(maximum_queries=2);value=resolver.lookup_ns('site.invalid',deadline=time.monotonic()+1)
            self.assertEqual(('ns.invalid',),value.names);self.assertEqual(2,resolver.sent_queries)
            self.assertEqual('query-budget',resolver.lookup('site.invalid',deadline=time.monotonic()+1).reason)
            self.assertEqual(2,len(dns.events))

    def test_ns_failure_progression_is_bounded_and_has_no_fabricated_names(self):
        with DnsFixture(lambda data,*_:response(data,rcode=2)) as failed, DnsFixture(lambda data,*_:response(data,['ns.invalid'])) as good:
            resolver=Resolver([failed.address,good.address],timeout=.1,maximum_queries=2)
            result=resolver.lookup_ns('site.invalid',deadline=time.monotonic()+1)
            self.assertEqual(('ns.invalid',),result.names);self.assertEqual(2,resolver.sent_queries)
        with DnsFixture(lambda data,*_:response(data,rcode=2)) as dns:
            result=dns.resolver().lookup_ns('site.invalid',deadline=time.monotonic()+1)
            self.assertEqual(('failed','servfail',()),(result.state,result.reason,result.names))

    def test_message_cache_reuses_exact_type_answers_without_cross_message_state(self):
        def handler(data,*_):
            _,at=name_at(data,12)
            return response(data,['ns.invalid']) if data[at:at+2]==b'\0\2' else reply(data,['8.8.8.8'])
        with DnsFixture(handler) as dns:
            transport=dns.resolver();first=MessageResolver(transport);limit=time.monotonic()+1
            self.assertEqual(('ns.invalid',),first.lookup_ns('site.invalid',deadline=limit).names)
            self.assertEqual(('ns.invalid',),first.lookup_ns('SITE.INVALID.',deadline=limit).names)
            self.assertEqual(('8.8.8.8',),first.lookup('site.invalid',deadline=limit).addresses)
            first.lookup('SITE.INVALID.',deadline=limit);self.assertEqual(2,first.sent_queries)
            second=MessageResolver(transport);second.lookup_ns('site.invalid',deadline=limit)
            self.assertEqual(3,transport.sent_queries);self.assertEqual(3,len(dns.events))

    def test_message_cache_keeps_failures_incomplete_without_repeated_packets(self):
        with DnsFixture(lambda data,*_:response(data,rcode=2)) as dns:
            resolver=MessageResolver(dns.resolver());limit=time.monotonic()+1
            first=resolver.lookup_ns('site.invalid',deadline=limit)
            again=resolver.lookup_ns('site.invalid',deadline=limit)
            self.assertEqual(first,again);self.assertEqual('failed',again.state);self.assertEqual(1,len(dns.events))
            self.assertEqual('invalid-query',resolver.lookup(None,deadline=limit).reason)


if __name__=='__main__':unittest.main()
