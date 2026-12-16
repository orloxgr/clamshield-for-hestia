"""Per-list explicit DNS routes. Discovery/testing only on administrator actions."""
import ctypes
import ipaddress
from pathlib import Path
import struct
import subprocess

from .errors import ClamShieldError
from .rbl_catalog import CATALOG
from .rbl_dns import Answer,DnsError,Resolver,MessageResolver,question,parse,_left

LIBRARY=Path(__file__).resolve().parents[2]/'native/rbl-resolver.so'


def address(value):
    try:
        if not isinstance(value,str) or '%' in value:raise ValueError()
        ip=ipaddress.ip_address(value)
        if ip.is_unspecified or ip.is_multicast:raise ValueError()
        return str(ip)
    except ValueError:raise ClamShieldError('Enter a DNS resolver IPv4 or IPv6 address') from None


def preferences(value):
    if not isinstance(value,dict) or set(value)-set(CATALOG):raise ClamShieldError('Invalid RBL DNS settings')
    result={}
    for identifier,row in value.items():
        if not isinstance(row,dict) or set(row)!={'mode','address'} or row['mode'] not in ('auto','manual'):
            raise ClamShieldError('Invalid RBL DNS selection')
        if row['mode']=='auto':
            if row['address']!='':raise ClamShieldError('Automatic DNS does not take a manual address')
            result[identifier]=dict(mode='auto',address='')
        else:result[identifier]=dict(mode='manual',address=address(row['address']))
    return result


def routes(value):
    if not isinstance(value,dict) or set(value)-set(CATALOG):raise ClamShieldError('Invalid saved RBL DNS routes')
    return {identifier:'system' if item=='system' else address(item) for identifier,item in value.items()}


def preference(record,identifier):return record.get('dns',{}).get(identifier,dict(mode='auto',address=''))


class DirectedResolver(Resolver):
    def __init__(self,server,*,port=53,maximum_queries=24):
        super().__init__([(address(server),port)],maximum_queries=maximum_queries)
        try:
            self.library=ctypes.CDLL(str(LIBRARY))
            self.query=self.library.cs_dns_query
            self.query.argtypes=(ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_void_p,ctypes.c_int,ctypes.POINTER(ctypes.c_int))
            self.query.restype=ctypes.c_int
        except (OSError,AttributeError):raise DnsError('resolver-unavailable') from None

    def _lookup(self,name,*,deadline,kind):
        try:
            question(name,0,kind);_left(deadline)
            if self.queries>=self.maximum_queries:return Answer('failed',reason='query-budget')
            self.queries+=1;self.sent_queries+=1
            buffer=ctypes.create_string_buffer(65535);error=ctypes.c_int()
            size=self.query(self.servers[0][0].encode(),self.servers[0][1],(name.rstrip('.')+'.').encode(),kind,buffer,len(buffer),ctypes.byref(error))
            _left(deadline)
            if size<0:return Answer('not-listed') if error.value==1 else Answer('failed',reason='no-data' if error.value==4 else 'dns-unavailable')
            if not 12<=size<=len(buffer):raise DnsError('invalid-reply')
            packet=buffer.raw[:size];result=parse(packet,name,struct.unpack('!H',packet[:2])[0],kind)
            return Answer('failed',reason='invalid-reply') if result.state=='truncated' else result
        except DnsError as exc:return Answer('failed',reason=str(exc))


def candidates(system):
    """Only configured upstreams and listening loopback DNS; no network probing."""
    found=[]
    def add(value):
        try:value=address(value)
        except ClamShieldError:return
        if value not in found and value not in {row[0] for row in (system.servers if system is not None else [])}:found.append(value)
    try:
        p=subprocess.run(['/usr/bin/resolvectl','dns'],capture_output=True,text=True,check=False)
        for line in p.stdout.splitlines():
            for value in line.partition(': ')[2].split():add(value)
    except OSError:pass
    configured=found;found=[]
    try:
        p=subprocess.run(['/usr/bin/ss','-H','-lun'],capture_output=True,text=True,check=False)
        for line in p.stdout.splitlines():
            fields=line.split()
            if len(fields)<4:continue
            endpoint=fields[3];host,sep,port=endpoint.rpartition(':');host=host.strip('[]').split('%')[0]
            if sep and port=='53':
                try:
                    if ipaddress.ip_address(host).is_loopback:add(host)
                except ValueError:pass
    except OSError:pass
    for value in configured:add(value)
    return found[:8]


class RoutedResolver(MessageResolver):
    def __init__(self,system,selected):
        super().__init__(system);self.routes=routes(selected);self.children={}

    @property
    def sent_queries(self):return self._resolver.sent_queries+sum(row.sent_queries for row in self.children.values())

    def limit(self,resolver):
        if hasattr(resolver,'maximum_queries'):
            resolver.maximum_queries=min(resolver.maximum_queries,resolver.queries+max(0,24-self.sent_queries))

    def lookup(self,name,*,deadline):
        self.limit(self._resolver);return super().lookup(name,deadline=deadline)

    def lookup_ns(self,name,*,deadline):
        self.limit(self._resolver);return super().lookup_ns(name,deadline=deadline)

    def for_list(self,identifier):
        selected=self.routes.get(identifier,'system')
        if selected=='system':return self
        if selected not in self.children:
            try:resolver=DirectedResolver(selected)
            except (DnsError,OSError,ClamShieldError):resolver=UnavailableResolver()
            self.children[selected]=MessageResolver(resolver)
        self.limit(self.children[selected]._resolver)
        return self.children[selected]


class UnavailableResolver:
    sent_queries=0
    def lookup(self,*args,**kwargs):return Answer('failed',reason='resolver-unavailable')
    lookup_ns=lookup
