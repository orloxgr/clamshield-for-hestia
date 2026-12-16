"""Frozen installed SBL/CSS URL-IP checks; no sender-IP reinterpretation.

Uses verified MIME host discovery and one caller-owned per-message resolver.
Only A/NS discovery and the reviewed Spamhaus ZEN connector are supported here.
Administrative replies never score; custom unsupported policies require review.
"""
from copy import deepcopy
import hashlib
import ipaddress
import json
import math

from .errors import ClamShieldError
from .rbl_catalog import decode,domain,query_name
from .rbl_decision import FAILURES
from .rbl_dns import Answer,DnsError,MessageResolver
from .rbl_inventory import CODES,_denied,_predicate,_scope,_validate,identify
from .rbl_meta import NAME
from .rbl_subjects import validate_hosts

OPERATIONAL={'127.255.255.'+str(number) for number in range(252,256)}
URI_CODES={'127.0.0.2','127.0.0.3'}
URI_FAILURES=FAILURES|{'configuration-required'}


def encoded(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)


class UriRules:
    def __init__(self,plan):
        if (not isinstance(plan,dict) or set(plan)!={'schema','aggregation','rules'} or type(plan['schema']) is not int or
                plan['schema']!=1 or plan['aggregation']!='maximum-per-message' or not isinstance(plan['rules'],dict) or len(plan['rules'])>64):
            raise ClamShieldError('Invalid frozen URL-IP rule plan')
        for name,row in plan['rules'].items():
            if (not isinstance(name,str) or not NAME.fullmatch(name) or not isinstance(row,dict) or
                    set(row)!={'modes','codes','scores','enabled','administrative'} or
                    row['modes'] not in (['a'],['ns'],['a','ns']) or not isinstance(row['codes'],list) or
                    any(not isinstance(code,str) or code not in URI_CODES for code in row['codes']) or row['codes']!=sorted(set(row['codes'])) or
                    type(row['enabled']) is not bool or type(row['administrative']) is not bool or
                    row['administrative']!=(not bool(row['codes'])) or not isinstance(row['scores'],list) or len(row['scores'])!=4 or
                    any(type(score) not in (int,float) or not math.isfinite(score) or not 0<=score<=100 for score in row['scores'])):
                raise ClamShieldError('Invalid frozen URL-IP predicate or weight')
        self._plan=encoded(plan);self.digest=hashlib.sha256(self._plan.encode()).hexdigest()

    @property
    def plan(self):return json.loads(self._plan)

    @classmethod
    def from_catalog(cls,catalog):
        catalog=_validate(catalog);rules={}
        for row in catalog['rules']:
            uri=row['uri']
            if not uri or identify(uri.get('zone'))!='spamhaus-zen':continue
            flags=set(row['flags'].split());predicate=_predicate(uri.get('subtest'),uri=True)
            if uri.get('type')!='A' or uri.get('is_rhsbl')!=0 or predicate is None or 'multiple' in flags:
                raise ClamShieldError('Installed URL-IP predicate requires migration review')
            operational=any(predicate(code) for code in OPERATIONAL)
            predicate=_scope('spamhaus-zen',uri['zone'],predicate)
            if predicate is None:raise ClamShieldError('Unknown URL-IP dataset scope')
            codes={code for values in CODES['spamhaus-zen'].values() for code in values if predicate(code)}
            if codes-URI_CODES or not codes and not operational:raise ClamShieldError('URL-IP predicate is outside the reviewed SBL/CSS scope')
            scores=row['scores']
            if any(type(score) not in (int,float) or not math.isfinite(score) or not 0<=score<=100 for score in scores):
                raise ClamShieldError('Installed URL-IP weights require migration review')
            rules[row['name']]=dict(modes=['a','ns'] if {'a','ns'}<=flags else ['a'] if 'a' in flags else ['ns'],
                codes=sorted(codes),scores=list(scores),administrative=not bool(codes),
                enabled=not catalog['skip_uribl_checks'] and not _denied(uri['zone'],catalog['dns_query_blocked']))
        return cls(dict(schema=1,aggregation='maximum-per-message',rules=rules))

    def evaluate(self,*,revision,hosts,hosts_complete,score_set,enabled,resolver,key,deadline,required=None):
        if type(deadline) not in (int,float) or math.isnan(deadline) or deadline<=0:raise ClamShieldError('Invalid URL-IP deadline')
        resolver=resolver if isinstance(resolver,MessageResolver) else MessageResolver(resolver)
        def lookup(kind,subject):
            before=resolver.sent_queries
            try:
                if kind=='ZEN':
                    try:query=query_name('spamhaus-zen',subject,key)
                    except ClamShieldError:return observation(kind,subject,Answer('failed',reason='configuration-required'),False)
                    target=resolver.for_list('spamhaus-zen') if hasattr(resolver,'for_list') else resolver
                    answer=target.lookup(query,deadline=deadline)
                elif kind=='NS':answer=resolver.lookup_ns(subject,deadline=deadline)
                else:answer=resolver.lookup(subject,deadline=deadline)
            except (DnsError,OSError,TimeoutError,AttributeError):answer=Answer('failed',reason='resolver-unavailable')
            return observation(kind,subject,answer,resolver.sent_queries>before)
        return self._run(revision,hosts,hosts_complete,score_set,enabled,lookup,required=required)

    def _run(self,revision,hosts,hosts_complete,score_set,enabled,lookup,*,required=None):
        import re
        if (not isinstance(revision,str) or not re.fullmatch(r'[a-f0-9]{64}',revision) or type(hosts_complete) is not bool or
                type(enabled) is not bool or type(score_set) is not int or not 0<=score_set<=3):
            raise ClamShieldError('Invalid URL-IP decision context')
        if hosts is not None:hosts=validate_hosts(hosts)
        elif hosts_complete:raise ClamShieldError('Absent URI discovery cannot be complete')
        if required is not None and (not isinstance(required,list) or len(required)>64 or
                any(not isinstance(name,str) or name not in self.plan['rules'] for name in required) or required!=sorted(set(required))):
            raise ClamShieldError('Invalid required URI meta inputs')
        plan=self.plan;active={name:row for name,row in plan['rules'].items() if enabled and row['enabled'] and
            not row['administrative'] and (row['scores'][score_set]!=0 or name.startswith('__') or name in (required or []))}
        modes={mode for row in active.values() for mode in row['modes']}
        observations={};addresses={'a':set(),'ns':set()};coverage={mode:hosts_complete and hosts is not None for mode in modes}
        def fetch(kind,subject):
            identity=(kind,subject)
            if identity not in observations:
                if len(observations)>=64:
                    return dict(kind=kind,subject=subject,state='failed',values=[],reason='query-budget',queried=False,truncated=False)
                value=lookup(kind,subject)
                validate_observation(value,kind,subject)
                observations[identity]=value
            return observations[identity]
        def resolved(name,mode):
            item=fetch('A',name)
            if item['state']=='answered':
                addresses[mode].update(item['values'])
                if item['truncated']:coverage[mode]=False
            elif item['state']!='not-listed':coverage[mode]=False
        if modes and hosts is not None:
            for host in hosts:
                if 'a' in modes:
                    if host['domain'] is None:addresses['a'].add(host['host'])
                    else:resolved(host['host'],'a')
                if 'ns' in modes and host['domain'] is not None:
                    item=fetch('NS',host['domain'])
                    if item['state']=='answered':
                        if item['truncated']:coverage['ns']=False
                        for name in item['values']:resolved(name,'ns')
                    elif item['state']!='not-listed':coverage['ns']=False
        listings={}
        for address in sorted(addresses['a']|addresses['ns']):
            ip=ipaddress.ip_address(address)
            if isinstance(ip,ipaddress.IPv6Address) and ip.ipv4_mapped:ip=ip.ipv4_mapped
            # No provider lookup for private, multicast or scoped literals.
            if not ip.is_global or ip.is_multicast or getattr(ip,'scope_id',None) is not None:continue
            item=fetch('ZEN',str(ip))
            if item['state']=='answered':
                result=decode('spamhaus-zen',item['values'])
                listings[address]=result['codes'] if result['state']=='listed' and not item['truncated'] else None
            elif item['state']=='not-listed':listings[address]=[]
            else:listings[address]=None
        results=[]
        for name,row in plan['rules'].items():
            if name not in active:truth=False;reason='administrative-no-points' if row['administrative'] else 'disabled'
            else:
                relevant=set().union(*(addresses[mode] for mode in row['modes']))
                hits=[bool(set(codes)&set(row['codes'])) for address,codes in listings.items() if address in relevant and codes is not None]
                unknown=any(not coverage[mode] for mode in row['modes']) or any(codes is None for address,codes in listings.items() if address in relevant)
                truth=True if True in hits else None if unknown else False;reason=None if truth is not None else 'incomplete-coverage'
            score=row['scores'][score_set] if truth is True and not name.startswith('__') else 0
            results.append(dict(name=name,truth=truth,reason=reason,score=score))
        complete=not active or all(coverage.values()) and all(codes is not None for codes in listings.values())
        result=dict(schema=1,source='shared-uri-ip',revision=revision,plan_sha256=self.digest,plan=plan,
            hosts=deepcopy(hosts),hosts_complete=hosts_complete,score_set=score_set,enabled=enabled,
            observations=list(observations.values()),rules=results,complete=bool(complete),score=max([0]+[row['score'] for row in results]))
        if required is not None:result['required']=list(required)
        return result


def observation(kind,subject,answer,queried):
    try:
        values=list(answer.names if kind=='NS' else answer.addresses);maximum=4 if kind=='NS' else 128 if kind=='ZEN' else 8
        value=dict(kind=kind,subject=subject,state=answer.state,values=values[:maximum],reason=answer.reason,
            queried=queried,truncated=len(values)>maximum)
        validate_observation(value,kind,subject);return value
    except (AttributeError,TypeError,ValueError,ClamShieldError):
        return dict(kind=kind,subject=subject,state='failed',values=[],reason='invalid-reply',queried=queried,truncated=False)


def validate_observation(value,kind,subject):
    maximum=4 if kind=='NS' else 128 if kind=='ZEN' else 8
    if (not isinstance(value,dict) or set(value)!={'kind','subject','state','values','reason','queried','truncated'} or
            value['kind']!=kind or value['subject']!=subject or type(value['queried']) is not bool or type(value['truncated']) is not bool or
            not isinstance(value['values'],list) or len(value['values'])>maximum):raise ClamShieldError('Invalid URL-IP DNS evidence')
    if value['state']=='answered':
        if not value['values'] or value['reason'] is not None:raise ClamShieldError('Empty URL-IP DNS answer')
        try:
            for item in value['values']:
                if not isinstance(item,str):raise ValueError()
                if kind=='NS':
                    if domain(item)!=item:raise ValueError()
                elif str(ipaddress.IPv4Address(item))!=item:raise ValueError()
        except (ValueError,ClamShieldError):raise ClamShieldError('Invalid URL-IP DNS answer') from None
    elif value['values'] or value['truncated'] or value['state'] not in ('failed','not-listed') or (
            value['reason'] not in URI_FAILURES if value['state']=='failed' else value['reason'] is not None):
        raise ClamShieldError('Invalid URL-IP DNS failure')


def validate_result(value):
    if not isinstance(value,dict) or 'plan' not in value or not isinstance(value.get('observations'),list):raise ClamShieldError('Invalid frozen URL-IP result')
    plan=UriRules(value['plan']);recorded=iter(value['observations'])
    def lookup(kind,subject):
        try:row=next(recorded)
        except StopIteration:raise ClamShieldError('Missing frozen URL-IP DNS evidence') from None
        validate_observation(row,kind,subject);return row
    try:
        expected=plan._run(value['revision'],value['hosts'],value['hosts_complete'],value['score_set'],value['enabled'],lookup,required=value.get('required'))
        if next(recorded,None) is not None or len(encoded(value))>262144 or encoded(value)!=encoded(expected):
            raise ClamShieldError('Frozen URL-IP result contradicts its inputs')
    except (KeyError,ValueError,TypeError,RecursionError):raise ClamShieldError('Invalid frozen URL-IP result data') from None
    return deepcopy(expected)
