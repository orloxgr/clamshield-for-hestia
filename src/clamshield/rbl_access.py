"""Bounded explicit access tests using the mail resolver and private draft keys."""
from copy import deepcopy
import hashlib
import json
import math
import secrets
import time

from .errors import ClamShieldError,Conflict
from .rbl_catalog import CATALOG,decode,query_name,spec
from .rbl_dns import DnsError,Resolver
from .rbl_info import controls
from .rbl_settings import RblSettings,public
from .rbl_resolvers import DirectedResolver,candidates,preference

FILE='rbl-access.json'
COOLDOWN=60
VALID_FOR=86400
STATES={'testing','passed','failed'}
REASONS={'controls-passed','positive-control-failed','negative-control-failed','dns-unavailable','configuration-required'}
DNS_REASONS={'deadline','dns-unavailable','invalid-query','invalid-reply','invalid-resolver','resolver-unavailable',
    'no-data','query-budget','timeout','truncated','provider-access-error','unexpected-reply',
    'formerr','servfail','notimp','refused','dns-error'}


def resolver_stamp(resolver):
    return hashlib.sha256(json.dumps(resolver.servers,separators=(',',':')).encode()).hexdigest()


def checked(value):
    if value is None:return dict(owner='clamshield',schema=1,lists={})
    if (not isinstance(value,dict) or set(value)!={'owner','schema','lists'} or value['owner']!='clamshield' or
            type(value['schema']) is not int or value['schema']!=1 or not isinstance(value['lists'],dict) or set(value['lists'])-set(CATALOG)):
        raise ClamShieldError('Invalid RBL access record')
    for identifier,item in value['lists'].items():
        if (not isinstance(item,dict) or set(item)-{'selected','attempts'}!={'token','revision','started','finished','state','reason','resolver','queries','positive','negative','acknowledged','observations'} or
                any(not isinstance(item[key],str) or len(item[key])!=64 or any(c not in '0123456789abcdef' for c in item[key]) for key in ('token','revision')) or
                not isinstance(item['state'],str) or item['state'] not in STATES or
                item['reason'] is not None and (not isinstance(item['reason'],str) or item['reason'] not in REASONS) or item['acknowledged'] is not True or
                any(type(item[key]) not in (int,float) or not math.isfinite(item[key]) or item[key]<0 for key in ('started','finished')) or
                type(item['queries']) is not int or not 0<=item['queries']<=80 or
                any(item[key] is not None and type(item[key]) is not bool for key in ('positive','negative')) or
                item['resolver'] is not None and (not isinstance(item['resolver'],str) or len(item['resolver'])!=64 or any(c not in '0123456789abcdef' for c in item['resolver']))):
            raise ClamShieldError('Invalid RBL access result')
        if 'selected' in item and item['selected'] is not None:
            from .rbl_resolvers import address
            if item['selected']!='system':address(item['selected'])
        if 'attempts' in item:
            if not isinstance(item['attempts'],list) or len(item['attempts'])>10:raise ClamShieldError('Invalid DNS test attempts')
            for attempt in item['attempts']:
                if not isinstance(attempt,dict) or set(attempt)!={'selected','state','reason'} or attempt['state'] not in ('passed','failed') or attempt['reason'] not in REASONS:
                    raise ClamShieldError('Invalid DNS test attempt')
                from .rbl_resolvers import address
                if attempt['selected']!='system':address(attempt['selected'])
        expected={'positive','negative'}|({'positive-v6','negative-v6'} if CATALOG[identifier].ipv6 else set())
        if not isinstance(item['observations'],dict) or set(item['observations'])-expected:
            raise ClamShieldError('Invalid RBL access observations')
        if item['state']=='passed' and (set(item['observations'])!=expected or item['positive'] is not True or item['negative'] is not True):
            raise ClamShieldError('Incomplete RBL controls cannot pass')
        for observed in item['observations'].values():
            if (not isinstance(observed,dict) or set(observed)!={'state','codes','reason'} or
                    observed['state'] not in ('listed','not-listed','blocked','invalid','failed') or
                    observed['reason'] is not None and (not isinstance(observed['reason'],str) or observed['reason'] not in DNS_REASONS) or
                    not isinstance(observed['codes'],list) or len(observed['codes'])>128):
                raise ClamShieldError('Invalid RBL access observation')
            import ipaddress
            try:
                if any(not isinstance(code,str) or str(ipaddress.IPv4Address(code))!=code for code in observed['codes']):raise ValueError()
            except ValueError:raise ClamShieldError('Invalid RBL access reply codes') from None
    return value


class RblAccess:
    def __init__(self,settings):self.store=RblSettings(settings)

    def status(self,revision):
        with self.store.locked() as directory:value=checked(self.store._read_json(directory,FILE))
        now=time.time()
        return {identifier:{key:item[key] for key in ('revision','started','finished','state','reason','queries','positive','negative','acknowledged','observations','selected','attempts') if key in item}|
            dict(current=item['revision']==revision,expires_at=item['finished']+VALID_FOR,
                 fresh=item['state']=='passed' and 0<=now-item['finished']<=VALID_FOR,
                 next_allowed=item['started']+COOLDOWN)
            for identifier,item in value['lists'].items()}

    def test(self,identifier,*,expected_revision,acknowledged):
        row=spec(identifier)
        if acknowledged is not True:raise ClamShieldError('Confirm provider eligibility and authorization before testing access')
        with self.store.locked() as directory:
            record=self.store._read(directory)
            if record is None or public(record)['revision']!=expected_revision:raise Conflict('RBL draft changed. Save and reload before testing access.')
            key=record['keys'].get(row.provider)
            if row.keyed and key is None:raise ClamShieldError('Save the authorized provider key before testing access')
            value=checked(self.store._read_json(directory,FILE));prior=value['lists'].get(identifier);now=time.time()
            if prior is not None and prior['revision']==expected_revision and now<prior['started']+COOLDOWN:
                raise Conflict('Wait one minute before repeating the same connection test')
            item=dict(token=secrets.token_hex(32),revision=expected_revision,started=now,finished=0,state='testing',reason=None,
                resolver=None,queries=0,positive=None,negative=None,acknowledged=True,observations={})
            value['lists'][identifier]=item;self.store._write_json(directory,FILE,value)
        result=self._probe(record,identifier,item)
        with self.store.locked() as directory:
            current=self.store._read(directory)
            if current!=record:raise Conflict('RBL settings changed during DNS selection; save again')
            value=checked(self.store._read_json(directory,FILE))
            if value['lists'].get(identifier,{}).get('token')!=item['token']:raise Conflict('Access test was superseded; reload its status')
            if result['state']=='passed':
                current.setdefault('routes',{})[identifier]=result['selected'];self.store._write(directory,current)
            value['lists'][identifier]=result;self.store._write_json(directory,FILE,checked(value))
        return self.status(expected_revision)[identifier]


    def probe(self,identifier,*,expected_revision,acknowledged,dns,credentials=None):
        """Test the shown form values without changing saved/applied settings."""
        from .rbl_resolvers import preferences
        from .rbl_policy import validate_keys
        row=spec(identifier)
        if acknowledged is not True:raise ClamShieldError('Confirm provider authorization before testing access')
        incoming=preferences(dns)
        if set(incoming)!={identifier}:raise ClamShieldError('Test only the selected list DNS settings')
        if credentials is None:credentials={}
        if not isinstance(credentials,dict) or set(credentials)-{row.provider}:raise ClamShieldError('Test only the selected provider key')
        with self.store.locked() as directory:original=self.store._read(directory)
        if original is None or public(original)['revision']!=expected_revision:raise Conflict('RBL draft changed. Reload before testing access.')
        record=deepcopy(original)
        if preference(record,identifier)!=incoming[identifier]:record.get('routes',{}).pop(identifier,None)
        record.setdefault('dns',{})[identifier]=incoming[identifier]
        if row.provider in credentials:
            value=credentials[row.provider]
            if value is None:record['keys'].pop(row.provider,None)
            elif value!='':record['keys'][row.provider]=value
        validate_keys(record['keys'],record['policy'])
        if row.keyed and not record['keys'].get(row.provider):raise ClamShieldError('Enter the authorized provider key before testing access')
        item=dict(token=secrets.token_hex(32),revision=expected_revision,started=time.time(),finished=0,state='testing',reason=None,
            resolver=None,queries=0,positive=None,negative=None,acknowledged=True,observations={})
        result=self._probe(record,identifier,item)
        checked(dict(owner='clamshield',schema=1,lists={identifier:result}))
        return {key:value for key,value in result.items() if key not in ('token','resolver')}|dict(preview=True,current=False)

    def _probe(self,record,identifier,item):
        row=spec(identifier);key=record['keys'].get(row.provider)
        pref=preference(record,identifier);selected=record.get('routes',{}).get(identifier,'system')
        choices=[pref['address']] if pref['mode']=='manual' else [selected]+(['system'] if selected!='system' else [])
        result=dict(item);attempts=[];total=0;discovered=False;deadline=float('inf');system=None;winner=None;selected_route=None
        while choices:
            choice=choices.pop(0);result=dict(item,observations={});resolver=None
            try:
                resolver=Resolver.system(maximum_queries=8) if choice=='system' else DirectedResolver(choice,maximum_queries=8)
                if choice=='system':system=resolver
                result['resolver']=resolver_stamp(resolver)
                positive,negative,_source,exact=controls(identifier)
                probes=[('positive',positive),('negative',negative)]
                if row.ipv6:probes.extend([('positive-v6','::ffff:127.0.0.2'),('negative-v6','::ffff:127.0.0.1')])
                for field,subject in probes:
                    answer=resolver.lookup(query_name(identifier,subject,key),deadline=deadline)
                    decoded=decode(identifier,answer.addresses) if answer.state=='answered' else None
                    group=field.split('-')[0]
                    # Synthetic controls can contain test-only records. Accept only
                    # the complete fixed profile, only for the positive control.
                    # Actual mail continues through the ordinary strict decoder.
                    if group=='positive' and exact is not None and answer.state=='answered' and set(answer.addresses)==set(exact):
                        decoded=dict(state='listed',codes=sorted(set(answer.addresses)),reason=None)
                    result['observations'][field]=dict(state=decoded['state'] if decoded else answer.state,
                        codes=decoded['codes'] if decoded else [],reason=decoded['reason'] if decoded else answer.reason)
                    passed=bool(decoded and decoded['state']=='listed' and (exact is None or set(decoded['codes'])==set(exact))) if group=='positive' else answer.state=='not-listed'
                    result[group]=result[group] is not False and passed
                result['state']='passed' if result['positive'] and result['negative'] else 'failed'
                result['reason']='controls-passed' if result['state']=='passed' else 'dns-unavailable' if any(
                    observed['state']=='failed' for observed in result['observations'].values()) else 'positive-control-failed' if not result['positive'] else 'negative-control-failed'
            except (DnsError,OSError,ClamShieldError,ValueError):
                result.update(state='failed',reason='dns-unavailable')
            total+=resolver.sent_queries if resolver is not None else 0
            attempts.append(dict(selected=choice,state=result['state'],reason=result['reason']))
            if result['state']=='passed' and winner is None:
                winner=result;selected_route=choice
            if not choices and pref['mode']=='auto' and not discovered:
                discovered=True
                try:
                    choices=[value for value in candidates(system) if value not in {row['selected'] for row in attempts}]
                except (DnsError,OSError,ClamShieldError):pass
        result=winner or result
        result.update(queries=total,finished=time.time(),selected=selected_route,attempts=attempts)
        return result

    @staticmethod
    def resolver(record,identifier):
        selected=record.get('routes',{}).get(identifier,'system')
        return Resolver.system(maximum_queries=8) if selected=='system' else DirectedResolver(selected,maximum_queries=8)

    def current(self,identifier,revision):
        """Whether the current endpoint has an unexpired, resolver-bound proof."""
        with self.store.locked() as directory:
            record=self.store._read(directory)
            if record is None or public(record)['revision']!=revision:raise Conflict('RBL settings changed during connection testing')
            item=checked(self.store._read_json(directory,FILE))['lists'].get(identifier)
        try:stamp=resolver_stamp(self.resolver(record,identifier))
        except (DnsError,OSError,ValueError):return False
        return bool(item and item['revision']==revision and item['state']=='passed' and item['positive'] and item['negative'] and
            item['resolver']==stamp and 0<=time.time()-item['finished']<=VALID_FOR)

    def carry(self,previous,current):
        """Keep a fresh access proof only for the same key and resolver.

        Scores, ordering and other providers do not change this list's DNS
        endpoint. No failed/expired/interrupted control is promoted or retried.
        """
        if previous is None:return
        old,new=public(previous)['revision'],public(current)['revision'];now=time.time()
        with self.store.locked() as directory:
            if self.store._read(directory)!=current:raise Conflict('RBL settings changed during access validation')
            value=checked(self.store._read_json(directory,FILE));changed=False
            for identifier,item in value['lists'].items():
                provider=CATALOG[identifier].provider
                try:stamp=resolver_stamp(self.resolver(current,identifier))
                except (DnsError,OSError,ValueError):continue
                if (item['revision']==old and item['state']=='passed' and item['positive'] and item['negative'] and
                        item['resolver']==stamp and 0<=now-item['finished']<=VALID_FOR and
                        previous['keys'].get(provider)==current['keys'].get(provider) and preference(previous,identifier)==preference(current,identifier)):
                    item['revision']=new;changed=True
            if changed:self.store._write_json(directory,FILE,value)

    def require(self,record,*,resolver=None):
        """Activation gate; independent eligibility remains administrator-attested."""
        revision=public(record)['revision'];now=time.time()
        if not any(entry['enabled'] for entry in record['policy']['lists'].values()):return
        with self.store.locked() as directory:value=checked(self.store._read_json(directory,FILE))
        for identifier,entry in record['policy']['lists'].items():
            if not entry['enabled']:continue
            try:stamp=resolver_stamp(resolver or self.resolver(record,identifier))
            except (DnsError,OSError,ValueError):raise ClamShieldError('Selected RBL DNS resolver is unavailable') from None
            item=value['lists'].get(identifier)
            if (item is None or item['revision']!=revision or item['state']!='passed' or not item['positive'] or not item['negative'] or
                    item['resolver']!=stamp or not 0<=now-item['finished']<=VALID_FOR):
                raise ClamShieldError('Enabled RBL lists need current positive/negative access tests through the mail resolver')
