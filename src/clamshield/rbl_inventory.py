"""Read-only parsed migration inventory; never infer runtime/provider access.

Raw parser data may contain keyed endpoints. Only catalog identities, rule names,
weights and explicit review gaps leave summarize(). Unknown predicate forms stay
unmapped instead of silently acquiring a default weight.
"""
from collections import defaultdict
import ipaddress
import json
import math
from pathlib import Path
import re

from .errors import ClamShieldError, Conflict, EngineError
from .rbl_catalog import ALIASES, CATALOG, DBL, IADB, RATS, ZEN, decode
from .rbl_policy import CATEGORIES, draft
from .rbl_sa import checked

def identify(zone):
    if not isinstance(zone,str) or len(zone)>253:return None
    zone=zone.lower().removesuffix('.')
    for identifier,zones in ALIASES.items():
        if zone in zones:return identifier
        # Match exactly one credential label, never arbitrary nested hostnames.
        if CATALOG[identifier].keyed and any(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.'+re.escape(base),zone)
                for base in zones if base.endswith(('.dq.spamhaus.net','.spamrats.com'))):
            return identifier
    return None


def _codes():
    result={identifier:defaultdict(list) for identifier in CATALOG}
    for identifier,(code,category) in RATS.items():result[identifier][category].append('127.0.0.'+str(code))
    for identifier,table,prefix in (('spamhaus-zen',ZEN,'127.0.0.'),('spamhaus-dbl',DBL,'127.0.1.')):
        for code,category in table.items():result[identifier][category].append(prefix+str(code))
    for level,category in enumerate(('none','low','medium','high')):
        result['dnswl'][category]=[f'127.0.{kind}.{level}' for kind in range(256)
            if decode('dnswl',[f'127.0.{kind}.{level}'])['state']=='listed']
    for identifier in ('psbl','spamcop'):result[identifier]['spam'].append('127.0.0.2')
    for code,category in {2:'zero-hour',10:'l5',11:'l4',12:'l3'}.items():
        result['mailspike-bl'][category].append('127.0.0.'+str(code))
    for code,category in {17:'h2',18:'h3',19:'h4',20:'h5'}.items():
        result['mailspike-wl'][category].append('127.0.0.'+str(code))
    for code,category in IADB.items():result['iadb'][category].append(code)
    return result


CODES=_codes()


def _scope(identifier,zone,predicate):
    """Component aliases cannot acquire categories outside their dataset."""
    if identifier!='spamhaus-zen':return predicate
    from .native_dnsbl_context import IP_CODES
    zone=zone.lower().removesuffix('.')
    component=zone.split('.')[0] if zone.endswith('.spamhaus.org') else zone.split('.')[-4]
    if component not in IP_CODES:return None
    codes={'127.0.0.'+str(number) for number in IP_CODES[component]}
    return lambda code:code in codes and predicate(code)


def _predicate(value, *, uri=False):
    """Only bounded reviewed predicate shapes; never eval installed regex code."""
    if value is None:return lambda code:True
    if type(value) not in (str,int) or len(str(value))>128:return None
    value=str(value)
    if re.fullmatch(r'[0-9]+(?:[/-][0-9]+)?',value):
        # URIDNSBL canonicalizes numeric ranges/masks; DNSEval uses mask only.
        parts=re.split('([/-])',value);numbers=[int(part) for part in parts[::2]]
        if any(number>0xffffffff for number in numbers) or (len(parts)>1 and not uri):return None
        def numeric(code):
            number=int(ipaddress.IPv4Address(code))
            if len(parts)==1:return bool(number & numbers[0])
            if parts[1]=='-':return numbers[0]<=number<=numbers[1]
            return number & numbers[1] == numbers[0] & numbers[1]
        return numeric
    try:address=str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError:pass
    else:return lambda code:code==address
    # Only four explicit octet expressions. No groups, alternation, arbitrary
    # quantifiers, code assertions or unanchored substring matching are accepted.
    if uri or not value.startswith('^') or not value.endswith('$'):return None
    octets=value[1:-1].replace(r'\.','.').split('.')
    if len(octets)!=4:return None
    allowed=r'(?:[0-9]|\[[0-9-]{1,12}\]|\\d){1,3}(?:\+|\{1,3\})?'
    if any(not re.fullmatch(allowed,part) for part in octets):return None
    try:patterns=[re.compile(part) for part in octets]
    except re.error:return None
    return lambda code:all(pattern.fullmatch(part) for pattern,part in zip(patterns,code.split('.')))


def _validate(catalog):
    if (not isinstance(catalog,dict) or set(catalog)!={'schema','version','skip_rbl_checks',
            'skip_uribl_checks','dns_query_blocked','rules'} or catalog['schema']!=1 or
            type(catalog['schema']) is not int or not isinstance(catalog['version'],str) or
            not re.fullmatch(r'[A-Za-z0-9._-]{1,32}',catalog['version']) or
            any(type(catalog[key]) is not int or catalog[key] not in (0,1)
                for key in ('skip_rbl_checks','skip_uribl_checks')) or
            not isinstance(catalog['rules'],list) or len(catalog['rules'])>12000):
        raise ClamShieldError('Invalid parsed RBL inventory')
    checked(catalog['dns_query_blocked'])
    names=set();edges=0
    for row in catalog['rules']:
        if (not isinstance(row,dict) or set(row) not in ({'name','scores','flags','rbl','uri','dependencies'},
                {'name','scores','flags','rbl','uri','dependencies','meta'}) or
                not isinstance(row['name'],str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}',row['name']) or
                row['name'] in names or not isinstance(row['scores'],list) or len(row['scores'])!=4 or
                any(value is not None and (type(value) not in (int,float) or not math.isfinite(value) or abs(value)>1e6)
                    for value in row['scores']) or not isinstance(row['flags'],str) or len(row['flags'])>1024 or
                not isinstance(row['dependencies'],list) or len(row['dependencies'])>1024 or
                any(not isinstance(name,str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}',name)
                    for name in row['dependencies'])):
            raise ClamShieldError('Invalid installed RBL rule')
        if row.get('meta') is not None and (not isinstance(row['meta'],str) or len(row['meta'])>4096):
            raise ClamShieldError('Invalid installed RBL meta expression')
        names.add(row['name'])
        edges+=len(row['dependencies'])
        if edges>120000:raise ClamShieldError('Installed RBL dependency limit exceeded')
        if row['rbl'] is not None and (not isinstance(row['rbl'],list) or len(row['rbl'])!=2 or
                not isinstance(row['rbl'][0],str) or len(row['rbl'][0])>128 or
                not isinstance(row['rbl'][1],list) or len(row['rbl'][1])>8 or
                any(type(arg) not in (str,int) or len(str(arg))>1024 for arg in row['rbl'][1])):
            raise ClamShieldError('Invalid installed RBL condition')
        if row['uri'] is not None and (not isinstance(row['uri'],dict) or len(row['uri'])>16 or
                any(not isinstance(key,str) or len(key)>64 or type(arg) not in (str,int) or len(str(arg))>1024
                    for key,arg in row['uri'].items())):
            raise ClamShieldError('Invalid installed URI condition')
    return catalog


def _denied(zone,restrictions):
    zone=zone.lower().removesuffix('.')
    matches=[(len(part),flag) for part,flag in restrictions.items()
             if part=='*' or zone==part or zone.endswith('.'+part)]
    return bool(matches and max(matches)[1])


def migration_kind(row,zone):
    # Apache's standard SpamCop TXT rule identifies the provider's textual
    # listing notice. The reviewed connector uses SpamCop's documented A
    # classification instead. This is an explicit migration, not regex replay.
    return 'spamcop-txt-to-a' if (identify(zone)=='spamcop' and row['rbl'] and
        row['rbl'][0]=='check_rbl_txt' and len(row['rbl'][1])==3 and row['rbl'][1][2]=='(?i:spamcop)') else None


def subject_kind(row,is_uri):
    if is_uri:
        if row['uri'].get('is_rhsbl')==1:return 'uri-domain'
        if row['uri'].get('is_rhsbl')==0:
            flags=set(row['flags'].split())
            return 'uri-host-and-nameserver-ip' if {'a','ns'}<=flags else 'uri-host-ip' if 'a' in flags else 'uri-nameserver-ip'
        return 'unsupported-uri'
    return 'relay-ip' if row['rbl'] and row['rbl'][0] in ('check_rbl','check_rbl_sub','check_rbl_txt') else 'other-envelope'


def origins(catalog):
    """Private parsed predicates; endpoint-bearing rows never leave root."""
    sets=defaultdict(set)
    for row in catalog['rules']:
        if row['rbl']:
            function,args=row['rbl']
            if function!='check_rbl_sub' and len(args)>=2:sets[str(args[0])].add(str(args[1]))
    for row in catalog['rules']:
        candidates=[]
        if row['rbl']:
            function,args=row['rbl']
            if function=='check_rbl_sub' and len(args)==2:
                candidates=[(zone,args[1],False,len(sets[str(args[0])])==1) for zone in sets[str(args[0])]]
            elif len(args)>=2:
                migrated=migration_kind(row,str(args[1])) is not None
                candidates=[(str(args[1]),'127.0.0.2' if migrated else args[2] if len(args)==3 else None,False,
                             migrated or function=='check_rbl' and len(args) in (2,3))]
        if row['uri']:
            uri=row['uri'];candidates.append((uri.get('zone'),uri.get('subtest'),True,
                uri.get('type')=='A' and uri.get('is_rhsbl')==1 and 'domains_only' in row['flags'].split()))
        for zone,condition,is_uri,supported in candidates:
            yield row,zone,condition,is_uri,supported


def meta_inventory(catalog):
    """Classify pure provider wrappers and mixed content metas without eval."""
    from .rbl_meta import Expression
    catalog=_validate(catalog);bindings=defaultdict(list);invalid=set();expressions={}
    for row,zone,condition,is_uri,supported in origins(catalog):
        identifier=identify(zone)
        if identifier is None:
            invalid.add(row['name']);continue
        supported &= (CATALOG[identifier].group=='domain-blocklist')==is_uri
        predicate=_predicate(condition,uri=is_uri) if supported else None
        if predicate is not None:predicate=_scope(identifier,zone,predicate)
        if predicate is None:invalid.add(row['name']);continue
        bindings[row['name']].append((identifier,predicate))
    leaves={name:entries[0] for name,entries in bindings.items() if len(entries)==1 and name not in invalid}
    for row in catalog['rules']:
        if row.get('meta') is None:continue
        try:
            expression=Expression(row['meta'])
            if expression.names!=set(row['dependencies']) or 'multiple' in row['flags'].split():continue
            expressions[row['name']]=expression
        except ClamShieldError:continue
    pure={};pending=dict(expressions)
    while pending:
        progressed=False
        for name,expression in list(pending.items()):
            if not expression.names or not all(dependency in leaves or dependency in pure for dependency in expression.names):continue
            identifiers={leaves[dependency][0] if dependency in leaves else pure[dependency] for dependency in expression.names}
            if len(identifiers)!=1:continue
            # Absence-based policies are not positive listing/category wrappers.
            # They remain separate metas; errors must not turn !LIST into a hit.
            if expression.truth(dict.fromkeys(expression.names,0)) is not False:continue
            pure[name]=identifiers.pop();del pending[name];progressed=True
        if not progressed:break
    return leaves,expressions,pure


def summarize(catalog):
    """Safe preview of parsed configuration, not a running-daemon assertion."""
    catalog=_validate(catalog);restrictions=checked(catalog['dns_query_blocked'])
    rows={identifier:[] for identifier in CATALOG};unmapped=set();managed=set()
    samples={identifier:{category:[] for category in CATEGORIES[identifier]} for identifier in CATALOG}
    folded={identifier:{category:[] for category in CATEGORIES[identifier]} for identifier in CATALOG}
    for row,zone,condition,is_uri,supported in origins(catalog):
        identifier=identify(zone)
        if identifier is None:unmapped.add(row['name']);continue
        managed.add(row['name'])
        supported &= (CATALOG[identifier].group=='domain-blocklist') == is_uri
        predicate=_predicate(condition,uri=is_uri) if supported else None
        if predicate is not None:predicate=_scope(identifier,zone,predicate)
        enabled=not (catalog['skip_uribl_checks'] if is_uri else catalog['skip_rbl_checks']) and not _denied(zone,restrictions)
        entry=dict(name=row['name'],scores=list(row['scores']),dns_allowed=enabled,
                   mapped=predicate is not None,reason=None if predicate else 'unsupported-condition',
                   subject=subject_kind(row,is_uri),migration=migration_kind(row,zone))
        rows[identifier].append(entry)
        if predicate is None:continue
        for category,codes in CODES[identifier].items():
            hits=[bool(predicate(code)) for code in codes]
            if any(hits):samples[identifier][category].append((row,all(hits)))
    leaves,expressions,pure=meta_inventory(catalog)
    by_name={row['name']:row for row in catalog['rules']}
    for name,identifier in pure.items():
        row=by_name[name]
        if name.startswith('__'):continue
        for category,codes in CODES[identifier].items():
            hits=[]
            for code in codes:
                values={leaf:int(provider==identifier and predicate(code)) for leaf,(provider,predicate) in leaves.items()}
                for meta,provider in pure.items():values[meta]=int(bool(expressions[meta].truth(values)))
                hits.append(bool(values[name]))
            if any(hits):folded[identifier][category].append((row,all(hits)))
    # Follow transitive meta dependencies. Suppressing a lookup can also change
    # compound/negated rules; make that visible for explicit migration review.
    reverse=defaultdict(set)
    for row in catalog['rules']:
        for name in row['dependencies']:reverse[name].add(row['name'])
    dependent=set();pending=list(managed)
    while pending:
        for name in reverse[pending.pop()]-dependent:
            dependent.add(name);pending.append(name)
    lists={}
    for identifier,entries in rows.items():
        weights={};missing=[];ambiguous=[]
        for category,candidates in samples[identifier].items():
            # SA's __ rules are meta inputs, not direct score contributions.
            # They may have a small synthetic score solely to run the query.
            public=[(row,whole) for row,whole in candidates if not row['name'].startswith('__')]
            charged=[(row,whole) for row,whole in public if any(value not in (None,0) for value in row['scores'])]
            if not charged:charged=[(row,whole) for row,whole in public if whole and all(value==0 for value in row['scores'])][:1]
            wrapped=[(row,whole) for row,whole in folded[identifier][category] if any(value not in (None,0) for value in row['scores'])]
            if not charged and not wrapped:missing.append(category);continue
            combined=charged+wrapped
            if (len(charged)>1 or any(not whole for _row,whole in combined) or any(value is None or abs(value)>100 or
                    (value>0 if CATALOG[identifier].group=='ip-reputation' else value<0)
                    for row,_whole in combined for value in row['scores'])):
                ambiguous.append(category);continue
            choose=min if CATALOG[identifier].group=='ip-reputation' else max
            weights[category]=[choose(row['scores'][index] for row,_whole in combined) for index in range(4)]
        lists[identifier]=dict(rules=entries,category_scores=weights,missing=sorted(missing),
            ambiguous=sorted(ambiguous),review_required=bool(missing or ambiguous or any(not row['mapped'] for row in entries)))
    # URI-only wrappers belong to the separate URL-IP maximum, never to the
    # connecting IP's installed ZEN category weights. Unsupported predicates
    # remain previewable for migration review rather than breaking inventory.
    uri_pure=set()
    try:
        from .rbl_uri_rules import UriRules
        uri_names=set(UriRules.from_catalog(catalog).plan['rules'])
    except ClamShieldError:uri_names=set()
    remaining=set(expressions)
    while remaining:
        ready={name for name in remaining if expressions[name].names and
            expressions[name].names<=uri_names|uri_pure and expressions[name].truth(dict.fromkeys(expressions[name].names,0)) is False}
        if not ready:break
        uri_pure.update(ready);remaining.difference_update(ready)
    metas={name:dict(expression=expressions[name].text if name in expressions else None,
            dependencies=by_name[name]['dependencies'],scores=by_name[name]['scores'],
            kind='category-signal' if name in pure else 'uri-signal' if name in uri_pure else 'mixed' if name in expressions else 'unsupported',
            provider=pure.get(name)) for name in sorted(dependent)}
    return dict(schema=1,source='parsed-configuration',version=catalog['version'],lists=lists,meta_rules=metas,
                dependent_rules=sorted(dependent),unmanaged_dns_rules=sorted(unmapped),
                skip_rbl_checks=bool(catalog['skip_rbl_checks']),skip_uribl_checks=bool(catalog['skip_uribl_checks']))


def proposal(owned, *, fresh):
    """Use owned network/no-Bayes score set; retain other sets in the preview.

    Missing/ambiguous weights remain unselected and require review. Existing
    settings are not rewritten by this constructor or collector.
    """
    scores={identifier:{category:values[1] for category,values in row['category_scores'].items()}
            for identifier,row in owned['lists'].items()}
    return draft(scores,fresh=fresh)


def exim_lists(text):
    """Safe native list preview; never publish keyed names or expansion text."""
    if not isinstance(text,str) or len(text.encode())>65536:
        raise ClamShieldError('Invalid native DNSBL list inventory')
    entries=[entry.strip() for entry in re.split(r'[:\r\n]',text) if entry.strip()]
    if len(entries)>128:raise ClamShieldError('Native DNSBL list limit exceeded')
    result=[];zones=[]
    for index,entry in enumerate(entries):
        match=re.fullmatch(r'([A-Za-z0-9.-]+)(?:(!=|=)([0-9.,]+))?',entry)
        identifier=identify(re.split(r'[!=]',entry,maxsplit=1)[0])
        supported=bool(match)
        if match and match[3]:
            if len(match[3].split(','))>512:supported=False
            try:
                for code in match[3].split(','):ipaddress.IPv4Address(code)
            except ipaddress.AddressValueError:supported=False
        if identifier and CATALOG[identifier].group=='domain-blocklist':supported=False
        delegate=bool(identifier and supported)
        if delegate:zones.append(match[1].lower().removesuffix('.'))
        result.append(dict(position=index+1,id=identifier,can_delegate=delegate,
            filtered=bool(match and match[2]),review_required=bool(
                identifier and not supported or not match and entry!='+include_unknown'),
            condition=dict(operator=match[2],codes=sorted(set(match[3].split(','))))
                if delegate and match[2] else None,
            categories=sorted(category for category,codes in CODES[identifier].items()
                if any(_scope(identifier,match[1],lambda _code:True)(code) for code in codes)) if delegate else None))
    return dict(source='native-list-file',entries=result,review_required=any(row['review_required'] for row in result)),tuple(sorted(set(zones)))


def inspect(mode, *, path=None,deadline=None):
    """Unprivileged installed parser. Endpoint-bearing output stays private."""
    import os
    from .mail_adapter import trusted,bounded
    if os.geteuid()!=0:raise EngineError('RBL inventory requires the root bridge')
    if mode not in ('native','owned') or (mode=='native') != (path is None):
        raise ClamShieldError('Invalid RBL inventory scope')
    helper=Path(__file__).resolve().parents[2]/'tools/rbl-inventory.pl';info=trusted(helper)
    # Root installers may run from a private checkout. Pass the bounded trusted
    # program through stdin after demotion instead of making its ancestors
    # traversable by the scanner account or running the parser as root.
    if info.st_size>65536:raise EngineError('RBL inventory helper exceeds its limit')
    fields=('st_dev','st_ino','st_uid','st_gid','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
    expected=tuple(getattr(info,name) for name in fields)
    fd=os.open(helper,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        if tuple(getattr(os.fstat(fd),name) for name in fields)!=expected:raise EngineError('RBL inventory helper changed')
        with os.fdopen(fd,'rb',closefd=False) as stream:source=stream.read(65537)
        if len(source)!=info.st_size or tuple(getattr(os.fstat(fd),name) for name in fields)!=expected:
            raise EngineError('RBL inventory helper changed')
    finally:os.close(fd)
    if tuple(getattr(trusted(helper),name) for name in fields)!=expected:raise EngineError('RBL inventory helper changed')
    arguments=[mode]
    if path is not None:
        path=Path(path)
        if not path.is_absolute() or not re.fullmatch(r'/[A-Za-z0-9_./-]+',str(path)):
            raise EngineError('Invalid owned RBL configuration path')
        trusted(path);arguments.append(str(path))
    from .mail_scanners import _remaining
    result=bounded(['/usr/bin/setpriv','--reuid=debian-spamd','--regid=debian-spamd',
        '--init-groups','--no-new-privs','/usr/bin/perl','-',*arguments],data=source,
        timeout=min(40,_remaining(deadline)) if deadline is not None else 40)
    if len(result.stdout)>4*1024**2:raise EngineError('Parsed RBL inventory exceeds its limit')
    try:return _validate(json.loads(result.stdout))
    except (ValueError,TypeError,RecursionError):raise EngineError('Invalid parsed RBL inventory') from None


def capture(settings,*,deadline=None):
    """Root-private parsed sources; may contain credentials, never publish."""
    from .native_spam_safety import NativeSpamSafety
    from .spamassassin import SpamAssassinControls
    native=NativeSpamSafety(settings);controls=SpamAssassinControls(settings)
    owned_path=controls.base/'active.cf';exim_path=Path('/etc/exim4/dnsbl.conf')
    before=(native.configuration_stamp(),controls.runtime_stamp(),native.snapshot(owned_path),native.snapshot(exim_path))
    native_catalog=inspect('native',**({'deadline':deadline} if deadline is not None else {}))
    owned_catalog=inspect('owned',path=owned_path,**({'deadline':deadline} if deadline is not None else {}))
    text=''
    if before[-1]:
        import os
        fd=os.open(exim_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            info=os.fstat(fd)
            expected=before[-1]['fingerprint']
            if any(getattr(info,key)!=value for key,value in expected.items()):
                raise Conflict('Native DNSBL file changed during inventory')
            with os.fdopen(fd,'rb',closefd=False) as stream:raw=stream.read(65537)
            if len(raw)>65536:raise EngineError('Native DNSBL inventory exceeds its limit')
            try:text=raw.decode('utf-8')
            except UnicodeError:raise EngineError('Invalid native DNSBL list encoding') from None
        finally:os.close(fd)
    exim_lists(text)
    if before!=(native.configuration_stamp(),controls.runtime_stamp(),native.snapshot(owned_path),native.snapshot(exim_path)):
        raise Conflict('RBL configuration changed during inventory')
    return dict(native=native_catalog,owned=owned_catalog,exim=text,stamp=before)


def collect(settings,*,deadline=None):
    """No file/service changes. A stable source stamp is not runtime proof."""
    raw=capture(settings,deadline=deadline)
    return dict(native=summarize(raw['native']),owned=summarize(raw['owned']),exim=exim_lists(raw['exim'])[0])
