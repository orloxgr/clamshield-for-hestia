"""Explicit, revision-bound adoption of unique installed provider credentials.

Only documented one-label query keys are recognized. Review stores opaque tokens
and private source fingerprints, never copies of the keys or public key hashes.
Conflicting installed keys require manual entry; no candidate is guessed.
"""
import hashlib
import hmac
import json
import re
import secrets
import time

from .errors import ClamShieldError,Conflict
from .rbl_catalog import ALIASES,CATALOG
from .rbl_inventory import capture,origins,_validate,exim_lists
from .rbl_policy import KEY_PROVIDERS
from .rbl_settings import RblSettings,public,validate_record

FILENAME='rbl-key-review.json'
LIFETIME=600


def extract(zone):
    if not isinstance(zone,str) or len(zone)>253:return None
    zone=zone.lower().removesuffix('.')
    for identifier,row in CATALOG.items():
        if not row.keyed:continue
        for base in ALIASES[identifier]:
            if not base.endswith(('.dq.spamhaus.net','.spamrats.com')):continue
            match=re.fullmatch(r'([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.'+re.escape(base),zone)
            if match:return row.provider,match[1],identifier
    return None


def discover(raw):
    """Private keys mapped to safe source labels; no DNS or activation."""
    result={provider:{} for provider in sorted(KEY_PROVIDERS)}
    def add(zone,source):
        found=extract(zone)
        if found:
            provider,key,identifier=found
            by_source=result[provider].setdefault(key,{})
            by_source.setdefault(source,set()).add(identifier)
    for scope in ('native','owned'):
        # Validate the parsed shape even if no rule has a supported predicate.
        for _row,zone,*_ in origins(_validate(raw[scope])):add(zone,scope)
    exim_lists(raw['exim'])
    for entry in re.split(r'[:\r\n]',raw['exim']):
        match=re.fullmatch(r'([A-Za-z0-9.-]+)(?:(!=|=)([0-9.,]+))?',entry.strip())
        if match:add(match[1],'exim')
    if any(len(keys)>32 for keys in result.values()):raise ClamShieldError('Too many installed provider keys to review')
    return result


def stamp(raw):
    # Private only: bind the actual parser result as well as file identities.
    # A parser/package change must not substitute another key under an old token.
    return hashlib.sha256(json.dumps(raw,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


class KeyMigration:
    def __init__(self,settings):self.settings=settings;self.store=RblSettings(settings)

    def inspect(self,context,*,revision,authorize):
        authorize(context)
        self.store.snapshot(expected_revision=revision)
        raw=capture(self.settings,deadline=time.monotonic()+35);found=discover(raw)
        authorize(context)
        with self.store.locked() as directory:
            record=self.store._read(directory)
            if record is None or public(record)['revision']!=revision:raise Conflict('RBL draft changed during key inspection')
            choices={provider:secrets.token_hex(16) for provider,keys in found.items() if len(keys)==1}
            reviewed=dict(schema=1,actor=context['actor'],identity=context['identity'],revision=revision,
                source_sha256=stamp(raw),created=time.time(),choices=choices)
            self.store._write_json(directory,FILENAME,reviewed)
            result=[]
            for provider,keys in found.items():
                sources={scope:set() for scope in ('native','owned','exim')}
                for by_source in keys.values():
                    for scope,identifiers in by_source.items():sources[scope].update(identifiers)
                same=len(keys)==1 and record['keys'].get(provider,'').lower()==next(iter(keys))
                result.append(dict(provider=provider,count=len(keys),sources={scope:sorted(ids) for scope,ids in sources.items() if ids},
                    state='not-found' if not keys else 'conflict' if len(keys)>1 else 'already-saved' if same else 'available',
                    token=choices.get(provider),replaces=provider in record['keys'] and not same))
        return dict(providers=result,revision=revision,expires=reviewed['created']+LIFETIME,saved=False,applied=False)

    def adopt(self,context,*,provider,token,revision,replace,authorize):
        authorize(context)
        if (not isinstance(provider,str) or provider not in KEY_PROVIDERS or not isinstance(token,str) or
                not re.fullmatch(r'[a-f0-9]{32}',token) or type(replace) is not bool):
            raise ClamShieldError('Choose a reviewed installed provider key')
        # Check before expensive parsing and again before the single write.
        with self.store.locked() as directory:self.review(directory,context,provider,token,revision)
        raw=capture(self.settings,deadline=time.monotonic()+35);found=discover(raw)
        authorize(context)
        with self.store.locked() as directory:
            review,record=self.review(directory,context,provider,token,revision)
            if review['source_sha256']!=stamp(raw):raise Conflict('Installed key sources changed; inspect again before adoption')
            keys=found[provider]
            if len(keys)!=1:raise Conflict('Installed provider keys are missing or conflicting; enter the intended key manually')
            key=next(iter(keys));previous=record['keys'].get(provider)
            if previous is not None and previous.lower()==key:return dict(draft=public(record),saved=False,unchanged=True,applied=False)
            if previous is not None and not replace:raise Conflict('Explicit replacement of the saved provider key is required')
            updated=validate_record(dict(record,generation=secrets.token_hex(32),keys=dict(record['keys'],**{provider:key})))
            self.store._write(directory,updated)
            return dict(draft=public(updated),saved=True,unchanged=False,applied=False)

    def review(self,directory,context,provider,token,revision):
        value=self.store._read_json(directory,FILENAME);record=self.store._read(directory)
        if (not isinstance(value,dict) or set(value)!={'schema','actor','identity','revision','source_sha256','created','choices'} or
                type(value['schema']) is not int or value['schema']!=1 or not isinstance(value['choices'],dict) or
                set(value['choices'])-KEY_PROVIDERS or any(not isinstance(item,str) or not re.fullmatch(r'[a-f0-9]{32}',item) for item in value['choices'].values()) or
                not isinstance(value['source_sha256'],str) or not re.fullmatch(r'[a-f0-9]{64}',value['source_sha256']) or
                type(value['created']) not in (int,float) or not 0<=time.time()-value['created']<=LIFETIME):
            raise Conflict('Inspect installed provider keys before adoption')
        if (value['actor']!=context['actor'] or value['identity']!=context['identity'] or
                record is None or public(record)['revision']!=revision or value['revision']!=revision or
                not hmac.compare_digest(value['choices'].get(provider,''),token)):
            raise Conflict('Provider key review no longer matches this administrator and draft')
        return value,record
