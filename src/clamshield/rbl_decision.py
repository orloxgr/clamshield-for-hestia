"""Immutable root snapshots and bounded per-message RBL decision evidence.

This is not a browser verdict API or an activation proof. The native transition
controller must verify both SpamAssassin paths/ACL ownership before invoking it.
The caller supplies authenticated bridge metadata and verified URI discovery.
"""
from copy import deepcopy
from dataclasses import dataclass, field
import ipaddress
import json
import math
import re

from .errors import AccessDenied, ClamShieldError
from .rbl_catalog import CATALOG, decode, domain
from .rbl_chain import evaluate
from .rbl_policy import GROUPS, validate, validate_keys


DOMAIN_LIMIT = 20
EVALUATION_ORDER = ('ip-blocklist', 'ip-reputation', 'domain-blocklist')
FAILURES = frozenset(('deadline', 'timeout', 'query-budget', 'resolver-unavailable',
    'invalid-resolver', 'invalid-reply', 'invalid-query', 'servfail', 'formerr',
    'notimp', 'refused', 'dns-error', 'no-data', 'dns-unavailable'))
INELIGIBLE = frozenset(('local-submission', 'authenticated-submission', 'non-public-peer'))


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _zero(group, reason):
    return dict(group=group, subject=None, matched=None, complete=True, score=0.0,
                observations=[], reason=reason)


def _total(checks):
    # An IP has one blocklist hit and at most one reputation credit. URI matches
    # do not multiply a provider's weight by the number of links in the email.
    scores = []
    for group in GROUPS:
        values = [row['score'] for row in checks if row['group'] == group]
        scores.append((min if group == 'ip-reputation' else max)([0.0] + values))
    return math.fsum(scores)


@dataclass(frozen=True)
class Snapshot:
    revision: str
    _policy: str = field(repr=False)
    _keys: str = field(repr=False)
    _routes: str = field(repr=False)

    def __init__(self, policy, keys, revision,*,routes=None):
        policy = validate(policy)
        keys = validate_keys(keys, policy)
        if not isinstance(revision, str) or not re.fullmatch(r'[a-f0-9]{64}', revision):
            raise ClamShieldError('Invalid RBL snapshot revision')
        object.__setattr__(self, 'revision', revision)
        object.__setattr__(self, '_policy', _json(policy))
        object.__setattr__(self, '_keys', _json(keys))
        from .rbl_resolvers import routes as validate_routes
        object.__setattr__(self, '_routes', _json(validate_routes(routes or {})))

    def check_discovered(self, request, discovery, *, producer_sha256, resolver, deadline):
        """Bind trusted scanner URI evidence to this message's frozen revision.

        The caller must still verify activation/process ownership. Unverified
        metadata cannot issue even an IP query using a partially delegated setup.
        """
        from .rbl_subjects import validate as validate_subjects
        if not isinstance(producer_sha256,str) or not re.fullmatch(r'[a-f0-9]{64}',producer_sha256):
            raise ClamShieldError('RBL discovery requires its verified producer identity')
        discovery = validate_subjects(discovery, revision=self.revision,
            producer_sha256=producer_sha256, require_delegation=True)
        # DBL supports full hostnames, including abused-legitimate subdomains.
        # The prior schema's trimmed domains remain readable for old evidence.
        hosts=discovery.get('hosts')
        domains=[row['host'] for row in hosts if row['domain'] is not None] if hosts is not None else discovery['domains']
        complete=discovery['hosts_complete'] if hosts is not None else discovery['complete']
        return self.check(request, domains=domains,
            domains_complete=complete, resolver=resolver, deadline=deadline)

    def check_views(self,request,discoveries,*,producer_sha256,resolver,deadline):
        """Preserve each engine's URI exclusions while sharing message evidence.

        A reused check keeps the original query evidence, not a fictional second
        packet. Cache identity is private to this immutable snapshot and call.
        """
        from .rbl_subjects import validate as validate_subjects
        if (not isinstance(discoveries,dict) or not discoveries or set(discoveries)-{'native','owned'} or
                not isinstance(producer_sha256,str) or not re.fullmatch(r'[a-f0-9]{64}',producer_sha256)):
            raise ClamShieldError('Invalid RBL engine discovery views')
        validated={scope:validate_subjects(value,revision=self.revision,producer_sha256=producer_sha256,require_delegation=True)
            for scope,value in discoveries.items()}
        cached={};result={}
        for scope in ('owned','native'):
            if scope not in validated:continue
            discovery=validated[scope];hosts=discovery.get('hosts')
            domains=[row['host'] for row in hosts if row['domain'] is not None] if hosts is not None else discovery['domains']
            complete=discovery['hosts_complete'] if hosts is not None else discovery['complete']
            result[scope]=self._check(request,domains=domains,domains_complete=complete,resolver=resolver,deadline=deadline,cached=cached)
        return result

    def check(self, request, *, domains, domains_complete, resolver, deadline):
        """Use actual connecting peer only; never parse Received/header identities.

        One immutable snapshot serves all recipients of this native transaction.
        Domain subjects must come from verified MIME/URI discovery, not an HTTP
        request or sender assertion. Invalid/truncated discovery is incomplete.
        """
        return self._check(request,domains=domains,domains_complete=domains_complete,resolver=resolver,deadline=deadline,cached={})

    def _check(self,request,*,domains,domains_complete,resolver,deadline,cached):
        if (getattr(request, 'native_rbl_revision', None) != self.revision or
                type(getattr(request, 'peer_pid', None)) is not int or request.peer_pid < 1 or
                type(getattr(request, 'peer_start', None)) is not int or request.peer_start < 1):
            raise AccessDenied('RBL snapshot requires its authenticated native revision')
        if (type(request.flags) is not int or request.flags & ~3 or
                not isinstance(request.authenticated_id, str) or not isinstance(request.remote_ip, str) or
                type(domains_complete) is not bool or type(deadline) not in (int, float) or
                (math.isnan(deadline) or deadline<=0)):
            raise ClamShieldError('Invalid RBL decision context')
        peer = None
        if not request.flags & 1 or request.flags & 2:
            peer_status = 'local-submission'
        elif request.authenticated_id:
            peer_status = 'authenticated-submission'
        else:
            try:
                address = ipaddress.ip_address(request.remote_ip)
            except ValueError:
                raise ClamShieldError('Invalid native RBL peer') from None
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                address = address.ipv4_mapped
            peer_status = 'external' if address.is_global else 'non-public-peer'
            if peer_status == 'external':
                peer = str(address)
        found = set()
        if domains is None:
            domains_complete = False
        elif not isinstance(domains, (list, tuple)) or len(domains) > 1024:
            raise ClamShieldError('Invalid RBL domain discovery')
        else:
            for value in domains:
                try:
                    found.add(domain(value))
                except ClamShieldError:
                    domains_complete = False
        if len(found) > DOMAIN_LIMIT:
            domains_complete = False
        subjects = sorted(found)[:DOMAIN_LIMIT]
        policy, keys = json.loads(self._policy), json.loads(self._keys)
        selected = {group: [identifier for identifier in order if policy['lists'][identifier]['enabled']]
                    for group, order in policy['order'].items()}
        weights = {identifier: policy['lists'][identifier]['scores']
                   for identifiers in selected.values() for identifier in identifiers}
        checks = []
        for group in EVALUATION_ORDER:
            identifiers = selected[group]
            if not identifiers:
                continue
            if group != 'domain-blocklist' and peer is None:
                checks.append(_zero(group, peer_status))
                continue
            if group == 'domain-blocklist' and not subjects:
                checks.append(_zero(group, 'no-domains'))
                continue
            for subject in subjects if group == 'domain-blocklist' else [peer]:
                identity=(group,subject)
                if identity not in cached:
                    cached[identity]=dict(evaluate(subject,identifiers,weights,resolver,keys=keys,deadline=deadline),subject=subject,reason=None)
                checks.append(deepcopy(cached[identity]))
        complete = all(row['complete'] for row in checks) and (
            domains_complete or not selected['domain-blocklist'])
        result = dict(schema=1, revision=self.revision, selected=selected, weights=weights,
                      context=dict(peer=peer, peer_status=peer_status, domains=subjects,
                                   domains_complete=domains_complete), checks=checks,
                      complete=complete, score=_total(checks))
        routes=json.loads(self._routes)
        if routes:
            result.update(schema=2,dns_routes={identifier:routes.get(identifier,'system') for identifier in weights})
        return validate_report(result)


def _number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or not -300 <= value <= 300:
        raise ClamShieldError('Invalid RBL contribution')
    return value


def _check_result(row, identifiers, weights):
    matched = None
    complete = True
    score = 0.0
    observations = row['observations']
    if not isinstance(observations, list) or len(observations) != len(identifiers):
        raise ClamShieldError('Incomplete RBL observation sequence')
    for identifier, item in zip(identifiers, observations):
        spec = CATALOG[identifier]
        if (not isinstance(item, dict) or set(item) != {'id', 'provider', 'state', 'queried',
                'categories', 'codes', 'score', 'reason'} or item['id'] != identifier or
                item['provider'] != spec.provider or type(item['queried']) is not bool):
            raise ClamShieldError('Invalid RBL observation')
        state = item['state']
        _number(item['score'])
        if matched is not None:
            expected = dict(id=identifier, provider=spec.provider, state='skipped-after-match',
                            queried=False, categories=[], codes=[], score=0.0, reason=None)
            if item != expected:
                raise ClamShieldError('RBL check continued after the first match')
            continue
        if state in ('listed', 'blocked', 'invalid'):
            decoded = decode(identifier, item['codes'])
            if (not item['queried'] or any(item[key] != decoded[key]
                    for key in ('state', 'categories', 'codes', 'reason'))):
                raise ClamShieldError('RBL observation contradicts provider reply')
            if state == 'listed':
                choose = min if spec.group == 'ip-reputation' else max
                score = float(choose(weights[identifier][category] for category in item['categories']))
                matched = identifier
                if item['score'] != score:
                    raise ClamShieldError('RBL categories were scored more than once')
                continue
            complete = False
        elif state == 'not-listed':
            if not item['queried'] or item['reason'] is not None:
                raise ClamShieldError('Unattempted RBL check is not a negative')
        elif state in ('failed', 'unavailable'):
            reasons = FAILURES if state == 'failed' else {'configuration-required', 'unsupported-ip-family'}
            if not isinstance(item['reason'], str) or item['reason'] not in reasons or (
                    state == 'unavailable' and item['queried']):
                raise ClamShieldError('Invalid RBL failure state')
            complete = False
        else:
            raise ClamShieldError('Invalid RBL observation state')
        if item['score'] != 0 or item['categories'] != [] or (
                state not in ('blocked', 'invalid') and item['codes'] != []):
            raise ClamShieldError('RBL failure or negative cannot contribute points')
    if (type(row['complete']) is not bool or row['complete'] != complete or
            row['matched'] != matched or _number(row['score']) != score):
        raise ClamShieldError('Inconsistent RBL chain summary')


def validate_report(value):
    """Bound and verify stored decision-time evidence; never reload current policy."""
    if (not isinstance(value, dict) or set(value)-({'dns_routes'} if value.get('schema')==2 else set()) != {'schema', 'revision', 'selected', 'weights',
            'context', 'checks', 'complete', 'score'} or type(value['schema']) is not int or
            value['schema'] not in (1,2) or not isinstance(value['revision'], str) or
            not re.fullmatch(r'[a-f0-9]{64}', value['revision'])):
        raise ClamShieldError('Invalid RBL decision snapshot')
    selected, weights, context, checks = (value[key] for key in ('selected', 'weights', 'context', 'checks'))
    if (not isinstance(selected, dict) or set(selected) != set(GROUPS) or
            not isinstance(weights, dict) or not isinstance(context, dict) or
            set(context) != {'peer', 'peer_status', 'domains', 'domains_complete'} or
            type(context['domains_complete']) is not bool or not isinstance(checks, list) or len(checks) > 22):
        raise ClamShieldError('Invalid RBL decision context')
    lists = {identifier: dict(enabled=False, scores={}) for identifier in CATALOG}
    order = {}
    for group, identifiers in selected.items():
        if (not isinstance(identifiers, list) or len(identifiers) > len(GROUPS[group]) or
                any(not isinstance(identifier, str) or identifier not in GROUPS[group] for identifier in identifiers) or
                len(set(identifiers)) != len(identifiers)):
            raise ClamShieldError('Invalid RBL selected priority')
        order[group] = identifiers + [identifier for identifier in GROUPS[group] if identifier not in identifiers]
        for identifier in identifiers:
            lists[identifier] = dict(enabled=True, scores=weights.get(identifier))
    if set(weights) != {identifier for group in selected.values() for identifier in group}:
        raise ClamShieldError('Invalid RBL selected weights')
    if value['schema']==2:
        from .rbl_resolvers import routes
        if 'dns_routes' not in value or set(routes(value['dns_routes']))!=set(weights):raise ClamShieldError('Invalid decision-time DNS routes')
    validate(dict(lists=lists, order=order))
    peer_status, peer, domains = (context[key] for key in ('peer_status', 'peer', 'domains'))
    if not isinstance(peer_status, str) or peer_status not in INELIGIBLE | {'external'}:
        raise ClamShieldError('Invalid RBL peer scope')
    if peer_status == 'external':
        try:
            address = ipaddress.ip_address(peer)
        except (TypeError, ValueError):
            raise ClamShieldError('Invalid RBL peer scope') from None
        if not isinstance(peer, str) or str(address) != peer or not address.is_global:
            raise ClamShieldError('Invalid RBL peer scope')
    elif peer is not None:
        raise ClamShieldError('Inapplicable RBL subject must not be queried')
    if (not isinstance(domains, list) or len(domains) > DOMAIN_LIMIT or
            any(domain(item) != item for item in domains) or domains != sorted(set(domains))):
        raise ClamShieldError('Invalid RBL domain subjects')
    expected = []
    for group in EVALUATION_ORDER:
        identifiers = selected[group]
        if identifiers:
            expected.extend((group, subject) for subject in (domains or [None])
                            if group == 'domain-blocklist')
            if group != 'domain-blocklist':
                expected.append((group, peer))
    if len(expected) != len(checks):
        raise ClamShieldError('RBL decision omitted checks')
    for row, (group, subject) in zip(checks, expected):
        if (not isinstance(row, dict) or set(row) != {'group', 'subject', 'matched', 'complete',
                'score', 'observations', 'reason'} or row['group'] != group or row['subject'] != subject or
                type(row['complete']) is not bool):
            raise ClamShieldError('Invalid RBL check binding')
        _number(row['score'])
        if subject is None:
            if row != _zero(group, 'no-domains' if group == 'domain-blocklist' else peer_status):
                raise ClamShieldError('Invalid inapplicable RBL check')
        elif row['reason'] is not None:
            raise ClamShieldError('Invalid RBL check reason')
        else:
            _check_result(row, selected[group], weights)
    complete = all(row['complete'] for row in checks) and (
        context['domains_complete'] or not selected['domain-blocklist'])
    if (type(value['complete']) is not bool or value['complete'] != complete or
            _number(value['score']) != _total(checks)):
        raise ClamShieldError('Inconsistent RBL decision summary')
    if len(_json(value).encode()) > 262144:
        raise ClamShieldError('RBL decision exceeds evidence limit')
    return deepcopy(value)
