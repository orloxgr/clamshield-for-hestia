"""Sequential RBL evaluation with one scored result per equivalent group.

No enabled-list defaults or score presets: callers supply reviewed root policy.
This is not an API for accepting browser-supplied peer identities/verdicts.
"""
import math
import time

from .errors import ClamShieldError
from .rbl_catalog import decode, query_name, spec


def evaluate(subject, identifiers, scores, resolver, *, keys=None, deadline):
    if (not isinstance(identifiers, (list, tuple)) or len(identifiers) > 16 or
            any(not isinstance(identifier, str) for identifier in identifiers) or
            len(set(identifiers)) != len(identifiers)):
        raise ClamShieldError('Invalid RBL priority order')
    rows = [spec(identifier) for identifier in identifiers]
    if len({row.group for row in rows}) > 1:
        raise ClamShieldError('RBL chains must contain equivalent checks')
    if not isinstance(scores, dict) or any(row.id not in scores or not isinstance(scores[row.id], dict) for row in rows):
        raise ClamShieldError('RBL category scores must be configured explicitly')
    for row in rows:
        for category, value in scores[row.id].items():
            if (not isinstance(category, str) or type(value) not in (int, float) or
                    not math.isfinite(value) or not -100 <= value <= 100 or
                    (value > 0 if row.group == 'ip-reputation' else value < 0)):
                raise ClamShieldError('Invalid RBL category score')
    keys = {} if keys is None else keys
    if not isinstance(keys, dict):
        raise ClamShieldError('Invalid RBL provider credentials')
    observations = []
    matched = None
    contribution = 0.0
    complete = True
    for row in rows:
        observation = dict(id=row.id, provider=row.provider, state='skipped-after-match',
                           queried=False, categories=[], codes=[], score=0.0, reason=None)
        observations.append(observation)
        if matched is not None:
            continue
        if time.monotonic() >= deadline:
            observation.update(state='failed', reason='deadline')
            complete = False
            continue
        try:
            query = query_name(row.id, subject, keys.get(row.provider))
        except ClamShieldError:
            observation.update(state='unavailable', reason='configuration-required')
            complete = False
            continue
        if query is None:
            observation.update(state='unavailable', reason='unsupported-ip-family')
            complete = False
            continue
        before = resolver.sent_queries
        target=resolver.for_list(row.id) if hasattr(resolver,'for_list') else resolver
        answer = target.lookup(query, deadline=deadline)
        observation['queried'] = resolver.sent_queries > before
        if answer.state == 'not-listed':
            observation['state'] = 'not-listed'
            continue
        if answer.state != 'answered':
            observation.update(state='failed', reason=answer.reason)
            complete = False
            continue
        result = decode(row.id, answer.addresses)
        observation.update(result)
        if result['state'] != 'listed':
            complete = False
            continue
        if any(category not in scores[row.id] for category in result['categories']):
            observation.update(state='unavailable', reason='category-score-required')
            complete = False
            # The positive is already known. An incomplete scoring policy does
            # not authorize more equivalent queries or a guessed score.
            matched = row.id
            continue
        # Multiple attributes in one response describe one subject, not multiple
        # independent scoring hits. A reputation group uses its strongest credit.
        chooser = min if row.group == 'ip-reputation' else max
        contribution = float(chooser(scores[row.id][category] for category in result['categories']))
        observation['score'] = contribution
        matched = row.id
    return dict(group=rows[0].group if rows else None, complete=complete, matched=matched,
                score=contribution, observations=observations)
