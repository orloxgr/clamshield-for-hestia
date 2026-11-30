"""Validated RBL drafts; saving these does not activate native mail integration."""
from copy import deepcopy
import math

from .errors import ClamShieldError
from .rbl_catalog import CATALOG, DBL, IADB, RATS, ZEN, query_name


CATEGORIES = {
    **{name: {category} for name, (_, category) in RATS.items()},
    'spamhaus-zen': set(ZEN.values()), 'spamhaus-dbl': set(DBL.values()),
    'dnswl': {'none', 'low', 'medium', 'high'}, 'psbl': {'spam'},
    'spamcop': {'spam'}, 'mailspike-bl': {'zero-hour', 'l5', 'l4', 'l3'},
    'mailspike-wl': {'h2', 'h3', 'h4', 'h5'}, 'iadb': set(IADB.values()),
}
GROUPS = {group: [row.id for row in CATALOG.values() if row.group == group]
          for group in sorted({row.group for row in CATALOG.values()})}
# User-approved initial order; only enabled entries participate. Runtime/UI may
# reorder within this group, never move entries across independent groups.
GROUPS['ip-blocklist'] = ['psbl', 'spamrats-spam', 'spamhaus-zen', 'mailspike-bl',
                          'spamcop', 'spamrats-dyna', 'spamrats-noptr']
KEY_PROVIDERS = frozenset(row.provider for row in CATALOG.values() if row.keyed)


def validate_keys(keys, policy):
    if not isinstance(keys, dict) or set(keys) - KEY_PROVIDERS:
        raise ClamShieldError('Invalid RBL credentials')
    for provider, key in keys.items():
        query_name('spamrats-spam' if provider == 'spamrats' else 'spamhaus-zen',
                   '192.0.2.1', key)
    for identifier, item in policy['lists'].items():
        row = CATALOG[identifier]
        if item['enabled'] and row.keyed and row.provider not in keys:
            raise ClamShieldError('Enabled RBL list requires its provider key')
    return dict(keys)


def validate(value):
    """Full replacement draft with explicit scores and a complete visible order."""
    if not isinstance(value, dict) or set(value) != {'lists', 'order'}:
        raise ClamShieldError('Invalid RBL policy')
    lists, order = value['lists'], value['order']
    if not isinstance(lists, dict) or set(lists) != set(CATALOG):
        raise ClamShieldError('RBL policy must identify every supported list')
    if not isinstance(order, dict) or set(order) != set(GROUPS):
        raise ClamShieldError('Invalid RBL priority groups')
    result = deepcopy(value)
    for group, identifiers in GROUPS.items():
        incoming = order[group]
        if (not isinstance(incoming, list) or len(incoming) != len(identifiers) or
                any(not isinstance(item, str) for item in incoming) or
                set(incoming) != set(identifiers)):
            raise ClamShieldError('RBL priority must include each list once in its group')
    for identifier, row in CATALOG.items():
        entry = lists[identifier]
        if (not isinstance(entry, dict) or set(entry) != {'enabled', 'scores'} or
                type(entry['enabled']) is not bool or not isinstance(entry['scores'], dict) or
                set(entry['scores']) - CATEGORIES[identifier]):
            raise ClamShieldError('Invalid RBL list settings')
        for category, score in entry['scores'].items():
            if (type(score) not in (int, float) or not math.isfinite(score) or
                    not -100 <= score <= 100 or
                    (score > 0 if row.group == 'ip-reputation' else score < 0)):
                raise ClamShieldError('Invalid RBL category score')
            result['lists'][identifier]['scores'][category] = float(score)
        # Missing installed category weights must be reviewed, never guessed.
        if entry['enabled'] and set(entry['scores']) != CATEGORIES[identifier]:
            raise ClamShieldError('Enabled RBL lists require every category score')
    return result


def draft(installed_scores, *, fresh):
    """Installer/migration input is parsed installed weights, never global presets.

    This order is a draft for review, not an activated multi-list priority. Fresh
    installs select PSBL alone; upgrades select nothing until explicit migration.
    The caller must supply PSBL's installed score to construct a fresh policy.
    """
    if (type(fresh) is not bool or not isinstance(installed_scores, dict) or
            set(installed_scores) - set(CATALOG)):
        raise ClamShieldError('Invalid installed RBL score inventory')
    lists = {identifier: dict(enabled=fresh and identifier == 'psbl',
                              scores=deepcopy(installed_scores.get(identifier, {})))
             for identifier in CATALOG}
    if any(not isinstance(item['scores'], dict) for item in lists.values()):
        raise ClamShieldError('Invalid installed RBL score inventory')
    # Approved new-source score only. Existing stored policies never pass through
    # this constructor during updates, and any inventoried override is preserved.
    lists['spamrats-spam']['scores'].setdefault('spam', 2.0)
    return validate(dict(lists=lists, order=deepcopy(GROUPS)))
