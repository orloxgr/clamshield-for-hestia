"""Owned SpamAssassin DNS delegation; no vendor file or rule-score mutation.

These directives are a transition component, not an activation command. The
transition must inventory the effective configuration, bind its revision and
verify both native and owned daemons. Existing source settings remain intact.
"""
import hashlib
import re
from pathlib import PurePosixPath

from .errors import ClamShieldError, EngineError
from .rbl_catalog import ALIASES


# Native public Spamhaus aliases overlap the selected ZEN/DBL datasets. New
# provider access uses DQS; old aliases are inventoried during explicit migration.
ZONES = tuple(sorted({zone for aliases in ALIASES.values() for zone in aliases}))
MARKER = '# Managed by clamshield: RBL queries delegated to the mail broker\n'


def _inside(zone):
    return any(zone == base or zone.endswith('.' + base) for base in ZONES)


def checked(restrictions):
    if not isinstance(restrictions, dict) or len(restrictions) > 2048:
        raise ClamShieldError('Invalid effective SpamAssassin DNS restrictions')
    result = {}
    for zone, flag in restrictions.items():
        if (not isinstance(zone, str) or len(zone) > 253 or
                (zone != '*' and any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p)
                                    for p in zone.lower().split('.'))) or
                type(flag) is not int or flag not in (0, 1)):
            raise ClamShieldError('Invalid effective SpamAssassin DNS restrictions')
        lowered = zone.lower()
        if lowered in result:
            raise ClamShieldError('Ambiguous effective SpamAssassin DNS restrictions')
        result[lowered] = flag
    return result


def render(restrictions, *, revision=None, plugin=None, replay=None):
    """Override also tighter existing allows, without clearing unrelated policy.

    More-specific matches win in SpamAssassin. Denying only parent zones could
    leave a keyed endpoint or a per-query allow active. Input is parsed effective
    native configuration, not a browser-provided restriction map. Returned text
    may contain private query labels and must never be exposed as UI/audit data.
    """
    current = checked(restrictions)
    zones = set(ZONES) | {zone for zone in current if _inside(zone)}
    # The native daemon reads site configuration as nobody during preload.
    # Bind private more-specific labels by digest; never copy legacy DNS keys
    # into the readable integration file. The plugin applies only these exact
    # managed restrictions to the already parsed in-memory configuration.
    bound=revision is not None or plugin is not None or replay is not None
    text = MARKER + ''.join('dns_query_restriction deny ' + zone + '\n' for zone in sorted(ZONES if bound else zones))
    if revision is None and plugin is None and replay is None:
        return text
    if (not isinstance(revision, str) or not re.fullmatch(r'[a-f0-9]{64}', revision) or
            not isinstance(plugin, str) or not re.fullmatch(r'/[A-Za-z0-9_./-]+', plugin) or
            '..' in PurePosixPath(plugin).parts):
        raise ClamShieldError('Invalid RBL URI integration binding')
    from .rbl_meta_evidence import render as render_replay
    metadata=render_replay(replay) if replay is not None else ''
    return (text + 'loadplugin ClamShield::RblSubjects ' + plugin + '\n'
            'clamshield_rbl_revision ' + revision + '\n' +
            ''.join('clamshield_rbl_managed_zone ' + zone + '\n' for zone in ZONES) +
            ''.join('clamshield_rbl_restriction_digest '+hashlib.sha256(zone.encode('ascii')).hexdigest()+'\n'
                    for zone in sorted(zones-set(ZONES)))+
            metadata+
            'report CLAMSHIELD-RBL/1 _CLAMSHIELDRBLSUBJECTS_\n' +
            'header CLAMSHIELD_RBL_READY_' + revision[:16] + " eval:check_clamshield_rbl('" + revision + "')\n" +
            'score CLAMSHIELD_RBL_READY_' + revision[:16] + ' 0.001\n')


def verify(restrictions):
    """Require the final parser result, including later includes/admin changes."""
    current = checked(restrictions)
    if any(current.get(zone) != 1 for zone in ZONES) or any(
            flag != 1 for zone, flag in current.items() if _inside(zone)):
        raise EngineError('Managed RBL DNS queries remain enabled in SpamAssassin')
    return True
