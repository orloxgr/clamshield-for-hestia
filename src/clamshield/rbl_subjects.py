"""Bound verified URI discovery from either authenticated SpamAssassin path."""
from copy import deepcopy
import hashlib
import json
import re

from .errors import ClamShieldError
from .rbl_catalog import domain
from .rbl_decision import DOMAIN_LIMIT
from .rbl_sa import ZONES

PREFIX = 'CLAMSHIELD-RBL/1 '
ZONES_SHA256 = hashlib.sha256(('\n'.join(ZONES) + '\n').encode('ascii')).hexdigest()


def validate(value, *, revision=None, producer_sha256=None, require_delegation=False):
    if (not isinstance(value, dict) or set(value)-{'meta'} != {'schema', 'revision', 'producer_sha256',
            'zones_sha256', 'delegated', 'complete', 'reason', 'domains'} or
            type(value['schema']) is not int or value['schema'] != (2 if 'meta' in value else 1) or
            type(value['delegated']) is not bool or type(value['complete']) is not bool):
        raise ClamShieldError('Invalid RBL URI discovery')
    for key in ('revision', 'producer_sha256', 'zones_sha256'):
        if not isinstance(value[key], str) or not re.fullmatch(r'[a-f0-9]{64}', value[key]):
            raise ClamShieldError('Invalid RBL URI producer binding')
    if ((revision is not None and value['revision'] != revision) or
            (producer_sha256 is not None and value['producer_sha256'] != producer_sha256) or
            value['zones_sha256'] != ZONES_SHA256 or (require_delegation and not value['delegated'])):
        raise ClamShieldError('RBL URI producer has not proved the active delegation')
    if value['complete']:
        if value['reason'] is not None or not value['delegated']:
            raise ClamShieldError('Incomplete RBL URI discovery cannot be clean')
    elif (not isinstance(value['reason'], str) or value['reason'] not in
          {'delegation-unverified', 'parser-incomplete', 'discovery-limit', 'invalid-domain'}):
        raise ClamShieldError('Invalid RBL URI discovery status')
    if not value['delegated'] and value['reason'] != 'delegation-unverified':
        raise ClamShieldError('Invalid RBL URI delegation status')
    if 'meta' in value:
        from .rbl_meta_evidence import validate as validate_meta
        validate_meta(value['meta'])
        if value['meta']['reason']=='engine-incomplete' and value['complete']:
            raise ClamShieldError('Incomplete RBL engine evidence cannot prove complete discovery')
    subjects = value['domains']
    if (not isinstance(subjects, list) or len(subjects) > DOMAIN_LIMIT or
            any(domain(subject) != subject for subject in subjects) or subjects != sorted(set(subjects))):
        raise ClamShieldError('Invalid RBL URI domains')
    return deepcopy(value)


def parse(text, *, revision, producer_sha256):
    """Read only the terminal producer record in a trusted native spamd report.

    Duplicate marker lines, unknown revisions and absent producer proof fail
    visibly. A copied line in message text is not an alternate metadata source.
    The caller must authenticate the native service before passing report text.
    """
    if not isinstance(text, str) or len(text.encode('utf-8')) > 262144:
        raise ClamShieldError('RBL URI report exceeds its limit')
    lines = [line for line in text.splitlines() if line.strip()]
    if (not lines or not lines[-1].startswith(PREFIX) or
            sum(line.startswith(PREFIX) for line in lines) != 1 or len(lines[-1]) > 8192):
        raise ClamShieldError('Missing or ambiguous native RBL URI evidence')
    return decode(lines[-1][len(PREFIX):],revision=revision,producer_sha256=producer_sha256)


def decode(payload,*,revision,producer_sha256):
    """Bound native bridge JSON from Exim's report variable, never a header."""
    if not isinstance(payload,str) or not payload or len(payload.encode('utf-8'))>8192:
        raise ClamShieldError('Missing or oversized RBL URI evidence')
    def unique(pairs):
        result = {}
        for key, item in pairs:
            if key in result:
                raise ValueError('Duplicate field')
            result[key] = item
        return result
    try:
        value = json.loads(payload, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ClamShieldError('Invalid native RBL URI evidence') from None
    return validate(value, revision=revision, producer_sha256=producer_sha256, require_delegation=True)
