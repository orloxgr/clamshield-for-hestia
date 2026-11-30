"""Reviewed RBL identities and reply semantics; no credentials or score defaults.

Connection eligibility is documented in docs/RBL-PROVIDERS.md. This module does
not enable a provider, establish a license, or turn access errors into listings.
"""
from dataclasses import dataclass
import ipaddress
import re

from .errors import ClamShieldError


@dataclass(frozen=True)
class ListSpec:
    id: str
    provider: str
    label: str
    group: str
    zone: str
    keyed: bool = False
    ipv6: bool = False


CATALOG = {row.id: row for row in (
    ListSpec('spamrats-spam', 'spamrats', 'SpamRATS Spam', 'ip-blocklist', 'spam.spamrats.com', True),
    ListSpec('spamrats-dyna', 'spamrats', 'SpamRATS Dyna', 'ip-blocklist', 'dyna.spamrats.com', True),
    ListSpec('spamrats-noptr', 'spamrats', 'SpamRATS NoPtr', 'ip-blocklist', 'noptr.spamrats.com', True),
    ListSpec('spamhaus-zen', 'spamhaus', 'Spamhaus ZEN', 'ip-blocklist', 'zen.dq.spamhaus.net', True, True),
    ListSpec('spamhaus-dbl', 'spamhaus', 'Spamhaus DBL', 'domain-blocklist', 'dbl.dq.spamhaus.net', True),
    ListSpec('dnswl', 'dnswl', 'DNSWL', 'ip-reputation', 'list.dnswl.org'),
    ListSpec('psbl', 'psbl', 'PSBL', 'ip-blocklist', 'psbl.surriel.com'),
    ListSpec('spamcop', 'spamcop', 'SpamCop', 'ip-blocklist', 'bl.spamcop.net'),
    ListSpec('mailspike-bl', 'mailspike', 'Mailspike blocklist', 'ip-blocklist', 'bl.mailspike.net'),
    ListSpec('mailspike-wl', 'mailspike', 'Mailspike reputation', 'ip-reputation', 'wl.mailspike.net'),
    ListSpec('iadb', 'iadb', 'ISIPP IADB', 'ip-reputation', 'iadb.isipp.com'),
)}

# Existing public/DQS component endpoints covered by the managed ZEN/DBL data.
# These identify migration/delegation scope, not additional connection modes.
ALIASES = {identifier: frozenset({row.zone}) for identifier,row in CATALOG.items()}
ALIASES['spamhaus-zen'] |= frozenset(name+'.spamhaus.org' for name in ('zen','sbl','xbl','pbl','sbl-xbl'))
ALIASES['spamhaus-zen'] |= frozenset(name+'.dq.spamhaus.net' for name in ('sbl','xbl','pbl','sbl-xbl'))
ALIASES['spamhaus-dbl'] |= frozenset({'dbl.spamhaus.org'})

# Only currently documented ZEN meanings; do not broaden to all loopback replies.
ZEN = {2: 'sbl', 3: 'css', 4: 'xbl', 9: 'drop', 10: 'pbl-isp',
       11: 'pbl-spamhaus', 30: 'bcl'}
DBL = {2: 'spam', 4: 'phishing', 5: 'malware', 6: 'botnet',
       102: 'abused-spam', 103: 'abused-redirector', 104: 'abused-phishing',
       105: 'abused-malware', 106: 'abused-botnet'}
RATS = {'spamrats-spam': (38, 'spam'), 'spamrats-dyna': (36, 'dynamic'),
        'spamrats-noptr': (37, 'missing-ptr')}
# Operator's exact response table, not a wildcard for arbitrary 127.* records.
# https://www.isipp.com/for-isps/about-the-codes/list-of-codes/
IADB = {
    '127.0.0.1': 'listed', '127.0.0.2': 'listed', '127.0.1.255': 'vouched',
    '127.2.255.1': 'spf', '127.2.255.2': 'sender-id', '127.2.255.3': 'dkim',
    '127.2.255.4': 'rdns', '127.2.255.5': 'dmarc',
    '127.2.255.101': 'deprecated-habeas', '127.2.255.102': 'validity-certified',
    '127.2.255.103': 'deprecated-goodmail',
    '127.3.100.0': 'no-mailing-controls', '127.3.100.1': 'opt-out-only',
    '127.3.100.2': 'unverified-signups', '127.3.100.3': 'unverified-opt-out',
    '127.3.100.4': 'customer-inquiry-opt-out', '127.3.100.5': 'some-opt-in',
    '127.3.100.6': 'mostly-opt-in',
    '127.3.100.7': 'opt-in', '127.3.100.8': 'some-confirmed-opt-in',
    '127.3.100.9': 'mostly-confirmed-opt-in', '127.3.100.10': 'confirmed-opt-in',
    '127.3.100.100': 'only-confirmed-opt-in', '127.3.100.200': 'transactional',
    '127.3.100.211': 'social-network', '127.3.100.212': 'tracking-service',
    '127.3.100.213': 'ecard-service', '127.3.100.214': 'email-service-provider',
    '127.3.200.100': 'non-profit', '127.3.200.110': 'non-profit-sender',
    '127.3.200.120': 'legally-mandated', '127.3.200.130': 'court-ordered',
    '127.3.200.255': 'emergency-sector',
    '127.101.1.10': 'deprecated-michigan-compliance',
    '127.101.2.10': 'deprecated-utah-compliance',
    '127.101.101.10': 'deprecated-michigan-check',
    '127.101.102.10': 'deprecated-utah-check',
    '127.101.201.10': 'deprecated-michigan-exempt',
    '127.101.202.10': 'deprecated-utah-exempt',
}


def spec(identifier):
    if not isinstance(identifier, str) or identifier not in CATALOG:
        raise ClamShieldError('Unknown RBL list')
    return CATALOG[identifier]


def domain(value):
    """A domain input, never a URL, IP, arbitrary DNS zone or expansion string."""
    if not isinstance(value, str) or not value or len(value) > 253:
        raise ClamShieldError('Invalid RBL domain')
    try:
        result = value.removesuffix('.').encode('idna').decode('ascii').lower()
        ipaddress.ip_address(result)
    except (UnicodeError, ValueError) as error:
        if isinstance(error, UnicodeError):
            raise ClamShieldError('Invalid RBL domain') from None
    else:
        raise ClamShieldError('A domain blocklist cannot be queried with an IP')
    if (len(result) > 253 or '.' not in result or
            any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p)
                for p in result.split('.'))):
        raise ClamShieldError('Invalid RBL domain')
    return result


def query_name(identifier, subject, key=None):
    row = spec(identifier)
    if row.group == 'domain-blocklist':
        prefix = domain(subject)
    else:
        try:
            address = ipaddress.ip_address(subject)
        except (ValueError, TypeError):
            raise ClamShieldError('Invalid RBL peer address') from None
        if address.version == 6:
            if not row.ipv6:
                return None
            # Python may render IPv4-mapped IPv6 with a dotted-quad suffix,
            # including in exploded. Packed bytes always give exactly32 hex
            # nibbles for the documented IPv6 DNSBL query format.
            prefix = '.'.join(reversed(address.packed.hex()))
        else:
            prefix = '.'.join(reversed(str(address).split('.')))
    zone = row.zone
    if row.keyed:
        if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', key):
            raise ClamShieldError('A valid provider query key is required')
        zone = key.lower() + '.' + zone
    if len(prefix + '.' + zone) > 253:
        raise ClamShieldError('RBL query exceeds DNS limits')
    return prefix + '.' + zone


def decode(identifier, addresses):
    """Evaluate every A record before accepting any scoreable classification.

    Mixed administrative/unknown replies are uncertain, never positive scoring.
    Callers distinguish an actual NXDOMAIN from an empty/no-data DNS response.
    """
    row = spec(identifier)
    invalid = dict(state='invalid', categories=[], codes=[], reason='unexpected-reply')
    if (not isinstance(addresses, (list, tuple)) or not 1 <= len(addresses) <= 128 or
            any(not isinstance(value, str) for value in addresses)):
        return invalid
    try:
        codes = sorted({str(ipaddress.IPv4Address(value)) for value in addresses})
    except ipaddress.AddressValueError:
        return invalid
    result = dict(state='listed', categories=[], codes=codes, reason=None)
    categories = set()
    for code in codes:
        octets = [int(x) for x in code.split('.')]
        category = None
        if row.provider == 'spamhaus':
            if octets[:3] == [127, 255, 255] or code == '127.0.1.255':
                return dict(result, state='blocked', categories=[], reason='provider-access-error')
            if identifier == 'spamhaus-zen' and octets[:3] == [127, 0, 0]:
                category = ZEN.get(octets[3])
            elif identifier == 'spamhaus-dbl' and octets[:3] == [127, 0, 1]:
                category = DBL.get(octets[3])
        elif identifier in RATS:
            number, name = RATS[identifier]
            if code == '127.0.0.' + str(number):
                category = name
        elif identifier in ('psbl', 'spamcop'):
            if code == '127.0.0.2':
                category = 'spam'
        elif identifier == 'dnswl':
            if code == '127.0.0.255':
                return dict(result, state='blocked', categories=[], reason='provider-access-error')
            if octets[:2] == [127, 0] and octets[2] in {2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 20}:
                category = {0: 'none', 1: 'low', 2: 'medium', 3: 'high'}.get(octets[3])
        elif identifier == 'mailspike-bl':
            if octets[:3] == [127, 0, 0]:
                category = {2: 'zero-hour', 10: 'l5', 11: 'l4', 12: 'l3'}.get(octets[3])
        elif identifier == 'mailspike-wl':
            if octets[:3] == [127, 0, 0]:
                category = {17: 'h2', 18: 'h3', 19: 'h4', 20: 'h5'}.get(octets[3])
        elif identifier == 'iadb':
            category = IADB.get(code)
        if category is None:
            return dict(result, state='invalid', categories=[], reason='unexpected-reply')
        categories.add(category)
    return dict(result, categories=sorted(categories))
