"""Fixed operator/IRTF references and presentation; never customer endpoints."""
from .rbl_catalog import CATALOG
from .rbl_policy import CATEGORIES

RFC='https://www.rfc-editor.org/rfc/rfc5782.html#section-5'
RATS='https://spamrats.com/spamassassin-configuration.php'
DBL='https://check.spamhaus.org/faqs/domain-blocklist/'
INFO={
 'spamrats':dict(access='API key',register='https://spamrats.com/subscription.php',terms='https://www.spamrats.com/tos.php',
    guidance=RATS,requirements='Authorized API key and identifiable resolver with PTR; no open resolver. Commercial/shared-hosting eligibility must be confirmed with the provider.'),
 'spamhaus':dict(access='DQS key',register='https://www.spamhaus.com/data-access/',terms='https://www.spamhaus.com/terms-of-use-fair-use-policy-for-free-data-query-service/',
    guidance='https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/040-dqs-queries.html',
    requirements='Authorized DQS key and entitlement for the selected datasets. Free DQS is limited to qualifying non-commercial use; commercial hosting needs the appropriate agreement.'),
 'dnswl':dict(access='Public DNS',register='https://www.dnswl.org/?page_id=10',terms='https://www.dnswl.org/?page_id=9',
    guidance='https://www.dnswl.org/?page_id=15',requirements='Public access within provider terms; registration/subscription for higher volume or commercial resale. Shared public resolvers can exhaust the query allowance.'),
 'psbl':dict(access='Public DNS',register=None,terms='https://www.psbl.org/howto/',guidance='https://www.psbl.org/howto/',requirements='No key or registration for the published public DNS service.'),
 'spamcop':dict(access='Public DNS',register=None,terms='https://bl.spamcop.net/bl.shtml',guidance='https://www.spamcop.net/fom-serve/cache/351.html',requirements='Public DNS lookup; use as a scoring signal and review the operator warning about aggressive classification.'),
 'mailspike':dict(access='Public DNS',register=None,terms='https://mailspike.io/ip_verify/usage',guidance='https://mailspike.io/ip_verify/usage',requirements='Both email volume and DNS queries must remain at or below 100,000 per day for public access. Contact the operator for larger installations.'),
 'iadb':dict(access='Public DNS',register=None,terms='https://www.isipp.com/for-isps/iadb-query/',guidance='https://www.isipp.com/for-isps/about-the-codes/list-of-codes/',requirements='Receiver queries are free; sender certification is a separate service. Attributes are interpreted individually, not unconditional trust.'),
}
PURPOSE={
 'spamrats-spam':('Spam-source reputation','Moderate','A listing is a reputation signal, not confirmation that this message contains malware.'),
 'spamrats-dyna':('Dynamic-address policy','High','Legitimate direct senders can use dynamic addresses. This is an address policy signal.'),
 'spamrats-noptr':('Missing reverse DNS','High','Missing PTR does not prove spam or malware.'),
 'spamhaus-zen':('Combined IP blocklists','Depends on category','ZEN includes sender-policy categories. Preserve and review the separate category scores.'),
 'spamhaus-dbl':('Domains and links','Depends on category','Shared or compromised link domains can affect otherwise legitimate messages; score at most once per email.'),
 'dnswl':('Positive sender reputation','Trust risk','Shared reputable senders can still send spam. Negative points never skip antivirus.'),
 'psbl':('Spamtrap-source reputation','Moderate','The operator explicitly notes that legitimate mail servers can be listed; review the message and score.'),
 'spamcop':('Reported spam sources','High','The operator warns of aggressive classification and recommends tagging or diversion over outright blocking.'),
 'mailspike-bl':('Spam waves and poor reputation','Moderate','Shared sending infrastructure can affect legitimate messages; use the selected category score.'),
 'mailspike-wl':('Positive sender reputation','Trust risk','The operator warns that listed sources can still send spam; no unconditional allowlisting.'),
 'iadb':('Certified-sender attributes','Trust risk','Not every attribute is favorable. Certification and authentication attributes never replace content scanning.'),
}


def catalog():
    return [dict(id=row.id,provider=row.provider,label=row.label,group=row.group,keyed=row.keyed,
        ipv6=row.ipv6,categories=sorted(CATEGORIES[row.id]),purpose=PURPOSE[row.id][0],
        risk=PURPOSE[row.id][1],risk_basis=PURPOSE[row.id][2],risk_source=
        'https://www.psbl.org/faq/' if row.id=='psbl' else 'https://www.spamrats.com/lists.php' if row.provider=='spamrats' else INFO[row.provider]['guidance'],
        test_scope='Domain controls' if row.group=='domain-blocklist' else 'IPv4 and IPv4-mapped IPv6 controls' if row.ipv6 else 'IPv4 controls',
        **INFO[row.provider]) for row in CATALOG.values()]


def controls(identifier):
    """Protocol controls, with operator-specific controls where published.

    RFC5782 is an informational interoperability specification, not a claim that
    every operator implements it. A nonconforming result fails this test; it never
    invents a positive control or proves licensing/availability for other queries.
    """
    if identifier=='spamhaus-dbl':return ('dbltest.com','example.com',DBL,('127.0.1.2',))
    # The generic .2 control can include both .2 and .38. Use the RFC5782
    # category-specific control without relaxing real-message reply decoding.
    if identifier=='spamrats-spam':return ('127.0.0.38','127.0.0.1',RFC,('127.0.0.38',))
    if identifier=='spamrats-noptr':return ('127.0.0.37','127.0.0.1',RFC,('127.0.0.37',))
    if identifier=='spamrats-dyna':return ('127.0.0.36','127.0.0.1',RATS,('127.0.0.36',))
    if identifier=='dnswl':return ('127.0.0.2','127.0.0.1',INFO['dnswl']['guidance'],('127.0.10.0',))
    # Observed RFC5782 synthetic profiles include test-only markers/categories.
    # Match the entire set in access tests only; never broaden mail decoding.
    if identifier=='mailspike-bl':return ('127.0.0.2','127.0.0.1',RFC,('127.0.0.2','127.0.0.10','127.0.0.11','127.0.0.12','127.0.0.13'))
    if identifier=='mailspike-wl':return ('127.0.0.2','127.0.0.1',RFC,('127.0.0.2','127.0.0.17','127.0.0.18','127.0.0.19','127.0.0.20'))
    return ('127.0.0.2','127.0.0.1',RFC,None)


def public_zone(zone):
    value=zone.lower().removesuffix('.')
    if value.endswith('.dq.spamhaus.net') and len(value.split('.'))>=5:return '[private Spamhaus query zone]'
    if value.endswith('.spamrats.com') and len(value.split('.'))>=4:return '[private SpamRATS query zone]'
    return zone
