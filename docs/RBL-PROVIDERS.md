# RBL connection review and agreed plugin scope

Reviewed 2026-11-30 against primary provider documentation. This is the connection
and eligibility research record. That research phase created no provider account,
used no key and purchased no subscription. The implemented behavior and controlled
integration acceptance are described in [RBL implementation](RBL-IMPLEMENTATION.md);
neither research nor synthetic test access establishes an installation's license.

## What "confirmed" means

A supported mode must have a published endpoint, query format, interpretation of
listing/error responses and an actionable public-access or key-registration path.
The plugin must still validate the administrator's actual resolver/key and prove
the adapter in the guarded lab before it can claim working access. Source review
alone cannot guarantee availability, accuracy or a particular installation's license.

Public DNS access does not mean unrestricted free use for commercial hosting.
Provider limits apply to DNS queries, which need not equal messages or mailboxes.
Do not infer entitlement from the server's mailbox count or a successful DNS reply.
Use the more specific current terms if marketing text or old instructions conflict.

## Supported public/key connection modes

The compact core is SpamRATS, Spamhaus ZEN/DBL and DNSWL. Public alternatives
below are optional, not an instruction to enable all providers. The user approved
PSBL-only fresh-install defaults, preserved installed category scores and SpamRATS
Spam +2, and the initial IP-list priority recorded in `RBL-IMPLEMENTATION.md`.
The normal installer performs the one-time setup conversion. Save changes validates
connections and applies the saved selection; failures leave the applied selection intact.
There is no user-facing migration or Restore operation.

Settings/RBLs and bounded access tests are implemented.
Configured keys and a selected checkbox do not establish runtime activation.
Test controls use the operator's
published values where available and otherwise the informational
[RFC5782 test contract](https://www.rfc-editor.org/rfc/rfc5782.html#section-5).
Generic IPv4 controls are 127.0.0.2 (positive) and 127.0.0.1 (negative). IPv6-capable lists
also use their mapped IPv6 equivalents. Nonconforming/absent controls do not pass.
DBL's operator documents dbltest.com as listed and example.com as never listed;
the DQS connection uses these same subjects with its documented keyed zone.
[DBL operator controls](https://check.spamhaus.org/faqs/domain-blocklist/).
Successful controls are observed access, not proof of a license or every lookup.

| Provider/list | Exact mode/endpoint | Required input | Limits and scope |
| --- | --- | --- | --- |
| SpamRATS Spam | Reversed connecting IPv4 under `<key>.spam.spamrats.com`; listing `127.0.0.38` | Provider API key | Inbound unauthenticated external peer; identify resolver/PTR; no open resolver |
| SpamRATS Dyna | Same format under `<key>.dyna.spamrats.com`; listing `127.0.0.36` | Same provider key | Same restrictions; policy/dynamic-address classification is not malware confirmation |
| SpamRATS NoPtr | Same format under `<key>.noptr.spamrats.com`; listing `127.0.0.37` | Same provider key | Same restrictions; reverse-DNS classification is not malware confirmation |
| Spamhaus ZEN | DQS: reversed IP under `<key>.zen.dq.spamhaus.net` | DQS query key | Validate documented listing/error codes and the account's service entitlement |
| Spamhaus DBL | DQS: domain under `<key>.dbl.dq.spamhaus.net` | Same DQS key | Domain queries only; `127.0.1.255` is an error, not malware; match codes retain their meaning |
| DNSWL | Reversed IP under `list.dnswl.org` | No key in public mode | Positive reputation; decode `127.0.<category>.<trust>`; `127.0.0.255` is blocked access |
| PSBL | Reversed IP under `psbl.surriel.com` | No key | Public DNS mode; SpamAssassin integration published by the operator |
| SpamCop SCBL | Reversed IP under `bl.spamcop.net` | No key | Public DNS mode; operator warns of aggressive classification and favors tagging/diversion |
| Mailspike BL | Reversed IP under `bl.mailspike.net` | No key in public mode | Decode `127.0.0.2` and published reputation codes; combined BL overlaps its component lists |
| Mailspike WL | Reversed IP under `wl.mailspike.net` | No key in public mode | Positive reputation, not unconditional acceptance; do not score both combined and component datasets |
| ISIPP IADB | Reversed IP under `iadb.isipp.com` | No key for receiver queries | Free receiver queries; multiple response codes describe one sender, not independent scoring hits |

### SpamRATS

The provider requires an API key and an identifiable DNS query source with PTR.
Public terms allow qualifying low-volume non-commercial users up to 40,000 queries
per day, with additional restrictions on large shared hosting. Commercial/high-volume
use needs the provider's appropriate subscription. A free key is not a blanket license.

Check only the actual external connecting SMTP peer for Spam/Dyna/NoPtr. Do not
walk Received headers or resolve sender/link domains into IPs for these lists.
RATS-Auth protects authentication surfaces and is excluded from this inbound feature.
RATS-All mixes categories including Auth and is not included in the initial mode.

The published Dyna controls are reversed `127.0.0.36` returning `127.0.0.36`, and
reversed `127.0.0.1` returning NXDOMAIN. Confirm controls for every implemented
dataset from its current provider instructions; never treat any A reply as a hit.

Spam uses the RFC5782 category-specific positive subject `127.0.0.38`, requiring
exactly `127.0.0.38`, and negative subject `127.0.0.1`, requiring NXDOMAIN.
A read-only resolver check on 2026-12-01 observed both controls successfully with
an installed authorized key. The generic positive subject `127.0.0.2` returned
both `127.0.0.2` and `127.0.0.38`; the previous connection test incorrectly rejected
that result using the strict real-message decoder. The category-specific control
avoids that ambiguity without accepting unknown codes for actual mail. This Spam
control follows the RFC pattern and observed response; it is not claimed to be an
explicitly published SpamRATS Spam test instruction or proof of entitlement.

NoPtr has the same generic-control ambiguity: the generic subject returned both
`127.0.0.2` and `127.0.0.37`. Its category-specific subject `127.0.0.37` returned
exactly `127.0.0.37` with the installed key on 2026-12-01, so its access test now
uses that subject. Dyna retains the explicitly documented `.36` control. All
three negative controls returned NXDOMAIN; testing does not enable these lists.

Sources: [usage and category codes](https://www.spamrats.com/lists.php),
[terms](https://www.spamrats.com/tos.php),
[SpamAssassin integration and access controls](https://spamrats.com/spamassassin-configuration.php).

### Spamhaus

DQS key mode is documented for SpamAssassin 4.x. Free DQS terms are limited to
qualifying non-commercial use with a 100,000-query/day ceiling. ISPs and commercial
spam-filter services need the appropriate commercial agreement. The plugin must
not advertise commercial shared hosting as automatically eligible for free service.

Use one shared key for ZEN and DBL with separate list switches. Preserve response
categories rather than calling every listing malware. ZEN combines several IP
datasets; do not query/charge its components again. Do not enable HBL, ZRD or AuthBL
just because a DQS account exists. Do not silently fall back to public mirrors after
an invalid/disabled key or access denial. Public Spamhaus mode is not part of this
initial approved mode; it requires separate resolver/entitlement validation.

Sources: [official integration](https://www.spamhaus.com/data-access/spamassassin-plugin/),
[upstream configuration](https://github.com/spamhaus/spamassassin-dqs),
[exact DQS endpoint migration](https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/015-migrating-to-dqs.html),
[IPv4/IPv6/domain query formats](https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/040-dqs-queries.html),
[zones and response codes](https://docs.spamhaus.com/datasets/docs/source/10-data-type-documentation/datasets/040-zones.html),
[free DQS terms](https://www.spamhaus.com/terms-of-use-fair-use-policy-for-free-data-query-service/).

### Public DNS connections

- DNSWL permits public queries without registration within its terms. More than
  100,000 daily queries or commercial resale requires registration/subscription.
  This approved mode is public access only, not an invented subscription-key flow.
  The published positive test is `2.0.0.127.list.dnswl.org`, returning `127.0.10.0`.
  Positive reputation never skips virus scanning.
  [Terms](https://www.dnswl.org/?page_id=9),
  [query, response and test documentation](https://www.dnswl.org/?page_id=15).
- PSBL explicitly permits anyone to use its public zone and publishes the native
  SpamAssassin rule. No registration/key is needed for this documented connection.
  [Operator instructions](https://www.psbl.org/howto/).
- SpamCop publishes ordinary DNS lookup access without a query key. Its own
  guidance warns that the list is aggressive; do not turn an example SMTP deny
  configuration into an instruction to override user delivery policy.
  [Queries](https://www.spamcop.net/fom-serve/cache/351.html),
  [classification guidance](https://bl.spamcop.net/bl.shtml).
- Mailspike's public mode requires both mail and DNS-query volumes not to exceed
  100,000 per day; larger sites must contact the operator. There is no documented
  key field for this public mode. Implement BL/WL category decoding as published.
  [Operator instructions and limits](https://mailspike.io/ip_verify/usage).
  The generic RFC5782 positive subject returned these complete synthetic profiles
  through two separately tested server resolvers on 2026-12-01:
  BL: `127.0.0.{2,10,11,12,13}`; WL: `127.0.0.{2,17,18,19,20}`.
  Category-specific subjects `.10`/`.20` returned NXDOMAIN and are not usable
  positive controls. Only access tests accept each complete exact synthetic set;
  extra/missing codes, administrative replies and positive negative-controls fail.
  Real-message decoding remains unchanged: the synthetic BL `.13` and WL `.2`
  must not be added as scored mail categories. These are observed profiles under
  the RFC test contract, not an operator-published guarantee of immutable replies.
- IADB receiver queries/transfers are free according to ISIPP. Paying to certify
  a sender is separate from a recipient using its reputation data. Do not multiply
  score contributions by the number of returned attributes.
  [Operator query instructions](https://www.isipp.com/for-isps/iadb-query/),
  [complete attribute table](https://www.isipp.com/for-isps/about-the-codes/list-of-codes/).
  The full table includes neutral/undesirable and deprecated attributes as well as
  favorable ones. Presence of an attribute must not automatically confer trust.
  The page's example spells a vouched record differently from its table; do not
  silently accept that inconsistent example as another favorable response code.

## Not in the approved initial connector catalog

- **URIBL:** public and commercial DNS protocols are documented, but commercial
  services/high volume require a datafeed. Subscription access uses either resolver-IP
  approval or a customer-specific DNS hostname, not a generic API key. This task's
  agreed scope is automatic public or confirmed key-based connections. Do not
  advertise the commercial path as automatic or invent a key adapter; discuss a
  separate private-hostname/IP-authorization mode before adding it.
  [Usage](https://uribl.com/usage.shtml),
  [subscription requirements](https://uribl.com/datafeed_faq.shtml).
- **SURBL:** public queries have eligibility restrictions, including a restriction
  on embedding the data in paid products/services. Private DNS/datafeeds exist, but
  the reviewed public page does not supply a complete account-specific connection
  procedure. Keep it outside the ready connector catalog until that mode is specified.
  [Current usage policy](https://www.surbl.org/surbl-analysis/lookup/usage-policy).
- **Validity/SenderScore:** installed rules point to a Zone File Access registration
  process. The official help page was not readable in this review. Current quotas,
  resolver-IP registration and actual activation cannot be claimed confirmed.
  Do not guess a key field or repeat old quota figures as current guarantees.
  [Official access help](https://knowledge.validity.com/hc/en-us/articles/20961730681243).
- **DOB/Support Intelligence:** no accessible, sufficient current operator connection
  and service documentation was verified. Existing rule presence proves nothing
  about current service health or authorization. No ready connector.
- **MAPS/RBL+/NML:** Apache's rules include an `activationcode` placeholder and even
  question NML's status. That is not an activated or verified service connection.
  [Upstream rule definitions](https://raw.githubusercontent.com/apache/spamassassin/trunk/rules/20_dnsbl_tests.cf).

Exclusion from this *new connector catalog* does not authorize deleting existing
administrator configuration or silently disabling working native checks. Migration
must inventory current choices and make the specific change reviewable first.

## First-match and scoring contract

For overlapping IP blocklists, run a deterministic ordered chain. A valid negative
advances to the next enabled provider; a provider error records an incomplete check
and may advance within bounded time/query limits. A valid positive stops later
lookups for that subject/scoring group and creates one group contribution. Record
which provider matched and which later providers were skipped. Do not call skipped
providers negative. Do not invent fixed weights or provider priority in this document.

First-match is not equivalent to subtracting scores after parallel SpamAssassin
lookups. A real implementation must control native Exim and SpamAssassin queries,
prevent duplicate scoring of native evidence and disable equivalent owned duplicate
rules through supported configuration. Native administrator rules must be inventoried
and preserved/reconciled explicitly. Do not patch vendor rules or globally disable
unrelated DNS checks. Do not claim this is achieved by a checkbox or score override.

URL/domain checks belong to their own subject/group. Continue independent malware,
attachment and content checks. All attributes from one combined-list reply are not
independent reasons to charge repeatedly. Good reputation is not a malware exemption.
The first provider's category/weight wins within its chain; first-match intentionally
does not discover a stronger later hit. Explain that tradeoff in priority settings.
Decode every record in one provider reply before deriving its one contribution;
first-match must not mean taking only the first returned A record. Implement IPv6
only from provider-documented formats; unsupported families remain unavailable
coverage and can advance to a supported provider, never become a negative result.

No timeout, refused query, invalid key, quota/error reply or unavailable provider may
increase the spam score or block native delivery because the ClamShield check failed.
If coverage is incomplete, show that fact even when the selected policy delivers.

## UI and acceptance before enabling a connector

Place all RBL/URIBL/DNSWL controls and access observations in `Settings -> RBLs`.
Use one accordion per list, shared provider credentials, visible switches and priority,
public/key mode, official registration/terms links, Test access and Save feedback.
Keep saved/enabled state separate from provider access-test results. Provider
diagnostics describe the actual replies, not a local approval of configured RBLs.
Updates and service restarts retain applied choices without runtime attestation,
PID/file-hash comparisons, synthetic probes or a review/reverification gate.
Show access-test timestamps. Mask secrets and redact keyed query names.

Default/preset and migration choices need explicit review. Do not reset current
selections during an upgrade. Configure public endpoints without fabricated credentials
only when the declared installation qualifies; key modes need a saved authorized key.
Test controls via the same resolver/path as actual mail checks, interpreting exact
reply codes and distinguishing DNS transport from provider authorization.

Before claiming implementation, prove actual packet/query absence after the first
match, progression after negative/error, one scoring contribution, correct trusted
peer identity, bounded latency, independent malware coverage and selected delivery
through provider outages. Exercise normal Hestia update/uninstall behavior with no
vendor changes and preserve independent administrator choices.
