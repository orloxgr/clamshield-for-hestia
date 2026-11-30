# RBL implementation and review record

## Current state: core only, not installed mail integration

On 2026-11-30 the implementation adds unconnected core components:

- `rbl_catalog.py`: the reviewed fixed list identities, exact query formats and
  conservative provider-specific reply interpretation, including all answer records.
- `rbl_dns.py`: bounded A queries through the system resolver, transaction/question
  and answer-owner validation, UDP/TCP handling and controlled errors without
  query-name/key logging. No public resolver is hardcoded and no engine/dependency
  is added. A resolver instance carries a decision's finite network-query budget.
- `rbl_chain.py`: an ordered same-subject/group evaluator. It stops network queries
  on the first valid positive, records skipped checks, advances after negatives or
  errors and supplies one group contribution. Category scores are required inputs,
  not new installed defaults. Missing scores remain explicitly incomplete; a known
  positive still prevents subsequent equivalent queries.
- `rbl_policy.py`: full catalog-bound draft validation, complete priority groups,
  installed category weights and the approved fresh-install PSBL-only selection.
  Missing installed weights are not guessed. The new SpamRATS Spam score is +2;
  inventoried existing overrides take precedence.
- `rbl_settings.py`: root-only, descriptor-relative private draft/key storage,
  atomic durable writes and revision-bound saves. Blank keys preserve, null clears;
  enabled keyed lists require the shared provider key. A random revision generation
  changes even on key-only saves, so a stale form cannot erase another update.
  Public results expose credential presence only and always identify a draft.

These modules are not yet imported by the broker, installed settings or native
startup. Updating to this intermediate commit does not activate the new RBL chain.
Do not describe it as installed first-match protection. No production SMTP result,
provider access entitlement or real-key acceptance has been established by these tests.

`tests/test_rbl.py` and `tests/test_rbl_settings.py` have 36 focused tests,
including actual loopback UDP/TCP DNS transactions and Linux root-private storage. The current sources also pass in a temporary guarded Ubuntu lab
workspace on Python 3.14.4. Tested cases include actual absence of later queries
after a positive, advancement after NXDOMAIN/SERVFAIL/timeout, one contribution
from a multi-category reply, rejected unknown/admin/error responses, wrong question
or transaction, CNAME ownership, deadline/query limits, missing keys/scores and
independent domain/reputation groups. These are core tests, not full SMTP acceptance.

## Required integration, not yet implemented

The existing owned `native_acl.render()` runs the native configured DNSBL condition
for local-recipient observations before the broker. SpamAssassin also has native
and ClamShield instances with their own installed DNS rules. Adding another broker
lookup alone would duplicate work and would not meet the goal.

Integration must establish one trusted orchestration owner and suppress equivalent
managed queries in the owned Exim derivation and both applicable SpamAssassin paths.
An owned include with a nominal DNS deny is not sufficient evidence: native more
specific restrictions/plugins and independent administrator changes must be
inventoried. Activation must verify the effective configuration and real packets.
Do not patch vendor files or delete native administrator choices to make a test pass.

Remaining work includes:

1. Wire the validated private settings store into root-authorized administrator
   actions, with immutable activation snapshots and separate applied state. The
   store has no browser endpoint or runtime reader yet. Keep secrets out of
   maintenance payloads, audit snapshots and account-facing decision details.
2. A complete migration preview for the current native lists, installed rule
   weights/restrictions and existing settings; activation/rollback-of-transition
   receipts and uninstall restoration must preserve independent administrator edits.
   This is configuration-transition recovery, not signature-generation rollback.
3. Settings -> RBLs with per-list accordions, public/key fields, eligibility and
   official links, enabled/requested/applied/access states, priority, safe Test
   access and visible queued/applied save results. Remove duplicate editable
   controls elsewhere while preserving general SpamAssassin settings.
4. Shared native Exim/SpamAssassin integration, real connecting-peer binding,
   domain/URL subject discovery, independent malware coverage and an immutable
   per-decision policy/data/version/score explanation. Skipped/failed is not negative.
5. Bounded access-test/health persistence through the same resolver as mail
   evaluation, exact documented controls and native error-code handling. A
   negative-only test must not claim verified provider authorization.
6. Actual installed SMTP and UI acceptance with positive/negative/error cases,
   key/resolver failures, exactly-once selected delivery, zero error penalties,
   effective duplicate suppression and real native update/uninstall behavior.

Do not mark this goal complete based on the core test suite.

## Approved policy decisions — 2026-11-30

The user approved the following concrete choices:

- Preserve installed category scores; count the greatest applicable IP-blocklist
  category score once within the first matched provider. SpamRATS Spam starts at
  +2, while Dyna/NoPtr start disabled. Do not flatten existing category weights.
- Upgrades retain the legacy path until explicit Apply new RBL setup. Fresh
  installations enable PSBL alone; all other lists remain off until chosen and
  access validated. Key modes cannot activate without authorized configured keys.

These decisions authorize implementation; they are not evidence of activation.
Priority is visible and deterministic, but no concrete initial multi-list order
has yet been approved. First-match intentionally stops before potentially stronger
later hits, so priority settings must explain that tradeoff.

RBL connection research and usage constraints remain in `RBL-PROVIDERS.md`.
