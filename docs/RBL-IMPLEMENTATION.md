# Current operator workflow — 2026-12-01

The subsequent connector audit extends the SpamRATS Spam correction to NoPtr's
category-specific .37 control and exact access-only Mailspike BL/WL synthetic
profiles. Generic Mailspike controls contain test-only records rejected correctly
by ordinary mail decoding; no mail category or score is broadened. DNS reply
errors FORMERR/SERVFAIL/NOTIMP/REFUSED and other RCODE failures now remain valid
failed access observations instead of failing private-record validation. They
report DNS unavailable, do not pass activation and are not automatically retried.

Acceptance: 1,667 guarded Linux source tests, including all eleven connector
control contracts, multiple ZEN categories and IPv6 probes, strict mail scoring,
incomplete/extra/admin/wildcard controls and real UDP DNS error replies. Isolated
candidate access tests through the guarded lab's actual resolver pass PSBL,
SpamCop, IADB and both Mailspike lists; DNSWL access denial remains a failure.
Separately authorized read-only production queries confirm the SpamRATS category
controls, public-list replies and a DNSWL resolver SERVFAIL. No Spamhaus key was
configured there, so production DQS access was not tested. No production settings,
access records, services or mail queues were changed. These checks do not claim
that disabled providers were activated or replace installed SMTP acceptance.

SpamRATS Spam connection-test correction: use the RFC5782 category-specific
positive subject 127.0.0.38, requiring exactly 127.0.0.38, with the existing
negative subject 127.0.0.1. A read-only installed-resolver check confirmed these
responses; the generic positive subject returned both 127.0.0.2 and 127.0.0.38
and was rejected by the former test. Real-message reply decoding remains strict.
The correction passes 1,663 guarded Linux source tests, including actual UDP
control queries, activation gating and rejection of extra/administrative codes.
This is source-fixture acceptance, not deployment or installed SMTP acceptance
of this correction. The investigated production server was not changed.

The provider UI and installation workflow supersede the earlier explicit
Prepare/Apply/Restore presentation below. Settings -> RBLs contains one accordion
per provider. The later 2026-12-01 request removes the informational DNS accordion;
resolver details appear only with a failed provider connection. Keys, connection tests, scores,
priorities, access requirements and errors stay inside their provider. A single
Save changes queues connection validation and application. It reports saved,
queued, applied or failed distinctly and never retries a failed operation.
Passive decision results live in Review -> RBLs; raw inventory and replay
expressions are not an operator configuration screen.

Normal install/update registers a one-time conversion, retains saved choices and
converts when mail integration is available. Existing installed choices may be
imported only from verified category scores and a unique installed key. Missing
or ambiguous input stops conversion, preserves native delivery and identifies
needed provider settings. No update resets choices or reenables defaults. Fresh
installations retain the PSBL-only initialization. Provider access still requires
successful positive/negative controls through the actual mail resolver.

There is no public Restore operation or preference-version history. Save replaces
preferences. The current applied recipe remains necessary to interpret running
checks and historic decisions accurately; bounded ownership state still permits
uninstallation without altering unrelated or later administrator changes. None
of this retains historical signature generations.

Validation of this revised workflow: 1,661 guarded Linux source tests, 199 DOM
UI tests and actual native Hestia browser checks. Normal installed update retains
choices and native/vendor files. An enabled synthetic-DNS installed matrix passes
11 SMTP/IMAP scenarios through the single Save-to-apply operation, including
provider errors, first-match request suppression, DBL maximum once and selected
malware delivery. Cleanup saves the original preferences through the same normal
operation; it never invokes a public Restore endpoint. Synthetic controls prove
behavior, not a customer's provider entitlement or production deliverability.

The dated sections below are historical implementation evidence. Their previous
UI and migration instructions do not describe the current operator workflow.

# RBL implementation and review record

## Historical accepted implementation — 2026-12-01

Settings → RBLs now provides the administrator controls, access tests, migration
review, explicit queued Prepare/Apply/Restore, passive observations and separate
saved/applied state. Existing installations retain their legacy behavior until
explicit Apply. New installations attempt PSBL alone when mail integration and
its scanning prerequisites are ready; failure stops that initial attempt, and
manual choices supersede automatic setup.

Managed equivalent IP lookups run sequentially for the authenticated connecting
peer. A valid positive prevents later network requests and contributes its
greatest applicable category score once. Independent reputation, domain/URL,
content and antivirus checks continue. DBL checks distinct eligible hosts and
counts only the greatest DBL category contribution once per message.

The guarded complete source suite passes 1,652 tests. Controlled installed
integration tests cover actual DNS packet suppression and failure progression,
frozen decisions, native SMTP/IMAP delivery, selected malware tagging/delivery,
provider and broker outages, native Hestia authorization/UI, active update and
restart, changed-producer handover, fresh defaults and normal uninstall/reinstall.
Installation choices, unrelated native configuration and preexisting mail are
preserved. These controlled tests do not establish a provider subscription,
real-key entitlement, public resolver availability or production SMTP acceptance.
Each installation still needs its own authorized access controls and normal
runtime verification; errors contribute zero points and do not block delivery.

The dated sections below preserve intermediate development milestones. Their
then-outstanding checklists are superseded by this current acceptance status;
they do not describe the current activation surface.

## Historical initial implementation — 2026-11-30

On 2026-11-30 the implementation adds core components and native transition hooks:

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

The RBL evaluator now has an internal transition controller, applied-runtime
reader and per-message broker integration, described in the dated records below.
The Settings/RBLs surface and administrator draft/save/access/legacy operations
are implemented. Public Apply and full native/legacy migration reconciliation,
per-list current mail observations and lifecycle integration remain unfinished.
Updating this intermediate commit does not activate the new RBL chain.
Do not describe it as installed first-match protection. No production SMTP result,
provider access entitlement or real-key acceptance has been established by these tests.

`tests/test_rbl.py`, `tests/test_rbl_settings.py` and `tests/test_rbl_sa.py`
cover core DNS, draft storage and owned SpamAssassin restrictions. The current
111-test native integration subset also passes in a temporary guarded Ubuntu lab
workspace on Python 3.14.4. Tested cases include actual absence of later queries
after a positive, advancement after NXDOMAIN/SERVFAIL/timeout, one contribution
from a multi-category reply, rejected unknown/admin/error responses, wrong question
or transaction, CNAME ownership, deadline/query limits, missing keys/scores and
independent domain/reputation groups. These are core tests, not full SMTP acceptance.

## Integration requirements and remaining acceptance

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
   store has a verified runtime reader and draft/save/access browser endpoints;
   transition Apply actions still need integration. Keep secrets out of
   maintenance payloads, audit snapshots and account-facing decision details.
2. A complete migration preview for the current native lists, installed rule
   weights/restrictions and existing settings; activation/rollback-of-transition
   receipts and uninstall restoration must preserve independent administrator edits.
   This is configuration-transition recovery, not signature-generation rollback.
3. Settings -> RBLs with per-list accordions, public/key fields, eligibility and
   official links, enabled/requested/applied/access states, priority, safe Test
   access and visible queued/applied save results. Remove duplicate editable
   controls elsewhere while preserving general SpamAssassin settings.
4. Complete installed integration and acceptance of the implemented native
   delegation, peer/URI binding, malware coverage and frozen decision snapshot.
   Reconcile filtered native hard rejections and dependent composite rules in the
   migration preview; no automatic activation may bypass those unresolved cases.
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
The user also approved the initial IP-blocklist order: PSBL -> SpamRATS Spam ->
Spamhaus ZEN -> Mailspike BL -> SpamCop -> SpamRATS Dyna -> SpamRATS NoPtr. Only
enabled entries participate. Administrators can later reorder within the group.
First-match intentionally stops before potentially stronger later hits, so priority
settings must explain that tradeoff.

RBL connection research and usage constraints remain in `RBL-PROVIDERS.md`.


## Native delegation transport and packet evidence — 2026-11-30

`native_acl.render()` and `native_acl_runtime.prepare()` now accept an explicit
reviewed list of delegated native zones and a revision. Their default path remains
the legacy derivation. The owned local-recipient ACL excludes those exact entries,
including entries with native reply filters, from its normal, unknown and error
observations. Unrelated native entries and remote-recipient policy remain intact.
The renderer never edits `/etc/exim4/dnsbl.conf` or native source templates.

The C adapter stays on CSMAIL06 without an ACL delegation revision. With an
explicit revision it uses CSMAIL07 and sends that bounded native field over the
authenticated sealed-FD bridge. Old versions remain readable. The broker currently
preserves native delivery as an incomplete check for a delegation revision because
the activation-snapshot controller is not implemented yet; it cannot silently call
this partially installed state clean. This temporary gate must be replaced by the
verified immutable snapshot/evaluation path before activation is exposed.

`rbl_sa.py` renders owned deny directives for managed zones and any tighter
existing restrictions. It never clears unrelated policy or rewrites rule scores.
Its verifier requires the final effective parsed map, detecting missing base denies
and later more-specific allows. The returned configuration can contain private
query labels; it is not public UI/audit output. This component is not installed
into either daemon yet.

The private guarded-lab `lab_rbl_native.py` harness staged exact hashed current
sources in temporary storage and passed 111 tests without skips on Python3.14.4.
It compiled the adapter with the pinned cached APT Exim headers and strict compiler
flags, parsed a derived configuration with the installed Exim, and evaluated the
actual Exim filter expression. Two real Exim private-queue submissions reached an
authenticated fixture bridge: legacy and delegated revisions; a forged RFC822
revision header never supplied the native revision. No real mailbox was involved.

A separate unprivileged isolated SpamAssassin instance used a loopback DNS fixture.
Its baseline actually queried PSBL, an independent control list and a DBL URI rule,
scoring 6.7. With the owned delegation directives it sent only the independent
control query and scored 1.5, despite a pre-existing more-specific PSBL allow.
The first URI fixture lacked a registry boundary and did not issue the URI query;
adding the fixture's explicit TLD made the positive URI control meaningful. This
is packet evidence for DNSEval/URIDNSBL directives, not proof that the installed
native and ClamShield daemons have both adopted them. No service was restarted,
no system configuration was written and no public provider was queried.

Apache documents tightest-match DNS restriction precedence and notes exceptions
for some DNS consumers: [SpamAssassin configuration reference](https://svn.apache.org/repos/asf/spamassassin/site/full/4.0.x/doc/Mail_SpamAssassin_Conf.html).
Activation must therefore retain effective configuration/process proofs and real
installed packet acceptance, rather than assuming a nominal include controls every
plugin. The remaining requirements above remain active.


## Frozen message evidence and policy integration — 2026-11-30

`rbl_decision.Snapshot` freezes validated policy and private shared keys in
immutable encoded fields. Its repr and returned evidence never expose the keys.
`RblSettings.snapshot()` is root-only revision-bound draft preparation, not an
activation API or proof. Later Saves/key replacements cannot change a snapshot
already held by a message. No new browser endpoint is introduced by this step.

Evaluation requires the authenticated bridge's native revision/process metadata.
IP groups use only the external connecting peer. Local/authenticated submissions
and non-public peers do not query the inbound IP lists. IPv4-mapped peers normalize
to their actual IPv4 address; unsupported IPv6 coverage remains incomplete while
supported later providers can still contribute a confirmed finding. Independent
reputation and URI/domain checks continue after an IP match, under the same bounded
resolver/deadline. The resolver now distinguishes attempted queries from packets
actually sent; an exhausted budget is not recorded as a sent or negative check.

The user approved maximum DBL contribution once per message, while checking each
distinct eligible domain. Repeated links/domains cannot multiply that score.
Discovery is bounded at 20 unique subjects; missing/invalid/truncated subjects or
query failures remain incomplete, not clean. The verified MIME/URI subject producer
and its broker wiring remain outstanding; callers cannot substitute browser fields
or arbitrary Received headers for authenticated inputs.

Decision-time reports store actual selected order/category weights, peer scope,
domain discovery completeness, all positive/negative/error/skipped observations,
matched providers, one contribution per group and the frozen revision. Validation
rejects contradictory scores, extra/secret fields, missing checks, mismatched
subjects, access errors scored as hits and additional queries after a positive.
It validates historical evidence without consulting today's settings.

`mail_policy.evaluate()` accepts a trusted scanner's validated `rbl_report` and
stores it separately from native SpamAssassin contributions. Its single RBL total
is added once to the final score. Native rule scores/reports remain unchanged.
Bad or incomplete RBL evidence contributes no error penalty, marks coverage
incomplete, and does not erase independent confirmed malware or replace the
selected handling. Good reputation cannot bypass malware policy.

The guarded current-source native harness now passes 156 tests with no skips,
including real loopback DNS for the combined decision, root-private frozen draft
storage, actual mail-policy thresholds and a durable account-scoped decision
round trip after later policy changes. Existing private-queue Exim/adapter and
unprivileged SpamAssassin packet proofs also still pass. The new decision-only
suite passes 14 portable checks on Windows and skips its three Linux mail-policy
checks there; all 17 run in the guarded Linux subset. No shared service/config,
real mailbox, public provider or live server was changed. This is still not
installed SMTP/UI/lifecycle acceptance or an activated RBL setup.

## MIME/URI producer and independent malware checks — 2026-11-30

The owned `tools/rbl-subjects.pm` plugin now uses SpamAssassin's existing
`get_uri_detail_list()` API for decoded text/HTML, registered-domain boundaries
and configured URI exclusions. It runs from `parsed_metadata` under the normal
message-check deadline. Report generation reads the checked cache and does not
start DNS. Administrator-configured CNAME discovery remains SpamAssassin's own
behavior; no separate URL parser, page fetcher or provider lookup was added.

Only sorted unique eligible domains leave the producer, never URI paths/query
strings. IP-literal links are excluded from DBL; configured mailto/domain skips
are honored. More than 20 domains, truncated URI parsing and failed discovery
remain incomplete. Empty completed discovery is distinct from missing evidence.

Producer evidence binds the message to its policy revision, exact plugin source
digest, managed-zone digest and final effective DNS delegation map. Later tighter
allows invalidate that proof. A one-shot probe rule verifies the same loaded
revision/delegation without changing normal message scores. It is an activation
building block, not an activation command or an installed-process receipt.

The existing owned JSON report can carry this evidence. The authenticated native
REPORT client has an explicit revision/source-bound parser; legacy calls retain
their previous behavior. It rejects missing, duplicated, nonterminal or foreign
producer records. `Snapshot.check_discovered()` verifies that binding before any
RBL query, then retains incomplete discovery while evaluating available subjects.
Historical mail policy snapshots retain the detached subject evidence separately
from actual RBL contributions. No broker invocation or new Apply control is
exposed yet; its unverified-delegation fallback gate remains.

Scanner stages now retain independent results after a controlled engine failure.
In particular, failed SpamAssassin/reporting does not skip YARA and decoded MIME
attachments while time remains. All stages share the existing deadline; errors
remain incomplete, preserve confirmed malware and follow the selected handling.
Only controlled error class names are retained, not private exception messages.

The guarded current-source harness passed 219 tests without skips, including
actual source-archive/helper validation. Six real isolated unprivileged
SpamAssassin cases cover base64 HTML plus plain-text duplicate links, later
delegation override, 21 domains, no links, truncated HTML URI and discovery with
the ordinary URI rule disabled. Both native text and owned JSON parsers accept
only appropriately bound evidence. The reporting phase runs with network-send
methods disabled in the fixture, proving it does not initiate DNS.

The actual MIME-derived two domains then passed through the frozen evaluator and
loopback DNS: per-domain contributions 2.5 and 4 yielded total 4, with both domains
queried and no key in decision evidence. Existing real Exim private-queue ABI,
derived-config expansion and independent native SA packet controls still pass.
An initial fixture timeout was traced to SA dropping a custom DNS port for its
Net::DNS CNAME path, sending to unused loopback port 53. The fixture now explicitly
binds that path to the same loopback server; no production resolver change was
made. No shared service/config, public provider, real mailbox or live server was
touched. Installed dual-daemon activation, migration, root UI/actions, access
tests and SMTP/update/removal acceptance remain required by the full goal.

## Installed migration inventory — 2026-11-30

`tools/rbl-inventory.pl` invokes the installed SpamAssassin parser as
`debian-spamd`, separately for native preferences and the owned fixed no-Bayes
include. It lints without checking a message or sending DNS. The raw private
catalog contains parsed lookup definitions, all four installed score sets,
effective DNS restrictions/toggles and meta-rule dependencies. It can contain
keyed endpoints and must never become an HTTP/audit payload.

`rbl_inventory.collect()` checks root storage and source stamps around both
reads, also inventories the native Exim list file, and returns normalized
catalog identities, scores and review gaps without raw endpoints or keys. Exim
entries with exact supported filters produce private candidate delegation zones;
unsupported managed expressions require review and unrelated entries remain
unmanaged. The preview says `can_delegate`, not applied/delegated runtime state.
Collection does not write configuration, settings or service files.

Category mapping recognizes exact IP answers, bounded canonical URI numeric
ranges/masks, and simple anchored four-octet patterns. It verifies all documented
answer variants in a category, including DNSWL trust levels. Unsupported forms,
ambiguous shared lookup sets, multiple score contributions and partial-category
coverage are explicit review gaps, never guessed scores. Internal `__` rules
are meta inputs, not point contributions. An explicit installed zero remains zero.
Transitive meta dependencies are listed for migration review; this step does not
silently translate arbitrary content-dependent or negated composite formulas.

The proposed fresh policy takes the owned network/no-Bayes score set and selects
PSBL alone, retaining the other installed score sets in the review. Upgrade
proposals select nothing and do not overwrite saved settings. Missing optional
category weights must be reviewed before enabling that list. This constructor is
not an installer initialization path or an Apply operation yet. Parsed native
settings are also not proof that a running daemon uses them.

The shared alias catalog now includes public `sbl-xbl` and DQS ZEN component
zones for consistent inventory/delegation. It does not introduce new connector
modes. Excluded provider lists remain visible as unmanaged rule identities and
are not disabled by this inventory. Broader migration resolution and explicit
receipts remain required, including unsupported conditions and composite rules.

The guarded final-source harness passed 231 tests without skips. It ran the real
installed parser for both paths and found 57 directly mapped category weights,
with remaining missing/unsupported/ambiguous categories shown for review and
eight transitive dependent rules. A temporary candidate include changed PSBL's
four score sets to 1.111/3.123/2.222/4.567 and DNSWL Low to zero. The inventory
preserved those exact values and the fresh proposal used 3.123, proving the values
come from parsed configuration rather than hardcoded defaults. The candidate was
never installed. Twelve portable inventory tests pass on Windows. Existing real
Exim private-queue and SA packet/MIME proofs still pass. No installed config,
service, real mailbox, public provider or live server changed.

The full goal remains active: applied immutable receipts/process proofs and
broker invocation, complete migration review/actions, Settings/RBLs UI, access
tests and installed SMTP/update/removal acceptance are still outstanding.

## Applied snapshot verifier — 2026-11-30

`rbl_runtime.RblRuntime` can attest already-prepared delegation and publish a
separate root-private applied receipt. It does not publish configuration, restart
services, establish file ownership, test provider access or expose an Apply action.
The transition controller and broker wiring remain required. No installed runtime
has been activated by this step.

The real verifier requires exact native-list coverage, a byte-matching rendered
Exim policy, private mail-readable owned CF, the current producer source, stable
native/owned main processes, current rule/configuration stamps and APT package
identity. It checks final parsed DNS maps in both paths and probes both authenticated
scanner clients for the same revision/source/delegation plus the owned policy
canary. Incomplete discovery cannot attest readiness. A service/configuration
change between observations aborts publication rather than automatically retrying.

The receipt freezes policy and keys separately from later draft Saves. Loading it
requires authenticated native revision/process metadata and newly observed runtime
binding, followed by a second receipt check to catch a concurrent suspension. The
returned immutable Applied wrapper binds URI discovery to that exact producer.
An explicit suspend blocks new loads without deleting choices or changing mail.
Status exposes no keys, raw endpoints, file hashes or private process evidence.
These observations prove runtime binding only, not provider authorization.

Private draft/applied JSON now share descriptor-relative bounded atomic I/O with
two fixed allowed names. Null/non-object/duplicate-field records are invalid,
not absent installations to initialize with defaults. Existing storage protections
remain. `native_acl_runtime.candidate()` separates rendering from publication;
normal prepare still parses a temporary candidate before atomically publishing it.

The guarded current-source harness passed 247 tests without skips. New tests use
real root-private files and sealed snapshots with injected external service/report
observations for the positive activation path. They cover compare-and-swap races,
later key/score changes, actual loopback queries using the frozen old key, changed
runtime, absent delegation, missing native coverage, unsafe records, invalid
producer/revision/canaries and incomplete probes. These are not positive installed
dual-daemon activation evidence. The real verifier rejects missing prepared files
without changing any installed service/configuration. The new pure candidate also
rendered the lab's actual native source and passed installed Exim parsing without
publishing it. Existing real private-queue, SA packet and MIME controls still pass.

Still required by the complete goal: owned transition/restore receipts, migration
resolution/key adoption, controller/broker/lifecycle integration, root-authorized
Settings/RBLs, access/health controls and positive installed SMTP/UI/update/removal
acceptance. The broker's unverified-delegation fallback has not been removed.

## Owned transition controller — 2026-11-30

`rbl_transition.RblTransition` adds an internal Prepare/Apply/Restore transaction.
Prepare freezes a review token, draft revision, source/configuration stamps and
ownership identities; it does not change running services or active files. Apply
rechecks that exact plan, writes only owned plugin/delegation/derived-policy files,
validates both parsed DNS maps, restarts each scanner once, signals the existing
Exim service and invokes the applied-runtime verifier. A verified unchanged Apply
does not restart services. This is not yet exposed as a public/root application
action; provider-access gates, authorization and mail/lifecycle wiring remain
required before activation is offered.

Preparation checks candidate size limits and runs the installed Exim parser on a
private candidate before any global publication. Native input is rechecked before
policy publication, so a later native change stops instead of replaying old input.

The third private record, `rbl-transition.json`, has a fixed name and bounded
256 KiB journal. It contains no native configuration body or arbitrary mutation
target. Existing foreign targets and later administrator edits are refused.
Mutation uses the existing Linux no-replace rename primitive: a displaced entry
is preserved under a recorded capture name before validating its inode/content,
and publication cannot replace an entry appearing concurrently. Interrupted writes
can be observed or the known captured inode returned without replaying Apply.
Unrecognized captured entries remain for review. Unknown service-action outcomes
stop; failed Restore intent is not automatically retried. More recovery UI and
authoritative service-action reconciliation remain to be integrated.

Restore derives the current native policy instead of replaying an old template,
removes only matching owned files, retires the applied receipt and keeps saved
provider choices. Original native-policy permissions/group are retained. Canceling
an unapplied review does not restart anything. Both the delegation CF and RBL
native policy are private to their respective mail-service group (0640), because
generated deny/filter expressions can contain pre-existing keyed DNS labels.
Atomic writes support assigning the mail group before publication; other callers
retain their previous behavior. Runtime verification rejects a public delegated
policy.

The guarded current-source subset passes 265 tests without skips. Seventeen
transaction tests use real root-owned files, no-replace renames and private
journals with explicitly injected service/probe observations. They cover Apply
ordering, restore from current native input, unchanged/canceled actions, stale
reviews, foreign/symlink/hardlink/replaced targets, a file appearing at publication,
a modified displaced entry, interrupted replacement/deletion, permissions and
failure-without-retry behavior. No installed scanner restart or Exim signal was
performed by these tests. Existing packet/MIME/Exim and inventory proofs pass.

Read-only preparation against the actual lab refused its older policy. Its
installed renderer bytes exactly match main `672912f`, and that renderer reproduces
the installed policy byte-for-byte. The controller did not adopt or replace it.
A private current-source policy candidate then passed real Prepare against the
same read-only lab configuration, leaving global files and services unchanged.
This proves source-aware preparation, not installed Apply/Restore acceptance.

Still required: root actions/UI, access/health and eligibility gates, unresolved
migration cases/key adoption, controller/broker and startup/update/removal wiring,
uncertain-action recovery flow and positive installed dual-daemon/SMTP/UI/lifecycle
acceptance. This dated milestone predates the broker binding described below;
the complete goal remains active.

## Per-message broker binding — 2026-11-30

`rbl_mail.MessageRbl` replaces the temporary unconditional delegation gate.
The broker performs independent scanning before the additional RBL verification
and query stage, then evaluates one immutable RBL snapshot for the envelope before
applying each recipient's current policy. It does not query once per recipient.
Account/recipient identity rechecks and the existing durable custody path remain.
The content score and RBL contribution stay separate in recorded evidence. The
recipient score includes the RBL contribution once; DBL retains its maximum
single message contribution across distinct discovered domains.

The new CSMAIL08 adapter field carries only a unique terminal producer JSON record
from Exim's actual `$spam_report` variable. An early native score therefore stays
bound to that same native scan; a later rescan cannot retroactively authorize an
old score. RFC822 headers are not a source of this proof. CSMAIL01–07 remain
readable, but an older/unbound request during delegation receives an incomplete
check rather than reusing its potentially duplicated RBL score. The native
[spam ACL report](https://www.exim.org/exim-html-current/doc/html/spec_html/ch-content_scanning_at_acl_time.html)
is obtained through Exim's supported variables and local-scan API.

Every spam report used must prove the applied revision, producer and actual DNS
delegation. Missing/changed runtime or subject proof discards unbound spam scores
while retaining confirmed AV/YARA detections and the chosen malware action. A
resolver failure after valid proof keeps the verified content score, adds no RBL
points and marks coverage incomplete. Partial provider replies retain the actual
bounded decision report. No failure is presented as clean. Earlier native subject
evidence can still supply domains if the owned content scan subsequently fails.

SMTP reads of the draft/applied/transition lock are nonblocking. A busy lock
continues scanning and incomplete native delivery without waiting for Apply/Save.
The former three-second stage limit and reserved timing slices were superseded
on 2026-12-01: RBL work and native runtime observations now share the actual
Exim transaction deadline, without separate stage or per-query timers. libc's
resolver owns DNS retry/timeouts and TCP fallback from the server configuration.
BSMTP is classified as local submission rather than an
authenticated external peer; neither queries inbound IP lists.

The guarded subset passes 303 tests, zero skips, on Ubuntu Python 3.14.4. New
broker cases prove one actual loopback DNS request shared by two recipients,
single scoring, retained malware through missing/busy/partial runtime, old early
scores, no clean verdict and no invented custody on unavailable checks. Positive
runtime observations in these broker tests are injected; installed activation is
still unproved. Runtime/file/transition tests remain separate.

The strict current C build also runs through actual installed Exim against private
queues and a temporary loopback spamd fixture. Five transport cases prove legacy
compatibility, missing metadata, a real early native score/report, duplicate
producer records and a trailing nonblank footer. Only the valid terminal record
is transferred; sender-inserted proof headers have no effect. Each early native
test performs one REPORT call. Existing real SA packet/MIME and DBL maximum tests
still pass. No installed configuration, shared service, real mailbox, public DNS,
provider key or live server was changed or used.

Still required: authorized root actions and Settings/RBLs UI, meaningful provider
access/health and eligibility gates, unresolved native-filter/composite migration
and key adoption, startup/update/removal wiring, uncertain-action recovery UI and
positive installed Apply/Restore/SMTP/UI/lifecycle acceptance. Activation remains
unexposed until these requirements are implemented and proved.

## Settings surface and explicit access tests — 2026-11-30

Settings now has an administrator-only RBLs page. Its fixed server catalog
provides one accordion per supported list, native controls, requested switches,
category scores, within-group priority, purpose, access procedure, false-positive
or trust risk with its basis/source, registration/terms/guidance links and access
controls. Shared SpamRATS/Spamhaus keys have one field per provider; saved values
are never returned. IP accordions follow the actual saved priority. DBL and
positive reputation appear in separate groups. Save reports a saved draft and
does not claim runtime application. Requested, recorded applied and verified
runtime state are distinct; no Apply action is offered yet.

Existing SpamAssassin IP/URI switches, zone restrictions and Exim/SA observations
are consolidated here. Email and SpamAssassin provide navigation links. General
SpamAssassin thresholds/content overrides remain separate. Existing private keyed
zone restrictions are masked and retained server-side; their editor is read-only
until migration reconciliation. Unsupported legacy observations remain diagnostics,
not additional ready connectors. No new query endpoint/key adapter is guessed.

Root application operations reauthorize the current native administrator. Status
does not initialize settings. Explicit draft creation inventories installed weights
and initializes an upgrade draft with all lists unselected, preserving any
existing draft and key. The fresh-install PSBL default still needs installer
wiring. Save is revision-bound and audit records contain only the new revision.
The two public shared-key fields never expose old key fragments or hashes.

`rbl_access` runs fixed positive and negative controls through the same Resolver
implementation/configuration as mail checks: four seconds, eight wire queries
maximum and a durable one-minute per-list cooldown. No lock spans DNS work; no
background retry is started. The caller must attest eligibility/key authorization.
This attestation is not independent license verification. Tests freeze saved keys,
bind the draft revision and resolver identity, retain exact controlled reply/error
states and expire after24 hours. Changing settings/key invalidates the old result.
The `require()` helper also rejects a different resolver and stale/incomplete tests;
it is not yet wired into exposed activation because Apply remains unavailable.

Published operator controls override the RFC5782 interoperability controls:
SpamRATS Dyna uses127.0.0.36, DNSWL expects127.0.10.0, and DBL queries dbltest.com
and example.com under the selected DQS zone. Other IP lists use127.0.0.2 and
127.0.0.1 under the informational RFC5782 contract. This is not an invented
operator promise: missing/nonconforming controls fail verification rather than
claiming access. IPv6-capable ZEN also tests both documented mapped IPv6 controls.
Test results establish observed behavior at that time, not ongoing availability,
licensing, every reply category or malware coverage.

Those IPv6 controls exposed a genuine Python3.14 compatibility defect:
IPv4-mapped IPv6 `exploded` can contain a dotted suffix. DNSBL nibble names now
derive from packed address bytes, preserving exactly32 hexadecimal nibbles.
Actual loopback DNS tests cover all four ZEN controls rather than only a string
format assertion.

Legacy DNS saves queue only the edited DNS fields and an expected native revision.
Threshold/content saves likewise queue only content fields and their revision.
The worker reconstructs private preserved settings and checks the revision at
apply time, so keyed zone labels are not copied into maintenance payloads and a
later settings edit cannot be silently overwritten. Existing public status and
catalog output mask keyed query zones. These tests inject service actions; no
shared service was restarted.

Final guarded subset:324 tests, zero skips, Python3.14.4. Cases cover root tenant
and forged-role denial before I/O, administrator recreation during inventory,
preserved weights/defaults, masked keys/audits/tasks, stale revisions, cooldown,
negative-only/wildcard/access-error/unknown replies, fixed failures, expired tests,
changed resolver and actual IPv4/mapped-IPv6 queries. Eight changed PHP files pass
the installed PHP parser; the current RBL template renders without warnings and
returns no administrator UI for a tenant. JavaScript passes Node syntax checking.

Manual browser checks used lab-rendered source markup and an isolated local API
fixture, not installed Hestia/native CSS or real provider access. Observed cases:
11 accordions, all upgrade choices initially disabled, priority order, dirty-form
test refusal, explicit Save feedback, fake shared-key save, eligibility checkbox
not becoming an unsaved policy change, positive/negative test feedback, stale-test
label after another Save and duplicate-priority refusal. Local fixture servers and
the temporary browser tab were closed. Existing Exim/SA packet/MIME proofs pass.

Still required: Apply and access-gate wiring, complete native filtered-rejection
and dependent-composite migration/key adoption, per-list current mail health,
startup/update/removal/default initialization, uncertain-action recovery and
positive installed Apply/Restore/SMTP/native-Hestia UI/lifecycle acceptance. No
shared configuration/service, real mailbox, real key or live server was changed.

## Migration inspection and conservative meta replay — 2026-11-30

Settings/RBLs now has an explicit read-only Inspect current migration operation.
It inventories current native/owned rules, shows supported meta expressions and
native numeric return-code conditions, and compares installed category weights
with the saved draft. Use installed score in draft changes only the form; explicit
Save remains necessary. Long return-code filters are collapsed. The root operation
reauthorizes the current administrator and never initializes or applies settings.

The private SA inventory helper captures original expressions through parser-end
hooks before SA discards them. A bounded non-executing expression parser handles
the installed operator subset. Provider-only positive wrappers supply missing
category weights without adding their wrapper score again; internal __ inputs add
no points. Component Spamhaus aliases are limited to their own dataset. Eight
actual installed dependent expressions match Perl truth evaluation in57 fixtures;
the parsed inventory now maps58 category weights, including Mailspike zero-hour.

The new internal Replay component freezes a credential-free expression/weight plan
and derives provider inputs from a validated root first-match decision. Disabled,
skipped, failed, ineligible and unexecuted inputs remain unknown. A known negative
may support !LIST; a failed or skipped lookup cannot. Independent content can still
prove an expression even when another input is unknown. DBL positives across
several domains remain a single signal; incomplete discovery remains incomplete.
Replay emits a separate bounded adjustment and leaves original engine evidence
intact. Unsupported conditions, cycles, multiple dependent hits and missing weights
require review. The installed eight-rule plan compiles with25 content inputs and
nine provider inputs. This is not yet a bound per-message runtime correction:
trusted input collection/score-set validation, native rejection replay and broker
wiring remain required. URI-to-IP legacy rules and TXT predicate migration also
require reconciliation; unsupported rules must not be silently dropped.

Internal transition/apply attestation now requires current saved-revision access
controls before mutations/probes and again before receipt publication. All-off
settings need no resolver. A temporary internal safety refusal prevents a native
reject or mixed dependent rule from being discarded while replay is unfinished.
Public Apply remains unavailable. Service observations in positive transition
tests are injected and do not establish installed activation.

The system resolver reader now accepts Ubuntu systemd-resolved's two canonical
generated outputs owned by the service account, only through the root-owned /etc
link with checked directory/file ownership, permissions and descriptor identity.
Special files are opened nonblocking and rejected before reading. The actual lab
resolver configuration was read successfully without sending a DNS query.

Final manifest-bound guarded subset:350 tests, zero skips, Python3.14.4, plus
installed PHP lint/render, Node syntax, existing real Exim private-queue/ABI,
managed DNS suppression and MIME/DBL maximum proofs. Browser checks against the
isolated local API verified inspection has no Save/Apply side effect, proposal
adoption marks an unsaved draft, explicit Save feedback and compact256-code
filter presentation. This is not installed native-Hestia UI acceptance. Temporary
tabs/fixture servers were closed; no shared service/configuration or live server
was changed. Full remaining activation, health, lifecycle and installed acceptance
scope remains required.

## Message-bound meta evidence and policy integration — 2026-11-30

The owned producer can now emit optional schema2 URI envelopes with a bounded
replay record. Schema1 remains readable. The existing CLAMSHIELD-RBL/1 terminal
transport marker and8192-byte native bridge bound remain unchanged. Requests
contain only frozen plan hashes and rule identifiers. The producer records the
actual score set, engine total, ready hit counts, meta weights, hit events and
charged points through the existing check/hit hooks; it never starts DNS while
reporting. Internal __ rules have zero charged points. An unexecuted input is
null rather than a miss. A meta present only in the other service's configuration
is explicitly unavailable in this scope; it cannot satisfy that other scope's
binding. Oversized evidence becomes a fixed evidence-limit record rather than
truncated negative counts. No message text, URLs or query/key labels are exported.

Replay plans now round-trip through strict canonical validation. Uniform provider
predicates use compact category bindings instead of expanding DNSWL's reply table.
Corrections freeze the actual plan/evidence and can be checked without today's
settings. Original engine reports remain intact; an effective content score and
separate correction explain the final score. Prepare generates both engine plans
and one shared request; applied receipts bind their individual hashes to the
runtime proof. Verification requires both daemons' exact requested input/rule sets,
weights and original scores. Native content keeps its existing tenth-point metric.
Draft Saves do not replace a verified message's frozen engine plan.

The message broker verifies each applicable producer before issuing RBL queries,
then computes corrections once against the shared root result. Recipient policy
adds the correction and root contribution once. Missing plans, mismatched scores
or malformed evidence cannot use an unbound spam score. An unavailable system
resolver produces failed coverage with no network traffic, so !LIST rules are
still corrected on that path. Confirmed independent AV/YARA findings remain
available. Invalid SA metadata now excludes only that channel rather than hiding
independent malware/spam signatures; any remaining confirmed signature contribution
is shown accurately and follows the user's selected policy.

Final guarded current-source subset:366 tests, zero skips, Python3.14.4. Five
actual isolated SpamAssassin controls exercise normal evidence, unexecuted inputs,
other-engine-only metas, oversized evidence and changed weights. Normal replay
changes content4.101->2.301; the root PSBL contribution remains2.7 with one query.
At an explicit5.5 threshold, combined6.801 becomes5.001 and delivery replaces Junk.
The original report is byte-equivalent before/after policy evaluation. Oversized
evidence and a changed weight cannot be replayed. Both owned and native report
parsers accept the bound schema2 record, and actual Exim private-queue transport
forwards it exactly while rejecting duplicate/footer records. Packet-suppression,
MIME/DBL maximum, PHP lint/render and existing authorization checks remain green.
Service/probe observations in applied-receipt tests are injected; this is not an
installed Apply/SMTP acceptance result.

Public activation remains unavailable and the temporary native/mixed migration
guard is retained until complete reconciliation. Native filtered SMTP rejection,
URI-to-IP/TXT legacy predicates, key adoption, public reviewed Apply/Restore,
current mail health, lifecycle/default/recovery wiring and installed SMTP/native
UI/update/uninstall acceptance remain required. No shared service/configuration,
package, real message, provider credential or live server was changed.


## Native positive policy and per-recipient SMTP evidence — 2026-11-30

A frozen NativePolicy now reuses the root IP result for supported native Exim
reject conditions. It adds no query and no score. The supported = operator means
any listed return code matches; != means none of the listed codes match. Component
lists project the common reply to their own categories first; an empty component
answer never satisfies !=. Failed, skipped, invalid or administrative replies are
not positives. A provider disabled in the reviewed profile is explicitly disabled,
not an invented negative lookup. Independent native entries stay native.

The owned ACL observes native whitelist eligibility per local recipient and resets
its lists at MAIL. CSMAIL09 transports an authenticated eligibility vector alongside
the frozen revision and early SA evidence; protocols01–08 remain readable. Sender
headers cannot supply eligibility. Conflicting/unobserved recipient eligibility
remains unknown. Runtime receipts bind the exact native list file and frozen
operator/category plan; changed native filters require a new review.

The broker evaluates the shared root report once and reuses each eligibility
outcome. Managed recipients retain their selected handling. Only unmanaged native
handling uses a verified native positive for rejection; it cannot cancel a managed
sibling's delivery. Exact frozen native matches can enter existing mixed-recipient
custody while incomplete/forged matches cannot. Unknown native coverage cannot be
made clean by an unrelated clean SA result. An unmanaged recipient with no requested
AV/SA engine can run the authenticated peer check without starting a content scan;
domain discovery is then explicitly unavailable, not an empty clean discovery.
Requested content/malware checks continue normally.

The internal transition gate now validates both frozen engine plans, matching
native conditions and dependent-rule coverage instead of refusing every native
zone or mixed meta. Active unmapped legacy predicates still stop delegation before
file/service changes. Actual parsed configuration contains URI-to-IP ZEN checks
and a TXT SpamCop predicate that still need reconciliation; they are not silently
removed. Public Apply remains unavailable. Positive controller service/probe
observations are injected and do not establish installed activation.

Final manifest-bound guarded subset:382 tests, zero skips, plus strict native ABI
compilation, PHP lint/render, Node syntax, private Exim queue transport and existing
SA packet/MIME/DBL maximum evidence. Eight comparisons against actual Exim DNS-list
semantics cover multi-record =/!=, NXDOMAIN and SERVFAIL. The intentional safety
difference refuses a mixed legitimate/administrative reply even where a raw native
filter matches. Native policy reuse sends no additional query.

Two actual private SMTP transactions on one connection exercise the current C
bridge and owned ACL with two recipients. Native whitelist eligibility reverses
between messages after MAIL reset. Each message sends exactly one root PSBL query,
none to the later SpamCop/native managed lists, and keeps one2.7-point contribution.
A forged eligibility header has no effect. Messages are accepted only into an inert
private queue; this is isolated SMTP transport evidence, not installed Apply or
real delivery/custody acceptance. The trusted external peer is a restricted Exim
-oMa test simulation. Resolver tests use child-only private mount namespaces; the
host resolver fingerprint is unchanged before/after. No shared service/config,
package, real message, provider credential or live server was changed.

Remaining full scope: URI-to-IP/TXT legacy reconciliation, explicit masked key
adoption, public reviewed Prepare/Apply/Restore, per-list current mail health,
lifecycle/fresh-PSBL/recovery wiring and installed Apply/Restore/SMTP/native-Hestia
UI/install/update/uninstall acceptance. The goal remains active.


## Explicit installed-key adoption — 2026-11-30

Migration review can now inspect installed provider keys and explicitly adopt a
unique documented key into the saved draft. It recognizes exactly one key label
on the supported SpamRATS and Spamhaus DQS endpoints, including existing Spamhaus
component aliases. It never treats a public zone, nested hostname, RATS Auth/All,
unknown custom mode or a key-bearing query-deny restriction as an adoption source.
Only parsed rule endpoints and the native list file are eligible. A root-private
capture reuses the existing stable file/parser inventory; collect() still returns
only the safe public summary.

Review displays source scopes and list labels without raw keys, fragments,
endpoints or public key-dependent hashes. Its private0600 receipt contains only
opaque random provider tokens, administrator identity, draft revision, expiry and
a private source digest. The digest binds actual parsed sources and file identity.
No duplicate plaintext key is persisted by inspection. Adoption reparses current
sources and reauthorizes before a single atomic settings write. Stale, substituted,
conflicting, expired or replayed reviews cannot write. A different saved key needs
an explicit replacement action; the same saved key is unchanged. Other keys,
list switches, scores and order remain intact. Adoption never runs DNS, validates
entitlement or marks a provider applied; access results follow the new revision.

The administrator-only root actions and native-control UI are connected through
the existing CSRF/session bridge. The browser cannot choose a path, endpoint or
raw installed key. Unsaved UI edits block adoption instead of being overwritten.
The local unstyled PHP/browser fixture verified inspection, a conflicting provider
without an adoption action, the unsaved-edit refusal, reload and explicit saved-key
feedback with every list still disabled. This is source/UI evidence, not installed
native-Hestia theme or activation acceptance. The guarded source suite has389 tests,
zero skips; private evidence records actual installed discovery only as provider
counts/source labels. No real key was adopted or used in a provider query. Existing
private Exim SMTP, packet suppression, MIME/DBL and native predicate proofs remain
covered. The full goal remains active: URI-to-IP/TXT reconciliation, public reviewed
Prepare/Apply/Restore, current per-list mail health, lifecycle/fresh defaults/recovery
and installed Apply/Restore/SMTP/UI/install/update/uninstall acceptance are pending.


## Standard SpamCop TXT migration and visible subject gaps — 2026-11-30

The exact standard SpamAssassin check_rbl_txt predicate for SpamCop, with its
(?i:spamcop) notice marker, now has an explicit migration to the reviewed SpamCop
A classification (127.0.0.2). This does not implement arbitrary TXT/regex replay.
[Apache's standard rule](https://raw.githubusercontent.com/apache/spamassassin/trunk/rules/20_dnsbl_tests.cf)
and [SpamCop's operator lookup instructions](https://www.spamcop.net/fom-serve/cache/351.html)
document the two paths. The proposed change uses the actual connecting sender IP
in the shared chain and preserves all four installed score sets in the inventory.
It is identified in migration review before any Apply; old native configuration
is unchanged. Custom TXT expressions still require review.

Safe inventory rows now distinguish relay, URL host-IP, URL nameserver-IP and
URL-domain subjects. The UI lists active unmapped checks explicitly instead of
showing only missing/ambiguous category totals. URI-to-IP predicates are not
reinterpreted as sender-IP or DBL checks and still gate delegation. Apache's
[URIDNSBL documentation](https://spamassassin.apache.org/full/4.0.x/doc/Mail_SpamAssassin_Plugin_URIDNSBL.html)
explains these distinct lookups. No endpoint/key is added to the public inventory.

The guarded subset now passes391 tests, zero skips. Actual installed native and
owned parser results recognize the standard SpamCop migration, preserve scores
[0,1.246,0,1.347], and map59 category weights. Custom/foreign TXT forms remain
unsupported. URI host, nameserver and combined modes retain separate review gaps.
Existing native SMTP, packet suppression, maximum DBL and key/privacy tests remain
covered. No shared configuration/service, provider key/query or live server changed.
Public Apply remains unavailable. Remaining URI reconciliation, public transitions,
health, lifecycle/default/recovery wiring and installed acceptance remain required.


## Full URI hosts and bounded NS transport — 2026-11-30

The authenticated URI producer now emits schema3 host metadata alongside the
existing trimmed-domain view. Each hostname is bound to its registrable domain;
literal IP links have no domain and are never treated as sender identities or DBL
inputs. Paths/query strings are excluded. Host discovery has its own complete/
reason fields and20-host limit. Schema1/2 remain readable. Validators reject
foreign host/domain pairings, duplicate/unordered hosts, raw URLs, scoped IPv6 and
claims of complete host discovery after parser/delegation failure.

The native report marker and8192-byte bridge bound are unchanged. Producer output
stays within8000 bytes: oversized meta evidence becomes an explicit fixed failure,
then host/domain discovery can be reduced only with incomplete coverage. Domain
coverage can remain complete when the separate host view was truncated. This
makes later full-host/domain and URI-IP policy possible without exporting URLs.
It does not yet change root DBL subject selection or enable legacy URI-IP policy.

The existing fixed-system resolver now supports typed NS as well as A queries
with the same deadlines, server limits, record/compression bounds and shared
UDP/TCP query budget. NS answers must belong to the exact question/CNAME chain;
authority referrals and glue are not accepted as answered queries. Contradictory
NXDOMAIN/positive records, wrong question types/owners, cycles and malformed NS
RDATA fail visibly. The implementation follows
[RFC1035](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.3.11).
A bounded MessageResolver cache can reuse exact A/NS answers and failures within
one message, never globally. Cache hits do not consume another packet/budget.
This component is tested but is not yet inserted into the mail broker: frozen
URI policy and explicit cached-result provenance are still required.

Final guarded subset:399 tests, zero skips. Real loopback NS tests cover typing,
CNAME/multiple names, malformed replies, UDP-to-TCP fallback, resolver progression,
shared budget and per-message reuse without cross-message state. Actual isolated
SpamAssassin MIME/report controls retain four full hosts including a literal IP,
while preserving two trimmed domains.21 subdomains of one domain produce20 hosts
with incomplete host coverage and complete domain coverage. A payload of20 maximum-
length hostnames is reduced to18 hosts within the transport bound, explicitly
incomplete, while retaining20 complete trimmed domains. Native and owned parsers
agree on schema3 and the checked producer starts no DNS while reporting.

Frozen URI source/rule plans, full-host DBL semantics, URI-IP resolution/scoring,
meta/broker/runtime binding and the legacy migration gate remain unfinished.
Public transitions, health, lifecycle/default/recovery wiring and full installed
acceptance also remain required. No shared service/configuration, package, real
message, provider credential/public query or live operation occurred. Goal active.


## Frozen URI-IP evaluation and broker scoring — 2026-11-30

UriRules compiles the installed SBL/CSS URL host-IP and nameserver-IP A predicates
into a credential-free plan with all four installed score sets. Both/individual
host and NS modes remain distinct. Unknown TXT/regex/dataset-policy forms require
review; they are not reinterpreted as the SMTP peer. Operational reply predicates
are diagnostic only and add no points even if an installed rule assigned a score.
The proposed aggregation is the greatest matching installed URI weight once per
message; this must appear in the public migration review before activation.

The executor consumes validated full-host metadata, resolves at most four NS names
and eight A addresses per lookup, and shares bounded per-message A/NS/provider
answers between native and owned evaluations. It does not query a provider for
private/multicast/scoped literals. A/NS/ZEN observations keep actual queried flags,
truncation and controlled errors without storing keyed query names. Partial or
administrative replies remain incomplete and score zero. A confirmed independent
match may retain its selected weight despite other incomplete coverage. Frozen
result validation replays the recorded inputs without DNS or current settings.

Optional private runtime URI plans are bound to the applied engine proof and
verified producer/score set. The broker evaluates available owned/native scopes
against one message resolver. Managed policy validates the revision, selected
provider, hosts and actual score set before adding the URI contribution once.
Native handling retains its separate recorded contribution. URI binding/format
failure cannot erase the proven base IP result or independent AV/YARA evidence.
The controller does not yet prepare/promote these optional plans: its URI migration
refusal and unavailable public Apply remain in force.

DBL now uses full hostnames from schema3, honoring subdomain-specific listings;
[Spamhaus's guidance](https://www.spamhaus.org/faqs/domain-blocklist/) explicitly
supports full-host queries. Literal IP URLs remain excluded from DBL. Host
truncation makes DBL incomplete. Older schema1/2 evidence remains readable under
its original trimmed-domain interpretation; stored old results are not rewritten.

Final guarded subset:412 tests, zero skips. Actual installed native/owned parsing
produces six URI rules per scope. With actual SA MIME host evidence and loopback
NS/A/provider answers, both source plans score0.644; seven DNS requests include
one provider query, and the second plan sends no further requests. Results round-
trip through frozen validation and contain no key. A broker/policy fixture verifies
content1.5 + peer2.7 + URI2.4 =6.6 once, selecting Junk, with one shared provider
query and unchanged original content score. Forged URI points are excluded while
selected malware Tag remains effective. URI binding failure likewise preserves
base IP/attachment findings. Changed private URI plans fail the old runtime proof.
Actual MIME DBL evidence now queries three full hosts, retains per-host scores
4/2.5/2.5 and contributes4 once. Existing SMTP, key/privacy, meta and packet proofs
remain covered. No shared configuration/service or live operation occurred.

Remaining before public activation: wire URI plans into reviewed transition
preparation/apply/restore, preserve their baseline across the owned DNS-deny overlay,
resolve URI-dependent metas and differing native/owned URI-exclusion views, expose
actual URI contributions/proposed aggregation in review, then complete public jobs,
per-list current health, lifecycle/fresh defaults/recovery and installed acceptance.
The full goal remains active; this is not installed Apply/SMTP/lifecycle completion.


## Reviewed URI transition and distinct engine views — 2026-11-30

Transition preparation now freezes both URI plans and returns their safe proposal.
Its migration gate accepts only exact supported SBL/CSS URI names, subject modes
and weights covered by those plans. Other active legacy predicates remain review
errors; dependent expressions still pass their existing verifier. Apply passes the
reviewed URI plans into runtime attestation instead of dropping those checks.

For an already applied healthy runtime, preparation retains the original URI
baseline enablement. The owned query-deny overlay is delegation, not a new admin
opt-out. Rule names, predicates, modes and weights must still match. An old runtime
without URI proof, changed source or unhealthy proof requires explicit Restore
before preparing a different baseline. Runtime and source state are checked again
before publishing the review. Stored disabled choices are not reset to defaults.

Optional review bindings tie the token to its preparing administrator identity.
A recreated account/different administrator cannot apply that review. The queued
application layer must supply the live binding/callback when exposing these
operations. Authorization can be rechecked before mutations/service actions and
immediately before applied-receipt publication after probes. Revocation does not
publish an active receipt. Root-only unbound controller use remains available for
explicit installer/diagnostic flows; no public Apply API is exposed yet.

The message snapshot now keeps separate verified owned/native URI host views.
Each honors its own discovery exclusions and completeness; common peer/domain
checks reuse the original message evidence. Views are validated before any query
and receive detached copies, so one cannot alter the other's result. The broker
uses the appropriate report for each engine's score and correction. Query flags
refer to the original shared message query, not a second packet for another view.

Final guarded subset:420 tests, zero skips. Actual source-only preparation passes
the migration gate with six URI rules per engine, two native zones and no global
file/service changes, using the existing private current-source candidate because
the installed owned policy is the previously verified older renderer. This is not
installed activation. A real SA skip-domain fixture produces distinct source
views: owned DBL2.5 and native DBL4, with three total DNS lookups, preserving the
excluded host. Unit/broker proofs additionally share peer/domain observations,
refuse unbound views before packets, retain opt-outs under delegation, reject
changed URI rules, enforce reviewer generation and refuse publication after
revocation. Existing SMTP/URI/meta/key proofs remain green.

Public prepare/apply/restore jobs and UI, URI-dependent meta reconciliation,
visible URI contributions/proposed aggregation, current per-list mail health,
lifecycle/fresh defaults/recovery and installed acceptance remain required.
No shared service/configuration or live operation occurred. Goal active.

## Queued RBL review, Apply and Restore — 2026-11-30

The administrator API and Settings -> RBLs now expose Prepare RBL review,
Apply new RBL setup and Restore previous RBL handling through the existing
maintenance queue. All jobs use the initiating administrator's own account
identity, even while the panel is viewing another account. Global pending RBL
jobs prevent conflicting transition requests. Status/results are scoped to that
administrator generation; recreating an account does not reveal prior results.
Save/prepare do not activate the draft. Apply requires a current identity-bound
review token, unchanged draft revision and explicit acknowledgement. The worker
passes live authorization callbacks to Apply and Restore, including checks before
service actions and final runtime publication/retirement. Provider controls and
source bindings are checked again by the existing controller. Uncertain actions
remain review failures; the UI polls status but never repeats the operation.

The review projects only validated provider policy, priority, native return-code
conditions, dependent expressions and URI rule weights. Private native zones,
source fingerprints and provider keys stay in root storage. Payloads contain only
revision/token. Results contain only operation outcome/revision, not raw receipts.
Installed enabled URI rules are distinguished from effective use when their ZEN
profile is disabled. The proposed URL-IP aggregation is visible as one maximum
per message, separately from the already approved maximum DBL contribution.

Guarded current-source subset: 426 tests, zero skips; actual private Exim ABI/SMTP,
SpamAssassin discovery, loopback DNS and parser proofs remain green. New root API
checks cover tenant denial, minimal actor-scoped jobs, stale/forged tokens, explicit
acknowledgement, pending conflicts, key-free review projection, scoped results and
revoked authorization. Restore cannot mutate files/services after initial denial.
Service success in controller/worker tests remains injected. PHP lint/render and
JavaScript syntax checks pass.

The browser used a localhost source fixture with simulated API responses. It
verified Prepare, disabled Apply before acknowledgement, explicit failure without
retry, a subsequent deliberate success and Restore preserving the draft. The
final source review also shows disabled-profile URI rules accurately. This is UI
behavior evidence, not actual installed service activation or native theme proof.
No shared service/configuration/package change, public DNS query or live operation
occurred. Full installed Apply/Restore/SMTP/native UI acceptance remains required,
along with URI-dependent meta reconciliation, decision contribution presentation,
per-list passive mail health, bounded applied-record preflight and lifecycle/fresh
installation defaults/recovery/install/update/uninstall. Goal remains active.

## Applied storage preflight and frozen decision display — 2026-11-30

Preparation and Apply now check the complete frozen policy/engine plans against
the 64 KiB applied-record limit, reserving the entire permitted 32 KiB runtime
proof and timestamp overhead. Oversized but otherwise valid plans are refused
before owned-file changes, access queries, scanner restarts or runtime observation.
The runtime publisher repeats this check. Existing limits were not increased.
A draft changed during source preparation also invalidates the prepared review.

Show decision now presents the frozen RBL group contributions, per-subject/list
states, skipped-after-match entries, categories and incomplete coverage. DBL
candidates across hosts are visibly separated from the one message maximum.
URL host/nameserver IP rules likewise show their frozen candidate weights and
single maximum. Dependent-rule correction remains separate from the original
SpamAssassin score. Native evidence uses its effective-score label when shared
RBL evaluation was performed. Old records without RBL evidence are not rebuilt
using current settings. The existing following detail row still spans every column.

428 guarded current-source tests passed, zero skips. New boundary tests use valid
large URI plans to prove refusal before services/files, access calls and probes.
Actual private Exim ABI/SMTP, real isolated SA discovery/parser and loopback DNS
proofs remain green, including read-only current-source transition preparation.
Additional renderer data came from the actual broker/policy functions using real
loopback DNS and an injected applied-service receipt: positive score 1.5 + 2.7 +
2.4 = 6.6; provider-error case delivers incomplete with only content score 1.5;
DBL candidate scores 4/2.5/2.5 contribute 4 once.

A localhost browser harness ran the actual mail.js against these frozen results.
It verified the positive, provider-error and multi-domain DBL display, hide/show,
and a four-column detail row spanning all four columns (1260 of 1264 CSS pixels).
This proves source UI behavior, not installed Hestia theme/service activation.
PHP/source checks remain green; JavaScript syntax checked. No shared configuration,
service, package, public provider query or live operation occurred.

Remaining full scope includes URI-dependent meta reconciliation, per-list passive
mail observations, lifecycle/fresh-default/recovery behavior and installed guarded
Apply/Restore/SMTP/native UI/install/update/uninstall acceptance. Goal active.

## Per-list passive mail observations — 2026-11-30

Settings -> RBLs now shows decision-time mail observations inside each provider
accordion, separately from explicit access controls and applied/requested state.
The latest assessment and last evaluated provider result remain distinct: a later
skipped-after-match or inapplicable assessment does not erase the earlier provider
result. Both remain visible even with identical timestamps. Positive-with-incomplete,
negative, error, skipped and unknown states are not interchangeable. Domain checks
retain one maximum and visibly incomplete discovery. Owned and native discovery
views stay separate; an unrecorded engine source is labelled shared/unrecorded,
not invented as ClamShield. Revisions and UTC timestamps are preserved.

The collector requires a live generation-bound native administrator before and
after its query. It validates retained frozen reports and returns only aggregate
provider state, categories, reasons, timestamps and revision. No account, mailbox,
message content, sender/peer/domain address, provider key or keyed query is returned.
It performs no DNS or writes. Cleared decision records are excluded. Sampling is
bounded to 200 recently recorded candidates before the visibility filter, a
256 KiB detail cap, 2 MiB parsing budget and a 250 ms processing deadline. Limited,
oversized and invalid evidence is disclosed. Missing evidence remains unknown;
passive observations never confer current access or replace positive/negative tests.

440 guarded current-source tests passed, zero skips. Twelve new tests cover
unknown/no-DNS behavior, positive/negative/error distinction, skipped versus prior
evaluation, equal timestamps, incomplete DBL maxima, separate/native/unrecorded
views, stale revisions, invalid snapshots/dates, privacy, Clear visibility, row/
byte/time bounds and forged/recreated administrator denial. Existing Exim/private
SMTP, real SA producer/parser and loopback DNS proofs remain green.

Additional actual read-only lab evidence used a native administrator discovered
from Hestia roles and SQLite mode=ro/query_only, without Store initialization or
schema migration: 200 visible recent records / 309438 parsed bytes, bounded sample,
no invalid/oversized evidence and no new-runtime RBL observations. That is unknown
coverage, not a passed access test. A localhost browser harness then verified the
new accordion states from inert source-produced observations, including equal-time
skipped versus last failed provider evaluation, unknown/unattempted access, and
inactive revisions. This is source UI/query compatibility evidence, not installed
activation or native-theme acceptance. No shared configuration/service/package or
live operation occurred. Full goal remains active: URI-dependent metas, lifecycle/
fresh-default/recovery behavior and guarded installed acceptance remain required.

## RBL restoration before mail detachment — 2026-11-30

Disable now restores the owned RBL overlay while the native hook and both spam
scanners are still available, then holds the RBL transition lock before the mail
integration lock until detachment finishes. Prepared reviews are retired too.
A new RBL state appearing between restoration and lock acquisition refuses mail
detachment. An uncertain restore or untracked RBL files prevent changes to the
mail hook/services; the code does not delete foreign files or repeat a failed RBL
service action. Recovery of a committed disable uses the same restoration order,
and validates the mail journal before invoking any RBL operation. The root
uninstaller's existing detachment route therefore uses this same path. Saved
provider policy, credentials and a newer unapplied draft survive restoration.

502 guarded current-source tests passed, zero skips. The subset now includes all
existing mail integration tests, eight new RBL lifecycle/order tests and one new
real-private-storage restoration test preserving a changed saved key/draft byte
for byte. The new lifecycle tests use the real integration controller/journals and
an explicit fake RBL/service controller to check restore-before-drain/stop, review
retirement, uncertainty, a concurrent new state, untracked data, committed disable
recovery, invalid journal denial and root-uninstaller detachment. Those are source
controller proofs, not installed service interruption/Exim reload acceptance.
The private archive now includes the owned Exim service drop-in required by these
existing integration tests; an initial missing-fixture-file failure was corrected
in the test packaging rather than bypassing those tests. Existing actual private
Exim/SMTP, real SA/DNS/parser and read-only installed health proofs remain green.

Update handover is still required. It must preserve the frozen active record
separately from any newer saved draft; replaying Apply against the current draft
would activate choices the administrator has not approved. Ordinary package Exim
reload/startup currently regenerates the owned ACL without the applied RBL recipe;
that path needs integration with the handover/re-attestation. The RBL controller's
explicit reload already uses HUP without the package reload generator, so this
remaining issue must not be confused with that reviewed Apply/Restore step.
Fresh defaults, URI-dependent metas and full installed lifecycle/native UI/SMTP
acceptance also remain required. No shared configuration/service/package or live
operation occurred. Goal remains active.

## Native regeneration preserves the applied recipe — 2026-11-30

The owned mail-startup path now obtains RBL arguments from the frozen applied
receipt, never from a newer saved draft or prepared review. A controlled publisher
validates the generated Exim candidate first, then uses the existing RBL ownership
transaction to publish policy and record its new inode. A cleared RuntimeDirectory
policy can be recreated while unchanged owned scanner files/private receipts still
bind the intent. Foreign policy/scanner changes, busy or interrupted transitions
are refused. A compatibility failure clears only policy under known RBL ownership.
Prepared review tokens are invalidated during regeneration and are no longer
presented as usable Apply tokens. Default startup without RBL retains its ordinary
publication path. Final bytes, permissions and group must match the validated
candidate even when an internal controlled publisher is used.

Regeneration suspends the old runtime proof rather than treating a recreated file
as fresh service attestation. The old policy and keys remain frozen; a newer draft
is untouched. Ownership remains consistent so explicit Restore can still work.
Status retains the last applied selection while runtime is review, and labels it
awaiting verification instead of incorrectly claiming legacy handling or active
verified coverage. This is an intermediate lifecycle step: automatic one-shot
re-attestation of that same frozen selection is not wired yet. Until that required
step is implemented, regenerated runtime remains review/incomplete. This milestone
does not establish final ordinary-update/reload support.

514 guarded tests passed, zero skips. Twelve additional tests cover frozen versus
pending draft/review, consumed tokens/status, real private ownership regeneration
and Restore after missing policy, refusal of foreign/busy/interrupted state,
unapplied setup remaining inactive, owned failure cleanup, validated publication
order/bytes/group and actual startup call routing. Runtime/service observations
remain injected in controller tests; private files/receipts are real. Existing
actual private Exim ABI/SMTP, real isolated SA/DNS/parser and read-only installed
query proofs remain green. JavaScript syntax checked; a localhost source fixture
verified review state and opposite requested/last-applied choices without activating
the pending draft. It has no Hestia stylesheet and is not installed native-theme
or service-restart proof. No shared configuration/service/package/live operation.

Next required lifecycle work is durable one-shot re-attestation from the existing
applied record, keeping a newer draft independent and stopping on uncertain failure;
then controlled producer/code handover and fresh initialization. URI-dependent meta
reconciliation and full installed Apply/Restore/SMTP/native UI/install/update/
uninstall acceptance also remain in scope. Goal active.

### Native timing and authenticated local mail — 2026-12-01, version 1.15.2

This correction supersedes the earlier RBL-stage time slices. Production DNS
uses libc res_query with server retry/timeout/TCP policy. Exim's actual remaining
local-scan timer is authenticated in CSMAIL10; expiry keeps the original native
delivery incomplete and never authorizes uncertain private custody to resend.
Local and batched input without SMTP ACL evidence binds only after current
runtime verification; incoming-peer lists are ineligible, while independent
domain/content/attachment checks continue. Diagnostics retain bounded causes
without raw exception text, mail content or provider keys.

Validation distinguishes 1,680 guarded source tests (all pass, zero skips), real
Exim/C private-queue timer and custody tests, a real libc DNS namespace fixture,
and normal installed updates. Actual installed SMTP/local/bounce messages had one
complete decision and one delivery per recipient. A local EICAR control retained
the existing selected quarantine policy and was not delivered to the mailbox.
Existing frozen queue entries, native configuration, selections and the single
native clamd were preserved. No live server was changed. Earlier missing failure
causes are not reconstructed or relabeled.

## 1.15.6: selected RBLs do not need local runtime approval — 2026-12-14

This explicitly supersedes the earlier runtime-attestation design. Configured,
applied RBLs remain usable across service restarts and ordinary updates. There is
no per-message comparison against old daemon identities, configuration hashes or
release paths, no synthetic runtime probe, no suspension into runtime review and
no background or manual re-attestation operation. Provider reply decoding and
per-message score accounting remain independent of this removed global gate.

The saved selection format retains the applied provider choices, credentials,
priority, category scores and decision recipes. Reading an old schema-1 review
record discards its obsolete local proof; the ordinary installer persists the
new format without applying a newer draft or retesting unchanged credentials.
Access tests on an explicit Save remain provider diagnostics. Historical notices
are not deleted. An already queued obsolete reverify job only reports the saved
selection after the existing administrator authorization check.

Guarded-lab evidence: 1,673 source tests passed before the final targeted changes;
61 final runtime/transition/upgrade/setup and 21 control tests passed separately,
with no installed filesystem/service escape. Controlled DNS packets prove that
old review state still permits a positive SpamRATS result, first-match suppresses
the second IP provider and a provider error advances to its one contribution.
Saved keys, newer unapplied drafts, actual error-code semantics and source-path
changes are covered by those fixtures.

Installed acceptance began with 1.15.5, a schema-1 runtime review record, a stale
policy proof and a failed verification request. Normal 1.15.6 installation and a
repeat installation passed. Six incoming/authenticated SMTP messages across
installation, restarts of both SpamAssassin services and repeat installation each
produced a complete decision and exactly one IMAP delivery. Exim's running PID,
native configuration, original queue and the single native ClamAV were preserved.
The installed continuity baseline had no enabled provider lists; real first-match
and credential behavior above was tested in the controlled DNS source fixtures.
These are not live-provider access or inbox-placement claims. No live change was
performed. Public CI evidence is recorded separately in the development workspace.

## 1.15.7: disabled inputs in dependent rules — 2026-12-16

An explicitly disabled provider has no active rule hit. Correction schema 3 uses
zero for its leaves when evaluating dependent SpamAssassin content rules, including
transitive wrappers and explicitly disabled URL-IP tests. No provider request is
made and the frozen provider report is not rewritten into a negative DNS answer.
Previously, mixed rules such as KHOP_HELO_FCRDNS became unknown solely because an
unused DNSWL input was disabled, removing a content contribution and producing
RblMetaUnavailable despite complete selected checks.

Enabled DNS errors, ineligible subjects, skipped-after-match providers, incomplete
discovery and missing engine counts retain their previous unknown semantics.
There is no new approval gate, retry or change to delivery. Explicit provider
choices, scores and order are unchanged. Historical correction schema 1/2 records
are revalidated using their original semantics and are not rewritten on upgrade.

Regression coverage includes the real KHOP expression, disabled positive/negated
inputs, both native/owned engine views and final policy, URL-IP inactivity, zero
disabled-provider network requests and exact old-schema validation. Guarded and
installed acceptance results are recorded in the development workspace.

## 1.15.8: automatic and manual per-list DNS — 2026-12-16

Explicit Save/Test connection can choose a resolver per list. Automatic mode
tries the retained/system selection, then listening loopback DNS services and
configured upstreams. Candidates come from local configuration/listeners, not an
arbitrary public DNS pool or a network scan. Published positive/negative provider
controls must pass; a response, a negative for the server's own IP, or an access
denial alone is not success. Manual mode tests only the supplied IPv4/IPv6 address.

Requested modes and selected routes live in root-private settings. The applied
recipe freezes the selected routes separately from newer unapplied drafts.
Ordinary update/restart preserves them without provider tests or approval. A
separate diagnostic Test can discover a new draft route but does not silently
change the active recipe; the UI tells the administrator to Save to use it.
Each provider accordion contains its own controls and actual applied route.

Actual IP/domain/URL-IP RBL queries use that selection. Ordinary URI host discovery
continues through the system resolver. One message shares cached answers per
selected endpoint, with the original logical query-count bound and no speculative
queries after a first match. Schema-2 RBL decision reports retain decision-time
DNS routes; older schema-1 history still validates unchanged.

The small owned libc resolver shim is compiled into the application release by
the normal installer. It inherits native retries/timeouts/options and TCP fallback
and supports IPv4/IPv6 nameservers, without editing resolv.conf or DNS services.
No per-message resolver discovery, new time budget or runtime approval gate is
introduced. Failed provider queries add no points and remain incomplete while
native mail continues. The existing explicit Save rule remains: when no candidate
passes an enabled list's access controls, keep the previous active configuration
and report failure. Invalid manual IP addresses are rejected on Save.


## 1.15.9: test entered values and every discovered candidate

The provider Test button submits the displayed DNS mode/address and this
provider's key, including unsaved edits. An authorized root operation freezes a
private copy and uses the same probe implementation as Save. It returns a form
preview without writing settings, applied recipes or saved access receipts.
The UI labels that distinction, reports request failures inline and marks prior
results as previous on further edits. Legacy test records keep their date but no
longer borrow today's resolver address. The prior Save-first requirement is gone
for diagnostics; native delivery and activation behavior are unchanged.

Automatic explicit probes continue through all discovered candidates and retain
the first successful result/route. The returned attempt list includes success
and failure after that selection. Later failure does not invalidate a working
selection. Existing candidate/query-count bounds remain; no new query time limit,
per-message discovery, update proof or automatic retry is introduced. Manual
probes use only the entered numeric IPv4/IPv6 endpoint. Save remains required to
apply a choice and continues to preserve the old active recipe on failure.


## 1.15.10: positive and negative reputation sections

Settings groups provider accordions beneath Negative reputation and Positive
reputation headings. IP blocklists and domain checks belong to the negative
section; DNSWL, Mailspike reputation and ISIPP IADB to the positive section.
Labels distinguish Negative priority and Positive priority. Domain checking still
has its independent order/coverage semantics; these headings do not merge groups.
Mixed public providers show their different lists under each relevant heading,
without duplicating list controls or shared key editors. Accordion open states are
independent per section. The single Save reads all sections together and preserves
existing policy order, scores, credentials and DNS settings. Runtime is unchanged.
