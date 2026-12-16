# ClamShield for Hestia

Project decisions consolidated on 2026-11-30. These are development requirements,
not a claim that every feature below is implemented or verified. Current explicit
user instructions take precedence. Discuss a requested design before implementing
when the user says that the conversation is discussion only.

## Git and evidence

- Work exclusively on `main`. Creating or pushing any other branch is forbidden.
  Commit and push directly to `main`; no feature branches, branch-based worktrees
  or pull-request workflows. Do not retain merged branches.
- The development workspace's `docs/GOAL.md` records the complete scope. Track
  evidence and remaining work in `docs/ACCEPTANCE.md`. Newer explicit decisions
  supersede conflicting older requirements; preserve the explanation of the change.
- Do not relabel unfinished requirements as non-goals or report plans as tested
  functionality. Distinguish source review, unit tests and actual installed tests.
- Keep operational records, credentials, raw account records, mail content and
  private evidence out of public commits. Do not force-add ignored private files.

## Hestia integration and operating boundaries

- Never modify existing Hestia panel files, vendor scripts, native templates or
  package-owned systemd units. Use owned integrations, supported APIs/CLI and
  supported drop-ins. Never repatch vendor files from update hooks.
- Installation, update and removal must be repeatable. Removal restores native
  operation while preserving later administrator changes and shared dependencies.
- Do development and integration testing in the guarded local lab. Use only its
  pinned SSH identity and verify `/etc/hestia-cache-lab-id` before operations.
  Coordinate shared-lab package transitions, snapshots and service interruptions.
- Do not deploy, change configuration, retry queued mail or interrupt services on
  a live server without a separate explicit, scoped user instruction. Live
  read-only investigation also requires explicit authorization. Past permission
  for one operation is not permission for unrelated operations.
- Do not expose secrets or raw account records in tool output or public evidence.

## Engines, signatures and resources

- Use Ubuntu APT ClamAV and YARA. No forks, local engine builds, bundled YARA-X
  or independent engine updater. Engine updates and rule-data updates are separate.
- Reuse Hestia's single native ClamAV service. Do not add permanent ClamShield
  ClamAV instances. Reserve scan capacity for email under website load.
- Load the union of selected signatures while enforcing separate website/email
  choices using verified provenance. An ignored hit must not hide a later relevant
  hit. Unknown or ambiguous provenance must not become a clean verdict.
- Engine-wide allowlists/ignore data and phishing data without attributable hits
  have a common server-wide selection. Normal install/update reconciles the union
  of already-selected special databases without requiring an extra flag; preserve
  other choices, credentials, schedules and disabled providers.
- Recommended defaults apply to new installations only. Existing installations
  retain choices on update; provide an explicit Recommended defaults action.
  Show false-positive risk and do not enable high-risk sources by default.
  New heuristic sources require manual review unless explicitly opted into actions.
- Retain one active ClamAV signature generation. No historical generations or
  signature rollback. A temporary candidate exists only for update validation and
  activation. Keep the active set on failure; safely retire old data after readers
  finish. Do not move unbounded retention into caches or catalogs.
- Deleting owned signature storage must be recoverable through the normal update
  flow without reinstall, preserving provider choices and credentials. Validate
  path ownership and permissions before recreation; foreign files are not garbage.
- Use the label `Revalidate and activate cached signatures`. This validates cached
  data; it does not download updates or require hourly manual activation.
- Signature updates never schedule website rescans. The post-update/signature-update
  recheck feature was removed; cancellation must not recreate the same scan.
- Measure actual RAM, reload peaks and disk/catalog costs. Configured limits are
  not measurements. Keep exact provenance without retaining full old catalogs.

## Email delivery and decisions

- Honor the selected malware, phishing and spam policy, including delivery of
  detected malware when the user selected delivery. Use the appropriate subject
  tag when selected; never silently substitute rejection or quarantine.
- Scanner/broker outages, DNS errors, timeouts, update windows, capacity and missing
  databases must not prevent native delivery due to a ClamShield check failure.
  Preserve exactly-once custody/delivery and mark the check incomplete, not clean.
- Do not impose independent hardcoded timeouts on mail scanning, RBL/DNS checks
  or the ClamShield broker/adapter. Honor the existing native resolver/engine/MTA
  configuration and explicit administrator settings; do not silently shorten them
  with per-query or per-stage budgets. A ClamShield adapter's own timeout is not a
  native Exim timeout. Do not copy native defaults into new fixed constants or
  disable native safeguards. Any required native-limit coordination must preserve
  delivery and exactly-once custody and be verified in the guarded lab. The
  2026-12-01 decision supersedes earlier ClamShield-specific mail time budgets.
- DNSBL access denials, invalid keys, quotas, DNS failures and administrative
  notices contribute zero spam points. Interpret provider-specific reply codes;
  an arbitrary DNS answer is not a listing.
- Preserve the actual decision-time rules, contributions, thresholds, policy and
  data versions. Never reconstruct an old verdict from current settings.
- SPF/DKIM/DMARC pass or a reputable service is not a blanket malware exemption.
  Do not create broad exceptions by treating the current server as a clean baseline.
- Email review should show one useful result per message/recipient and the outcome,
  including whether cleaning occurred. Internal custody, reinjection and temporary
  copy cleanup events belong in technical diagnostics, not many user-facing reports.
- Distinguish cleanup of ClamShield's retained copies from deletion of delivered
  mailbox email. Provide the requested Deliver anyway action for retained mail
  through the normal authorized delivery flow.

## RBLs: agreed design

- Consolidate RBL/URIBL/DNSWL controls and access diagnostics under
  `Settings -> RBLs`. Remove duplicate editable controls elsewhere; navigation
  links may lead here. Keep general SpamAssassin thresholds/settings separate.
- Each provider has one accordion containing its lists, Enable/Disable controls,
  shared credential, connection test, category scores, priority, access requirements
  and actionable errors. The 2026-12-01 removal supersedes the shared DNS accordion:
  show resolver details only with failed provider connection diagnostics. Outside
  accordions show only the Save/Refresh bar and its result; no migration panels, raw SpamAssassin
  expressions or passive observations. Keep passive results in Review -> RBLs.
- Include only the confirmed public or key-based connection modes documented in
  `docs/RBL-PROVIDERS.md`. A documented connection is not an implemented adapter,
  verified current access, a free-use entitlement or guaranteed detection.
- Show false-positive risk with its basis; do not invent precision or provider
  guarantees. Do not enable high-risk checks by default. A policy/dynamic-IP
  listing is not proof of malware.
- Core provider coverage: SpamRATS key mode, Spamhaus ZEN/DBL DQS key mode and
  eligible DNSWL public mode. Confirmed public alternatives may be offered disabled
  and optional; do not activate every available list merely because it exists.
  Do not expose guessed endpoints, generic API-key fields for IP-authorized services
  or providers whose actual connection procedure remains unverified.
- Support sequential first-match evaluation for overlapping IP blocklists, with a
  deterministic, visible priority order. Check the next enabled list on a valid
  negative or provider failure. Stop after the first valid positive for that same
  authenticated connecting IP and scoring group; add one contribution for the group.
- Actually suppress later network requests. Running all queries and subtracting
  scores afterwards does not implement first-match behavior. No speculative parallel
  queries to later lists in this group. Reuse validated results within the decision.
- Prevent native Exim and SpamAssassin from independently repeating or scoring the
  same managed lookup. Integrate via supported owned mechanisms without patching
  Hestia/vendor files. Preserve unrelated administrator configuration.
- Do not query SpamRATS using arbitrary Received headers, From-domain A records,
  link-host IPs or authenticated submission clients. Its inbound lists assess the
  actual external connecting mail server. RATS-Auth is a separate authentication
  protection design, not an inbound spam-list checkbox.
- First-match stopping applies to equivalent checks of the same subject/group.
  Continue independent domain/URL, attachment and content checks. Good reputation
  must never skip malware scanning. Do not promise zero overlap between datasets.
- Capture positive, negative, error and skipped-after-match states accurately.
  Failed/unattempted checks are not clean. Errors do not add points or block
  delivery; absence of a provider response is not proof that access works.
  Unsupported IP families are unavailable coverage, not negative results. Decode
  all records in a provider's reply before selecting its single contribution;
  first-match between providers does not mean ignoring later records in one reply.
- Protect stored keys, mask them in UI/reports and redact keyed DNS names from
  logs/evidence. Bound query count, honor native/admin timeout policy, and respect
  DNS TTL and provider terms; do not introduce separate RBL time limits.
- Activation requires meaningful positive/negative access controls where published,
  exact response-code handling and actual guarded-lab proof. Verify that a later
  provider receives no query after a positive, negative/error advances correctly,
  a match is scored once and selected mail delivery survives provider failures.
- Preserve installed category scores. Within the first matched IP blocklist,
  count the greatest applicable category score once. SpamRATS Spam starts at +2;
  Dyna/NoPtr start disabled. Do not replace installed scores with a uniform preset.
- New installations start with PSBL alone. Other lists start disabled; keyed lists
  require a configured authorized key and access validation. The 2026-12-01
  decision supersedes explicit Prepare/Apply migration: installation/update performs
  the one-time conversion, preserving existing choices and native uninstall data.
  A single Save changes operation validates connections and applies the selection;
  failures remain visible and are never automatically retried. Never reset choices.
- Do not expose RBL Restore or retain previous saved preference versions. Save
  replaces the preferences. Keep only the current applied decision recipe, bounded
  transition state and native ownership/baseline data needed for safe removal;
  these are not user-facing rollback or signature-generation retention.
- For DBL URI/domain checks, inspect each distinct eligible discovered domain,
  but add only the greatest DBL category contribution once per message. Repeated
  links, multiple domains and combined reply categories do not multiply DBL points.
  Bounded or incomplete discovery/query coverage must remain visibly incomplete.
- The approved initial IP-blocklist order is PSBL, SpamRATS Spam, Spamhaus ZEN,
  Mailspike BL, SpamCop, SpamRATS Dyna, SpamRATS NoPtr. Only enabled lists take
  part. Allow reordering within the group and show that later stronger matches
  are intentionally not queried after the first match.

## Website review, WordPress and action safety

- Enforce hosting-account authorization in the root bridge and every query, not
  only the UI. Never trust browser account/role/path/job IDs. Recreated accounts
  must not inherit the former account's data or permissions.
- Treat symlinks, special files, hardlinks, replaced directories and concurrent
  changes as hostile. Bind destructive actions to detected content, retain action
  state and reversible backups. Signature rollback removal does not remove repair
  undo. Never call an incomplete scan clean.
- Merge WordPress integrity into WordPress recovery. Analysis compares with the
  installed core/plugin/theme versions and never removes or changes website data.
  Cleanup options describe proposed actions, not immediate removal.
- Repair can use the newest repository version or the same installed version when
  available; explicitly selected versions/trusted vendor references remain distinct
  from the installed-version analysis baseline. Explain the actual repair target.
- Missing/invalid repository checksums, unavailable premium/custom references and
  standalone files are unverified, not proof of malware. Explain what the user can
  do. A policy finding is not a signature-confirmed infection; ordinary media must
  not be proposed for removal merely because it is inside uploads.
- Use account and website selectors for recovery, action filters, pagination,
  Select all, clear selected/clear list where appropriate and cancellation/progress
  for analysis. Explain what reviewing selected changes will actually do.
- Review lists need filters, pagination and left-side selection checkboxes. Keep
  `Delete Quarantine Files` separate from `Clear All Findings`; clearing records
  must not silently delete retained content or remove restore/release capability.
- Scan history supports pagination and clearing non-active scans; clearing history
  does not cancel or erase running work.

## UI, history and notifications

- Use Hestia native buttons, selects and form controls. Do not override the theme.
  Owned CSS handles application layout and specific data presentation only.
- Use `On-Demand Actions` and `Cleaning` for the requested navigation labels.
  Merge activity visibility into History and give update history a dedicated tab.
  Provider update scheduling, update status and activation controls belong in Updates;
  provider/database selection belongs in Settings. Do not duplicate editable controls.
- Use the same compact second-level navigation typography across On-Demand
  Actions, Review, Updates and Settings; retain native control appearance/padding.
- Show a visible, accurate result for Save actions, including queued versus applied
  state and failures. A rendered checkbox does not establish runtime activation.
- Expanded Show decision/Technical details content occupies a following table row
  spanning all columns. Keep normal rows compact and text wrapping readable.
- Separate ClamShield notifications and Hestia bell notifications. Clear actions
  must coordinate the corresponding owned records. If a bell operation fails or is
  uncertain, expose the error and stop automatic retries; do not create a loop.
- Keep existing clear controls in their proper location. Add a navigation button
  from Notifications to them instead of moving or duplicating the controls.
- Do not silently prune historical warnings as a substitute for the user's Clear
  action. Fix the source of unwanted notifications instead.


## Use selected RBLs without local runtime approval — 2026-12-14

The user's explicit decision removes the global ClamShield RBL attestation gate.
Enabled/applied RBLs remain usable across daemon restarts, policy regeneration
and ordinary updates. Do not suspend them into review, require a saved PID/file
hash/canary receipt, queue re-attestation or ask the user to reapprove an unchanged
selection. This supersedes older requirements for local runtime attestation.
Previously applied schema-1 review records retain their exact choices, keys,
scores, priority and decision recipes; normal update discards the obsolete proof
without applying a newer draft, retesting provider access or resetting choices.

Evaluate real provider answers, including exact error-code decoding, zero points
on errors and progression to the next provider. Preserve first-match request
suppression, one contribution per group and independent content/malware scans.
Per-message sender identity and score accounting remain tied to the actual
message; they are not a global permission to run configured RBLs. Provider tests
remain diagnostics/on an explicit Save, never an update/restart approval gate.
Do not delete historical notices as a substitute for the user's Clear action.
Publish the fix on main for user installation; no live deployment is authorized.


## Per-list DNS resolver selection — 2026-12-16

User approved automatic selection on explicit RBL enable/Save/Test, with a manual
IPv4/IPv6 override inside each list's provider accordion. Candidate order is the
retained selection/system resolver, listening local DNS services, then configured
upstreams. No arbitrary public DNS fallback or network range scan. A candidate
must pass published positive/negative provider controls; testing originates from
the actual server, not from a fixed assumption that its own IP is listed.

Persist selected routes in the applied recipe. Normal mail uses those routes,
without discovery, background reapproval or automatic route switching on errors.
Updates/restarts retain routes. Tests and mail share the same native libc transport
policy; no new mail/DNS timeouts. First-match suppression, provider error decoding,
zero points on failures and native delivery continuity remain mandatory.

User explicitly requested disclosure of blockers. Existing explicit Save behavior
remains: invalid manual addresses are rejected; if no candidate passes access
controls for an enabled list, the new recipe is not applied and the previous
active recipe remains. No failed provider test, resolver outage or stale access
test may block native mail or suspend a previously applied selection on update.
Publish on main after guarded source, UI and installed lab tests; no live change.

The pre-existing one-minute repeated-test cooldown applies only to the same
unchanged revision. A corrected resolver/key Save must be testable immediately.
This restriction is confined to the explicit Test action and never gates mail.


## Test the displayed DNS settings — 2026-12-16

The provider Test button must query the DNS mode/address and provider key shown
in the form, including unsaved edits. Do not require Save before Test, silently
use the old saved endpoint, or leave an old result beneath the button when the
request fails. Testing shown values is diagnostic only: do not save preferences,
change the applied recipe or replace saved access receipts. Save remains the
explicit action to persist/apply the choice. Show fresh results/errors beside
that provider's button and mark prior results as previous when inputs change.

Automatic explicit tests evaluate every discovered candidate, including candidates
after the first success, and display each result. Keep the first working route;
a later candidate failure must not invalidate it or block mail. This expands
explicit diagnostics only: no extra mail-time queries, timeout, update/restart
approval gate or automatic settings changes. Preserve historical tests and do not
attribute a legacy test to today's resolver if its endpoint was never recorded.


## Positive and negative RBL sections — 2026-12-16

Settings -> RBLs separates Negative reputation and Positive reputation visually,
with provider accordions inside each section and labelled independent priorities.
The two section headings are permitted outside provider accordions by this newer
explicit user decision. Mixed public providers can have their different lists in
both sections; each editable list and shared credential is rendered only once.
Keep one common Save/Refresh bar. Preserve installed scores, choices, credentials,
DNS settings and exact priority orders; grouping does not change scoring/runtime.
