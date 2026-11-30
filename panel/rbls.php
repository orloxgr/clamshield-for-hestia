<?php // Managed by clamshield: one administrator location for DNS reputation.
if (!$data['context']['admin']) return; ?>
<section data-page="rbls" hidden id="cs-rbls" data-token="<?=$escape($_SESSION['token']??'')?>" data-owner="<?=$escape($data['context']['owner'])?>">
<h2>RBLs</h2>
<p>IP blocklists, domain checks and positive reputation. Your email policy chooses how to handle the resulting score. Provider errors add no points and never stop delivery because a check is unavailable.</p>
<div class="row"><button class="button" type="button" id="cs-rbl-refresh">Refresh status</button><span id="cs-rbl-status" role="status" aria-live="polite"></span></div>
<div id="cs-rbl-runtime"></div>
<div id="cs-rbl-legacy"></div>
<h3>New RBL setup</h3>
<p>Overlapping IP blocklists run in order and stop at the first match. A later list may have a stronger match that is intentionally not queried. Independent domain and antivirus checks continue. DBL adds its greatest category score once per email across all distinct discovered domains.</p>
<button class="button" type="button" id="cs-rbl-create" hidden>Create draft from installed scores</button>
<form id="cs-rbl-form" hidden>
<div id="cs-rbl-credentials"></div>
<div id="cs-rbl-lists"></div>
<button class="button" type="submit">Save RBL settings</button>
<p id="cs-rbl-save-status" role="status" aria-live="polite"></p>
</form>
<div id="cs-rbl-transition" aria-live="polite"></div>
<details><summary class="button cs-disclosure"><i class="fas fa-caret-right cs-disclosure-icon" aria-hidden="true"></i>Migration review</summary>
<button class="button" type="button" id="cs-rbl-review-refresh">Inspect current migration</button>
<button class="button" type="button" id="cs-rbl-key-review" hidden>Find installed provider keys</button>
<div id="cs-rbl-key-review-result" role="status"></div>
<div id="cs-rbl-review"><p>Inspect current native rules and compare their category scores with your saved draft.</p></div></details>
<details><summary class="button cs-disclosure"><i class="fas fa-caret-right cs-disclosure-icon" aria-hidden="true"></i>Observed DNS responses</summary>
<p>Passive native Exim and SpamAssassin observations are separate from explicit access tests. No observation means unknown. A response does not establish provider eligibility or complete scanner coverage.</p>
<button class="button" type="button" id="cs-rbl-diagnostics">Show observations</button><div id="cs-rbl-observations" role="status"></div>
</details>
<p><a href="#settings/spamassassin" data-tab="spamassassin">SpamAssassin thresholds and content rules</a> · <a href="#review/history" data-tab="history">Configuration history</a></p>
</section>
<script><?php readfile(__DIR__.'/rbls.js'); ?></script>
