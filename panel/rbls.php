<?php // Managed by clamshield; provider settings and a separate read-only Review view.
if (!$data['context']['admin']) return; ?>
<section data-page="rbls" hidden id="cs-rbls" data-token="<?=$escape($_SESSION['token']??'')?>" data-owner="<?=$escape($data['context']['owner'])?>">
<h2>RBLs</h2>
<form id="cs-rbl-form">
<div class="row cs-rbl-save"><button class="button" type="submit" id="cs-rbl-save" disabled>Save changes</button><button class="button" type="button" id="cs-rbl-refresh">Refresh</button><span id="cs-rbl-status" role="status" aria-live="polite"></span></div>
<div id="cs-rbl-providers"></div>
</form>
</section>
<section data-page="rbl-review" hidden id="cs-rbl-review-page">
<div class="row"><h2>RBLs</h2><button class="button" type="button" id="cs-rbl-review-refresh">Refresh</button></div>
<p id="cs-rbl-review-status" role="status" aria-live="polite"></p>
<div id="cs-rbl-review-results"></div>
</section>
<script><?php readfile(__DIR__.'/rbls.js'); ?></script>
