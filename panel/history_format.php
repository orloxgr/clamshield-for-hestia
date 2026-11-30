<?php // Managed by clamshield; presentation only, original audit evidence is retained.
$cs_history_words=static function(string $value): string {
    $value=ucfirst(str_replace(['.','_','-'],' ',$value));
    return str_ireplace(['wordpress','spamassassin','yara','clamav','securiteinfo'],['WordPress','SpamAssassin','YARA','ClamAV','SecuriteInfo'],$value);
};
$cs_history_actions=[
    'rbl-reverify'=>'Verify existing RBL runtime',
    'rbl-prepare'=>'Prepare RBL review','rbl-apply'=>'Apply new RBL setup','rbl-restore'=>'Restore previous RBL handling',
    'signatures-update'=>'Update antivirus signatures','signatures-ingest-native'=>'Import native antivirus updates','rules-update'=>'Update YARA rules',
    'rules-install'=>'Install YARA rules','rules-forge'=>'Update YARA Forge rules',
    'rules-build'=>'Validate YARA rules','rules-activate'=>'Activate YARA rules',
    'spamassassin-save'=>'Apply SpamAssassin settings','rbl-legacy-save'=>'Apply existing DNS settings','mail-adapter-build'=>'Prepare email integration',
    'mail-integration-enable'=>'Enable email protection','mail-integration-disable'=>'Disable email protection',
    'mail-integration-refresh'=>'Refresh email protection',
    'mail-protection-enable'=>'Enable email protection','mail-protection-disable'=>'Disable email protection',
    'resources-save'=>'Apply scanner resource settings','signature-memory-measure'=>'Measure active signature memory',
    'website-engine-start'=>'Start website scanner','website-engine-stop'=>'Stop website scanner',
    'scan.queued'=>'Scan queued','scan.completed'=>'Scan completed','scan.partial'=>'Scan incomplete',
    'scan.failed'=>'Scan failed','scan.cancelled'=>'Scan cancelled','scan.cancel_requested'=>'Scan cancellation requested',
    'installation.scan_interrupted'=>'Scan stopped for update',
    'maintenance.queued'=>'Maintenance queued','maintenance.completed'=>'Maintenance completed','maintenance.failed'=>'Maintenance failed',
    'policy.saved'=>'Website scan schedule saved','policy.reset'=>'Website scan schedule reset',
    'policy.defaults_saved'=>'Default scan schedule saved','providers.saved'=>'Signature provider settings saved',
    'website.permissions_saved'=>'Website permissions saved','automatic.policy_saved'=>'Automatic protection settings saved',
    'mail.server_settings_saved'=>'Global email settings saved','mail.account_defaults_saved'=>'Account email defaults saved',
    'mail.account_defaults_reset'=>'Account email defaults reset','mail.permissions_saved'=>'Email permissions saved',
    'mail.policy_saved'=>'Email policy saved','mail.policy_reset'=>'Email policy reset',
    'mail.release_queued'=>'Email release queued','mail.deleted'=>'Quarantined email deleted',
    'mail.native_fallback'=>'Native delivery fallback recorded',
    'mail.body_purged'=>'ClamShield email copy removed',
    'mail.decision'=>'Email check result',
    'history.retention_saved'=>'History retention saved','history.retention_reset'=>'History retention reset',
    'history.server_saved'=>'Server history retention saved','history.server_reset'=>'Server history retention reset',
    'history.permission_saved'=>'History permissions saved','history.pruned'=>'Account history cleaned up',
    'history.server_pruned'=>'Server history cleaned up',
];
$cs_history_action=static fn($action)=>$cs_history_actions[$action]??$cs_history_words((string)$action);
$cs_history_labels=['domain'=>'Website','target'=>'Folder','path'=>'File','action'=>'Operation','operation'=>'Operation',
    'queued_action'=>'Operation','frequency'=>'Schedule','time'=>'Time','timezone'=>'Timezone','watch'=>'Monitor changed files',
    'scan_days'=>'Scan details retained (days)',
    'mail_days'=>'Email details retained (days)','event_days'=>'Events retained (days)',
    'maintenance_days'=>'Maintenance details retained (days)','allowed'=>'Permission granted','error'=>'Problem',
    'scanned'=>'Files checked','seen'=>'Entries inspected','infected'=>'Files with detections','detections'=>'Detections',
    'installations'=>'WordPress installations','modified'=>'Modified files','missing'=>'Missing files',
    'additional'=>'Additional files','unverified'=>'Unverified components','errors'=>'Errors','skipped'=>'Skipped entries',
    'first_observed'=>'First observation (UTC)','last_observed'=>'Last observation (UTC)','observed_fallbacks'=>'Recorded fallback events'];
$cs_history_technical_key=static fn($key)=>preg_match('/(^id$|_id$|identity|generation|revision|sha256|hash|digest|fingerprint|^replaces$|^replacement_job$|^finding$|^attempt$|^native$)/i',(string)$key);
$cs_history_clean=static fn($value)=>preg_replace('/(?<![a-z0-9])[a-f0-9]{32,}(?![a-z0-9])/i','[technical reference]',(string)$value);
$cs_history_value=static fn($value)=>is_bool($value)?($value?'Yes':'No'):($value===null?'Not recorded':(string)$value);
$cs_history_jobs=[];
foreach($data['jobs'] as $job)$cs_history_jobs[($job['owner']??$data['context']['owner'])."\0".($job['identity']??'')."\0".$job['id']]=$job;
$cs_history_summary=static function(array $event) use ($cs_history_jobs,$cs_history_action,$cs_history_labels,$cs_history_words,$cs_history_technical_key,$cs_history_clean,$cs_history_value): array {
    $detail=$event['detail'];$lines=[];$action=$event['action'];
    if($action==='mail.decision'){
        $outcome=$event['mail_outcome']??[];$result=$outcome['classification']??$detail['classification']??'';
        $lines[]='Result: '.(['clean'=>'No threats detected','spam'=>'Spam detected','spam_high'=>'High-scoring spam detected',
            'malware'=>'Malware detected','phishing'=>'Phishing detected','incomplete'=>'Check incomplete'][$result]??$cs_history_words($result?:'not recorded'));
        if(!empty($outcome['recipient']))$lines[]='Recipient: '.$outcome['recipient'];
        $status=$outcome['status']??'';
        if(in_array($status,['delivered','quarantined','deleted','native_failed','delivery_uncertain','source_unconfirmed','check_unavailable','rejected','deferred'],true)){
            $lines[]='Outcome: '.(['delivered'=>'Delivered','quarantined'=>'Quarantined','deleted'=>'Deleted from quarantine',
                'native_failed'=>'Delivery failed','delivery_uncertain'=>'Delivery unconfirmed','source_unconfirmed'=>'Acceptance unconfirmed',
                'check_unavailable'=>'Native delivery continued; ClamShield check incomplete','rejected'=>'Rejected','deferred'=>'Deferred'][$status]);
        }else{
            $handling=$outcome['action']??$detail['action']??'';
            $lines[]='Selected handling: '.(['deliver'=>'Deliver','tag'=>'Tag and deliver','junk'=>'Junk','quarantine'=>'Quarantine','reject'=>'Reject','defer'=>'Defer','native-fallback'=>'Native delivery'][$handling]??$cs_history_words($handling?:'not recorded'));
        }
        if($status==='delivered'&&($outcome['action']??'')==='junk')$lines[]='Selected handling: Junk';
        if(!empty($outcome['error']))$lines[]='Problem: '.$outcome['error'];
        return $lines;
    }
    if($action==='mail.body_purged')return [
        ['source'=>"ClamShield's stored original message was removed after all recipients finished.",
         'delivery'=>"ClamShield's stored delivery copy was removed after confirmed delivery."][$detail['kind']??'']??'A stored ClamShield email copy was removed.',
        'Mailbox messages are unchanged.',
    ];
    $job=$cs_history_jobs[($event['owner']??'')."\0".($event['identity']??'')."\0".($event['subject']??'')]??null;
    $domain=$detail['domain']??$job['domain']??null;
    if(is_string($domain)&&$domain!=='')$lines[]='Website: '.$domain;
    $subject=(string)($event['subject']??'');
    if(!$domain&&!$job&&$subject!==''&&!preg_match('/[a-f0-9]{32,}/i',$subject))$lines[]='Applies to: '.(['server'=>'Whole server','account'=>'Hosting account','rules'=>'YARA rules'][$subject]??$subject);
    if(array_key_exists('target',$detail)||$job){$target=$detail['target']??$job['target']??'';$lines[]='Scope: '.($target===''?'Whole website':$cs_history_clean($target));}
    if($action==='installation.scan_interrupted'){
        $lines[]='Stopped to install a ClamShield update. Previous scan coverage is incomplete.';
        if(!empty($detail['replacement_job']))$lines[]='A new full scan was queued automatically.';
    }elseif(!empty($detail['replaces']))$lines[]='Full replacement scan queued after the ClamShield update.';
    $walk=static function($values,string $prefix='',int $depth=0) use (&$walk,&$lines,$action,$cs_history_action,$cs_history_labels,$cs_history_words,$cs_history_technical_key,$cs_history_clean,$cs_history_value): void {
        if($depth>6||count($lines)>=12)return;
        foreach($values as $key=>$value){
            if(count($lines)>=12)break;
            if($cs_history_technical_key($key)||in_array($key,['domain','target','bytes'],true)||$value===null||$value==='')continue;
            if($key==='error'&&$action==='installation.scan_interrupted')continue;
            if(is_array($value)){$walk($value,$key==='counters'?'':$prefix.$cs_history_words((string)$key).' / ',$depth+1);continue;}
            if($prefix===''&&in_array($key,['seen','scanned','infected','detections','installations','modified','missing','additional','unverified','errors','skipped'],true)&&$value==0&&$key!=='scanned')continue;
            $label=$cs_history_labels[$key]??$cs_history_words((string)$key);
            $text=in_array($key,['action','operation','queued_action'],true)?$cs_history_action((string)$value):
                (in_array($key,['first_observed','last_observed'],true)&&is_numeric($value)?gmdate('Y-m-d H:i:s',(int)$value):$cs_history_value($value));
            $lines[]=$prefix.$label.': '.$cs_history_clean($text);
        }
    };
    $walk($detail);
    return $lines?:['No additional details recorded.'];
};
$cs_history_technical=static function($value,string $prefix='',int $depth=0) use (&$cs_history_technical,$cs_history_words,$cs_history_value): string {
    if(!is_array($value))return $prefix.': '.$cs_history_value($value)."\n";
    if(!$value)return $prefix.': None'."\n";
    if($depth>12)return $prefix.': Further nested evidence retained in the audit record'."\n";
    $text='';foreach($value as $key=>$item)$text.=$cs_history_technical($item,($prefix!==''?$prefix.' / ':'').$cs_history_words((string)$key),$depth+1);
    return $text;
};
$cs_history_actors=['clamshield-installer'=>'ClamShield installer','clamshield-maintenance'=>'Background maintenance',
    'clamshield-mail'=>'Email protection','clamshield-history'=>'History cleanup','clamshield-retention'=>'Email retention'];
?>
