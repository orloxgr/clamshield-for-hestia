"""Asynchronous provider updates; HTTP requests never wait for downloads or reloads."""
import fcntl
import json
import os
import socket
import sqlite3
import subprocess
import time
import uuid

from .errors import ClamShieldError
from .signatures import Signatures


class Maintenance:
    def __init__(self, settings, store, hestia):
        self.settings, self.store, self.hestia = settings, store, hestia
        self.worker = f'{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex}'

    def once(self):
        self.settings.prepare()
        with (self.settings.state / 'maintenance.lock').open('a+b') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return {'busy': True}
            from .rbl_install import RblInstall
            try:
                installation=RblInstall(self.settings);installed=None
                if installation.status() and installation.status()['state'] in ('pending','attempting'):
                    with self.store.connection() as db:
                        rbl_pending=db.execute("SELECT 1 FROM maintenance WHERE action IN ('rbl-prepare','rbl-apply','rbl-restore','rbl-reverify','rbl-configure') AND status IN ('queued','running') LIMIT 1").fetchone()
                    if not rbl_pending:installed=installation.once()
            except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError,ClamShieldError):
                installed=None
                self.store.notify('@admin','','maintenance.failed','rbl-installation',{'message':'RBL settings could not be read; check Settings / RBLs'},'rbl-installation-invalid-state')
            if installed and installed.get('worked'):return dict(worked=True,rbl_setup=installed['state'])
            from .rbl_defaults import RblDefaults
            try:
                defaults=RblDefaults(self.settings);manual=False
                if defaults.status()['state'] in ('waiting-mail','pending','attempting'):
                    with self.store.connection() as db:
                        manual=db.execute("SELECT 1 FROM maintenance WHERE action IN ('rbl-prepare','rbl-apply','rbl-restore','rbl-reverify','rbl-configure') AND status IN ('queued','running') LIMIT 1").fetchone()
                initialized=defaults.once(manual_pending=bool(manual))
            except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError,ClamShieldError):
                self.store.notify('@admin','','maintenance.failed','rbl-initialization',
                    {'message':'New-installation RBL initialization state needs review'},'rbl-initialization-invalid-state')
                initialized=None
            if initialized and initialized.get('worked'):
                context=dict(actor='clamshield-maintenance',owner='@admin',identity='')
                self.store.audit(context,'rbl.initialization_'+initialized['state'],'rbl-initialization',
                    {key:initialized[key] for key in ('state','revision','reason')})
                if initialized['state']=='review':
                    self.store.notify('@admin','','maintenance.failed','rbl-initialization',{'message':initialized['message']},
                        'rbl-initialization:'+str(initialized['requested']))
                return dict(worked=True,rbl_initialization=initialized['state'])
            from .rbl_verification import RblVerification
            try:verification=RblVerification(self.settings).once()
            except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError,ClamShieldError):
                self.store.notify('@admin','','maintenance.failed','rbl-runtime',
                    {'message':'RBL verification state needs review; no automatic retry was made'},'rbl-verification-invalid-state')
                verification=None
            if verification and verification.get('worked'):
                context=dict(actor='clamshield-maintenance',owner='@admin',identity='')
                self.store.audit(context,'rbl.verification_cancelled' if verification.get('cancelled') else 'rbl.runtime_verified' if verification['verified'] else 'rbl.verification_failed','rbl-runtime',
                    {key:verification[key] for key in ('token','revision','reason')})
                if not verification['verified'] and not verification.get('cancelled'):
                    self.store.notify('@admin','','maintenance.failed','rbl-runtime',
                        {'message':verification['message']},'rbl-verification:'+verification['token'])
                return dict(worked=True,rbl_verification=verification['state'])
            from .native_dnsbl_health import NativeDnsblHealth
            try:NativeDnsblHealth(self.settings,self.store).publish()
            except (OSError,ValueError,sqlite3.Error,ClamShieldError):
                import logging
                logging.getLogger(__name__).warning('Native DNSBL notifications could not be published')
            from .native_mail_health import NativeMailHealth
            try:NativeMailHealth(self.settings,self.store).collect()
            except (OSError,ValueError,KeyError,TypeError,sqlite3.Error,ClamShieldError):
                import logging
                logging.getLogger(__name__).warning('Native delivery fallback observations could not be collected')
            from .signature_memory import SignatureMemory
            try:
                if SignatureMemory(self.settings).recover().get('running'):return {'busy':True,'signature_memory_running':True}
            except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,ClamShieldError):
                self.store.notify('@admin','','maintenance.failed','signature-memory',{'message':'Signature memory workspace needs review'})
                return {'worked':False,'signature_memory_review':True}
            with self.store.connection() as db:
                abandoned = [dict(row) for row in db.execute("SELECT * FROM maintenance WHERE status='running'").fetchall()]
            for stale in abandoned:
                self.store.finish_task(stale, error='Maintenance worker stopped before completion')
            from .resources import Resources
            resources=Resources(self.settings)
            if resources.journal.exists():
                recovered=resources.recover_limits()
                self.store.audit({'actor':'clamshield-maintenance','owner':'@admin','identity':''},'resources.recovered','server',recovered)
                self.store.notify('@admin','','maintenance.recovered','resources',{'message':'Interrupted resource limits were recovered'})
            if (self.settings.state / 'signature-activation.json').exists():
                Signatures(self.settings).recover()
                self.store.notify('@admin', '', 'maintenance.recovered', 'signatures',
                                  {'message': 'An interrupted database activation was rolled back'})
            if (self.settings.state / 'spamassassin-activation.json').exists():
                from .spamassassin import SpamAssassinControls
                SpamAssassinControls(self.settings).recover()
                self.store.notify('@admin', '', 'maintenance.recovered', 'spamassassin',
                                  {'message': 'An interrupted SpamAssassin activation was rolled back'})
            task = self.store.claim_task(self.worker,prioritize_website=True)
            if resources.website_journal.exists() and not (task and task['action']=='website-engine-stop'):
                try:
                    recovered=resources.recover_website()
                    self.store.audit({'actor':'clamshield-maintenance','owner':'@admin','identity':''},'website-engine.recovered','website-clamav',recovered)
                    self.store.notify('@admin','','maintenance.recovered','website-engine',{'message':'Interrupted website engine control was recovered'})
                except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,ClamShieldError):
                    if task:self.store.finish_task(task,error='Website engine recovery is pending; review or stop the engine')
                    return {'worked':bool(task),'website_recovery_pending':True}
            from .mail_integration import MailIntegration
            integration=MailIntegration(self.settings,self.store,self.hestia)
            if integration.journal.exists() and not (task and task['action'] in ('mail-integration-disable','mail-protection-disable','mail-integration-recover')):
                try:
                    recovered=integration.recover(automatic=True)
                    if recovered.get('review_required'):
                        if task:self.store.finish_task(task,error='Mail integration recovery needs explicit review')
                        return {'worked':bool(task),'mail_recovery_pending':True}
                    self.store.notify('@admin','','maintenance.recovered','mail-integration',{'message':'An interrupted mail integration transition was restored'})
                except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,ClamShieldError):
                    if task:self.store.finish_task(task,error='Mail integration recovery is pending; review or disable the integration')
                    return {'worked':bool(task),'mail_recovery_pending':True}
            if task is None:
                return {'worked': False,'mail_refresh':integration.reconcile()}
            try:
                context = self.hestia.authorize(task['actor'], task['owner'])
                if not context['admin'] or context['identity'] != task['identity']:
                    raise ClamShieldError('Maintenance account is unavailable or was replaced')
                signatures = Signatures(self.settings)
                if task['action']=='yara-settings-save':
                    from .yara_settings import YaraSettings
                    result={'policy':YaraSettings(self.settings).apply(task['payload']['policy'])}
                elif task['action']=='resources-save':
                    result=resources.apply(task['payload']['policy'])
                    self.store.audit({'actor':context['actor'],'owner':'@admin','identity':''},'resources.applied','server',dict(result,policy=task['payload']['policy']))
                elif task['action'] in ('website-engine-start','website-engine-stop'):
                    result=resources.website(task['action']=='website-engine-start',progress=lambda phase:self.store.task_progress(task,phase))
                    self.store.audit({'actor':context['actor'],'owner':'@admin','identity':''},task['action'],'website-clamav',result)
                elif task['action']=='resources-recover':
                    result={'limits':resources.recover_limits(),'website':resources.recover_website()}
                elif task['action']=='signature-memory-measure':
                    result=SignatureMemory(self.settings).measure(progress=lambda phase:self.store.task_progress(task,phase))
                elif task['action'] == 'signatures-update':
                    result = signatures.update(task['payload'].get('provider', 'all'))
                elif task['action'] == 'signatures-ingest-native':
                    from .native_updates import NativeUpdates
                    result=NativeUpdates(self.settings).ingest()
                elif task['action'] == 'signatures-activate':
                    result = signatures.update('local', acquire=False)
                elif task['action'] == 'spamassassin-save':
                    from .spamassassin import SpamAssassinControls
                    manager=SpamAssassinControls(self.settings)
                    result=(manager.apply_content(task['payload']['policy'],expected_revision=task['payload']['revision'])
                            if task['payload'].get('scope')=='content' else manager.apply(task['payload']['policy']))
                    self.store.audit(context, 'spamassassin.applied', 'server', {'revision': result['revision']})
                elif task['action'] in ('rbl-prepare','rbl-apply','rbl-restore','rbl-reverify','rbl-configure'):
                    from .rbl_controls import RblControls
                    result=RblControls(self.settings,self.store,self.hestia).run_transition(context,task['action'],task['payload'])
                elif task['action']=='rbl-legacy-save':
                    from .rbl_controls import RblControls
                    result=RblControls(self.settings,self.store,self.hestia).apply_legacy(context,task['payload']['policy'],task['payload']['revision'])
                    self.store.audit(context,'spamassassin.applied','server',{'revision':result['revision']})
                elif task['action'] in ('mail-adapter-build','mail-adapter-verify'):
                    from .mail_adapter import MailAdapter
                    adapter=MailAdapter(self.settings)
                    result=adapter.build() if task['action']=='mail-adapter-build' else adapter.verify()
                    self.store.audit(context,'mail.adapter_prepared' if task['action']=='mail-adapter-build' else 'mail.adapter_verified','server',{'generation':result['generation'],'native':result['native']})
                elif task['action'] in ('mail-protection-enable','mail-protection-disable'):
                    from .mail_protection import MailProtection
                    protection=MailProtection(self.settings,self.store,self.hestia)
                    result=protection.enable(context,progress=lambda phase:self.store.task_progress(task,phase)) if task['action']=='mail-protection-enable' else protection.disable()
                    self.store.audit(context,task['action'],'server',result)
                elif task['action'].startswith('mail-integration-'):
                    from .mail_integration import MailIntegration
                    integration=MailIntegration(self.settings,self.store,self.hestia)
                    method={'mail-integration-enable':integration.enable,'mail-integration-disable':integration.disable,'mail-integration-refresh':integration.refresh,'mail-integration-recover':integration.recover}.get(task['action'])
                    if method is None:raise ClamShieldError('Unsupported mail integration operation')
                    result=method();self.store.audit(context,task['action'],'server',result)
                elif task['action'].startswith('rules-'):
                    from .rule_manager import RuleManager
                    manager=RuleManager(self.settings); payload=task['payload']
                    if task['action']=='rules-options-save':
                        from .yara_settings import YaraSettings
                        with YaraSettings(self.settings).locked():result=manager.configure_hosting(payload['policy'])
                    elif task['action']=='rules-install':
                        if payload.get('automatic') and manager.automatic_update()!=payload:
                            raise ClamShieldError('Automatic YARA update settings changed; no rules were downloaded or activated')
                        result=manager.install(payload['profile'],payload.get('release'),progress=lambda phase:self.store.task_progress(task,phase),
                            **({'automatic':payload} if payload.get('automatic') else {}))
                    elif task['action']=='rules-update':result=manager.forge(payload['profile'],payload.get('release'))
                    elif task['action']=='rules-web-hosting':result=manager.web_hosting()
                    elif task['action']=='rules-build':result=manager.build(payload.get('revision'))
                    elif task['action']=='rules-fetch':result=manager.fetch(payload['source_id'])
                    elif task['action']=='rules-activate':result=manager.activate(payload['generation'])
                    elif task['action']=='rules-rollback':result=manager.rollback()
                    else:raise ClamShieldError('Unsupported rules operation')
                    if payload.get('apply'):
                        result=manager.activate(result['generation']) | {'activated':True}
                else:
                    raise ClamShieldError('Unsupported maintenance operation')
                self.store.finish_task(task, result=result)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, ClamShieldError) as exc:
                message = str(exc) if isinstance(exc, ClamShieldError) else 'Maintenance failed or timed out; inspect task status'
                try:
                    if task['action'].startswith('signatures-'):
                        Signatures(self.settings).providers.status('activation', state='error', error=message)
                except OSError:
                    pass
                self.store.finish_task(task, error=message)
            return {'worked': True, 'task_id': task['id']}
