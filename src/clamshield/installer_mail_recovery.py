"""Pre-publication compatibility recovery, bound to the installed mail ABI.

Executed in an isolated interpreter with the installed package on sys.path.
Only the reviewed lifecycle controller comes from the incoming installer; all
adapter sources, templates, dependencies and generation identities stay installed.
"""
import importlib.util
from pathlib import Path


def revalidate_native(settings):
    from clamshield.atomic import write_json
    from clamshield.errors import Conflict
    from clamshield.native_integration import NativeIntegration,config_fingerprint
    from clamshield.native_configuration import digest
    from clamshield.native_clamav import configuration
    from clamshield.signature_catalog import engine_lock
    from clamshield.signatures import Signatures

    native=NativeIntegration(settings)
    record=native.read()
    if not record or record.get('phase')!='active':return False
    with native.locked(),native.editor.locked(),engine_lock(settings,exclusive=True,blocking=False):
        record=native.read();fingerprint=config_fingerprint(native.config)
        if fingerprint==record.get('configuration_fingerprint'):return False
        snapshot=native.editor.snapshot();receipt=native.editor.read(native.editor.receipt)
        previous=record.get('configuration_fingerprint')
        if (native.journal.exists() or native.editor.journal.exists() or
                not isinstance(previous,list) or len(previous)!=5 or fingerprint[:4]!=previous[:4] or
                not receipt or digest(snapshot['text'])!=receipt.get('target_sha256') or
                snapshot['mode'] not in (0o600,0o640,0o644) or snapshot['gid']!=0 or snapshot['attributes']):
            raise Conflict('Native ClamAV configuration changed; installer recovery requires review')
        config=configuration(native.config)
        if any(config.get(key)!=value for key,value in record['required'].items()):
            raise Conflict('Native ClamAV directives changed before installer recovery')
        manifest=Signatures(settings).manifest()
        if not manifest or manifest['generation']!=record['generation']:
            raise Conflict('Native signature generation changed before installer recovery')
        # A receipt proves bytes, not what the restarted daemon actually loaded.
        identity=native.ready(manifest);native.verify_arguments(identity)
        if (native.editor.snapshot()!=snapshot or config_fingerprint(native.config)!=fingerprint or
                native.read()!=record):
            raise Conflict('Native ClamAV changed during installer verification')
        write_json(native.record,dict(record,identity=identity,configuration_fingerprint=fingerprint))
        return True


def recover(settings,controller):
    from clamshield import __version__
    from clamshield.errors import Conflict
    from clamshield.store import Store
    from clamshield.hestia import Hestia
    from clamshield.mail_integration import MailIntegration as Installed,LIBRARY,MACRO,GUARD,DEFAULT
    from clamshield.mail_adapter import trusted

    if __version__ not in ('1.15.2','1.15.3'):
        raise Conflict('Unsupported installed mail recovery compatibility version')
    controller=Path(controller);trusted(controller)
    spec=importlib.util.spec_from_file_location('clamshield.installer_recovery_controller',controller)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)

    class Recovery(module.MailIntegration):
        def code_identity(self):return Installed.code_identity(self)
        @staticmethod
        def guard_text():return Installed.guard_text()

    integration=Recovery(settings,Store(settings.database),Hestia(settings.hestia))
    # Validate the original snapshots and every intent before any service or
    # identity mutation. Duplicate legacy intents are compacted by this parser.
    with integration.locked():
        journal=integration.transaction()
        if not journal or journal['action']!='refresh' or not journal.get('committed'):
            raise Conflict('Installer compatibility recovery requires a committed mail refresh')
        if journal['target']['code_generation']!=integration.code_identity():
            raise Conflict('Pending mail refresh belongs to another code generation')
        for path in (integration.state,integration.owner,LIBRARY,MACRO,GUARD,DEFAULT):
            key=str(path);before=journal['files'][key];current=integration.snapshot(path)
            allowed={None if before is None else before['sha256']}|set(journal['expected'].get(key,[]))
            if (None if current is None else current['sha256']) not in allowed:
                raise Conflict('Mail runtime changed outside the pending installer recovery')
        revalidated=revalidate_native(settings)
    result=integration.recover()
    return dict(result,installer_compatibility=True,native_revalidated=revalidated)
