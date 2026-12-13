"""Verify unchanged native configuration and loaded data during installer recovery.
"""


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
