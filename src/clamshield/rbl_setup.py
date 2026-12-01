"""One explicit Save action: validate access, prepare privately, apply once."""
from .errors import ClamShieldError,Conflict
from .rbl_access import RblAccess
from .rbl_catalog import CATALOG
from .rbl_settings import RblSettings
from .rbl_transition import RblTransition


def apply(settings,revision,*,authorize=lambda:None,reviewer=None,source=None):
    store=RblSettings(settings);access=RblAccess(settings)
    store.snapshot(expected_revision=revision);authorize()
    for identifier,row in store.read()['policy']['lists'].items():
        if not row['enabled']:continue
        if not access.current(identifier,revision):
            authorize();store.snapshot(expected_revision=revision)
            result=access.test(identifier,expected_revision=revision,acknowledged=True)
            if result['state']!='passed':
                raise ClamShieldError(CATALOG[identifier].label+': connection test failed. Check this provider in Settings / RBLs.')
    authorize();controller=RblTransition(settings,**({'source':source} if source is not None else {}))
    prepared=controller.prepare(expected_revision=revision,reviewer=reviewer)
    authorize()
    result=controller.apply(expected_revision=revision,review_token=prepared['review_token'],reviewer=reviewer,authorize=authorize)
    if not result.get('verified'):raise Conflict('RBL settings were saved, but running checks could not be verified')
    return {key:result[key] for key in ('state','verified','revision','applied_at','unchanged') if key in result}
