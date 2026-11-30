"""Frozen native positive-reject conditions, reused without another DNS query.

This concerns native unmanaged recipient policy only. Managed recipients retain
their selected handling. Native return-code filters use Exim's any (=) / none
(!=) semantics; a DNS failure is never a positive and a component needs a reply.
"""
from copy import deepcopy
import hashlib
import ipaddress
import json

from .errors import ClamShieldError
from .rbl_catalog import CATALOG,decode
from .rbl_decision import validate_report
from .rbl_inventory import CODES

ELIGIBILITY=('unknown','eligible','exempt')


def _json(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)


class NativePolicy:
    def __init__(self,plan):
        if (not isinstance(plan,dict) or set(plan)!={'schema','entries'} or type(plan['schema']) is not int or plan['schema']!=1 or
                not isinstance(plan['entries'],list) or len(plan['entries'])>128):
            raise ClamShieldError('Invalid frozen native RBL policy')
        positions=[]
        for row in plan['entries']:
            if (not isinstance(row,dict) or set(row)!={'position','id','categories','condition'} or
                    type(row['position']) is not int or not 1<=row['position']<=128 or
                    not isinstance(row['id'],str) or row['id'] not in CATALOG or CATALOG[row['id']].group=='domain-blocklist' or
                    not isinstance(row['categories'],list) or not row['categories'] or
                    any(not isinstance(item,str) or item not in CODES[row['id']] for item in row['categories']) or
                    row['categories']!=sorted(set(row['categories']))):
                raise ClamShieldError('Invalid native RBL condition binding')
            positions.append(row['position']);condition=row['condition']
            if condition is not None:
                if (not isinstance(condition,dict) or set(condition)!={'operator','codes'} or
                        condition['operator'] not in ('=','!=') or not isinstance(condition['codes'],list) or
                        not 1<=len(condition['codes'])<=512 or
                        any(not isinstance(code,str) or len(code)>15 for code in condition['codes'])):
                    raise ClamShieldError('Unsupported native RBL return-code condition')
                try:codes=[str(ipaddress.IPv4Address(code)) for code in condition['codes']]
                except ipaddress.AddressValueError:raise ClamShieldError('Invalid native RBL return code') from None
                if codes!=sorted(set(codes)):raise ClamShieldError('Noncanonical native RBL return codes')
        if positions!=sorted(set(positions)):raise ClamShieldError('Invalid native RBL condition order')
        encoded=_json(plan)
        if len(encoded)>262144:raise ClamShieldError('Native RBL policy exceeds its limit')
        self._plan=encoded;self.digest=hashlib.sha256(encoded.encode()).hexdigest()

    @classmethod
    def from_inventory(cls,preview):
        if preview['review_required']:raise ClamShieldError('Native RBL expressions require migration review')
        return cls(dict(schema=1,entries=[{key:deepcopy(row[key]) for key in ('position','id','categories','condition')}
            for row in preview['entries'] if row['can_delegate']]))

    @property
    def plan(self):return json.loads(self._plan)

    def evaluate(self,report,eligibility):
        report=validate_report(report)
        if not isinstance(eligibility,str) or eligibility not in ELIGIBILITY:raise ClamShieldError('Invalid native RBL eligibility')
        plan=self.plan;matched=None;complete=True;entries=[]
        for row in plan['entries']:
            identifier=row['id'];group=CATALOG[identifier].group
            state,truth,codes,reason='unknown',None,[],None
            if matched is not None:state,reason='skipped-after-match','native-condition-matched'
            elif identifier not in report['selected'][group]:state,truth,reason='disabled',False,'profile-disabled'
            elif report['context']['peer_status']!='external':state,truth,reason='inapplicable',False,report['context']['peer_status']
            elif eligibility=='exempt':state,truth,reason='exempt',False,'native-whitelist'
            elif eligibility=='unknown':reason='native-eligibility-unverified';complete=False
            else:
                check=next(item for item in report['checks'] if item['group']==group)
                observed=next(item for item in check['observations'] if item['id']==identifier)
                if observed['state']=='not-listed':state,truth='not-matched',False
                elif observed['state']=='listed':
                    # A component query would return only that component's data.
                    # Never treat an empty projected answer as != matching.
                    codes=[code for code in observed['codes'] if set(decode(identifier,[code])['categories'])&set(row['categories'])]
                    condition=row['condition'];truth=bool(codes)
                    if codes and condition is not None:
                        overlap=bool(set(codes)&set(condition['codes']))
                        truth=overlap if condition['operator']=='=' else not overlap
                    state='matched' if truth else 'not-matched'
                    if truth:matched=row['position']
                else:
                    reason='skipped-after-match' if observed['state']=='skipped-after-match' else 'provider-unavailable'
                    complete=False
            entries.append(dict(position=row['position'],id=identifier,state=state,matched=truth,codes=codes,reason=reason))
        return dict(schema=1,source='shared-rbl-native-policy',revision=report['revision'],plan_sha256=self.digest,
            plan=plan,eligibility=eligibility,peer=report['context']['peer'],matched=matched,complete=complete,
            entries=entries,score_contribution=0)


def validate_result(value,report):
    if not isinstance(value,dict) or 'plan' not in value or 'eligibility' not in value:
        raise ClamShieldError('Invalid frozen native RBL result')
    expected=NativePolicy(value['plan']).evaluate(report,value['eligibility'])
    try:actual=_json(value)
    except (ValueError,TypeError,RecursionError):raise ClamShieldError('Invalid frozen native RBL result data') from None
    if len(actual)>524288 or actual!=_json(expected):raise ClamShieldError('Native RBL result contradicts its frozen inputs')
    return deepcopy(expected)


def verified_match(value,report):
    try:return validate_result(value,report)['matched'] is not None
    except ClamShieldError:return False
