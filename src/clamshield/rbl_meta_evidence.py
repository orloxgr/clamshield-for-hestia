"""Bounded replay requests/evidence shared by the two authenticated SA paths.

Rule identifiers and numbers only. No expressions, URLs, query labels, keys or
message content enter the producer configuration/evidence through this format.
"""
from copy import deepcopy
import math
import re

from .errors import ClamShieldError,EngineError
from .rbl_meta import NAME

DIGEST=re.compile(r'[a-f0-9]{64}')
REASONS={'engine-incomplete','unready-input','unavailable-rule','invalid-runtime','evidence-limit'}


class VerificationError(EngineError):
    """Fixed diagnostic codes and bounded numeric evidence; never raw DNS data."""
    def __init__(self,code,**values):
        super().__init__('RBL verification failed: '+code)
        self.diagnostic=dict(code=code,**values)


def native_metric(score,required):
    """SA get_tag_value_for_score followed by Exim's spam_score_int conversion."""
    wire=float(format(score,'.1f'));threshold=float(format(required,'.1f'))
    if score<required and wire>=threshold:wire=threshold-.1
    return int((wire+.001)*10)/10


def corrected_native_score(correction):
    evidence=correction['evidence']
    if evidence['schema']==1:return int((correction['corrected_score']+.001)*10)/10
    # Preserve the producer's exact wire conversion when no rule changed.
    if correction['adjustment']==0:return evidence['native_score_int']/10
    return native_metric(correction['corrected_score'],evidence['required_score'])


def _names(value,maximum):
    return (isinstance(value,list) and len(value)<=maximum and
        all(isinstance(name,str) and NAME.fullmatch(name) for name in value) and value==sorted(set(value)))


def requests(value):
    if not isinstance(value,list) or not 1<=len(value)<=2:raise ClamShieldError('Invalid RBL replay request')
    result=[]
    for entry in value:
        if (not isinstance(entry,dict) or set(entry)!={'sha256','inputs','rules'} or
                not isinstance(entry['sha256'],str) or not DIGEST.fullmatch(entry['sha256']) or
                not _names(entry['inputs'],128) or not _names(entry['rules'],32) or
                set(entry['inputs'])&set(entry['rules'])):
            raise ClamShieldError('Invalid RBL replay request')
        result.append(deepcopy(entry))
    if len({entry['sha256'] for entry in result})!=len(result):raise ClamShieldError('Duplicate RBL replay plan')
    if len(set().union(*(set(entry['inputs']) for entry in result)))>128:
        raise ClamShieldError('RBL replay input limit exceeded')
    return sorted(result,key=lambda entry:entry['sha256'])


def render(value):
    entries=requests(value)
    inputs=sorted(set().union(*(set(entry['inputs']) for entry in entries)))
    rules=sorted(set().union(*(set(entry['rules']) for entry in entries)))
    return (''.join('clamshield_rbl_meta_plan '+entry['sha256']+'\n' for entry in entries)+
        ''.join('clamshield_rbl_meta_input '+name+'\n' for name in inputs)+
        ''.join('clamshield_rbl_meta_rule '+name+'\n' for name in rules))


def _number(value):return type(value) in (int,float) and abs(value)<=1e6 and math.isfinite(value)


def _keys(value,maximum):
    return len(value)<=maximum and all(isinstance(name,str) and NAME.fullmatch(name) for name in value)


def validate(value):
    if (not isinstance(value,dict) or set(value)-{'required_score','native_score_int'}!={'schema','plans','score_set','complete','reason',
            'engine_score','counts','weights','hits','charges'} or type(value['schema']) is not int or value['schema'] not in (1,2) or
            not isinstance(value['plans'],list) or not 1<=len(value['plans'])<=2 or
            any(not isinstance(item,str) or not DIGEST.fullmatch(item) for item in value['plans']) or
            value['plans']!=sorted(set(value['plans'])) or type(value['score_set']) is not int or not 0<=value['score_set']<=3 or
            type(value['complete']) is not bool or not _number(value['engine_score']) or
            any(not isinstance(value[key],dict) for key in ('counts','weights','hits','charges'))):
        raise ClamShieldError('Invalid RBL replay evidence')
    transport={'required_score','native_score_int'}&set(value)
    if (value['schema']==1 and transport or value['schema']==2 and
            (transport!={'required_score','native_score_int'} or not _number(value['required_score']) or
             type(value['native_score_int']) is not int or abs(value['native_score_int'])>10000001)):
        raise ClamShieldError('Invalid RBL native score evidence')
    counts,weights,hits,charges=(value[key] for key in ('counts','weights','hits','charges'))
    if (not _keys(counts,128) or not _keys(weights,64) or
            set(weights)!=set(hits) or set(weights)!=set(charges) or
            any(count is not None and (type(count) is not int or not 0<=count<=1000) for count in counts.values()) or
            any(weight is not None and (not _number(weight) or abs(weight)>100) for weight in weights.values()) or
            any(type(count) is not int or count not in (0,1) for count in hits.values()) or
            any(not _number(charge) or abs(charge)>100 for charge in charges.values())):
        raise ClamShieldError('Invalid RBL replay counts or charges')
    if value['complete']:
        if value['reason'] is not None or any(count is None for count in counts.values()) or any(weight is None for weight in weights.values()):
            raise ClamShieldError('Incomplete RBL replay evidence cannot be complete')
    elif not isinstance(value['reason'],str) or value['reason'] not in REASONS:
        raise ClamShieldError('Invalid RBL replay status')
    if value['reason']=='unready-input' and not any(count is None for count in counts.values()):
        raise ClamShieldError('RBL replay unready status lacks an unknown input')
    if value['reason']=='unavailable-rule' and not any(weight is None for weight in weights.values()):
        raise ClamShieldError('RBL replay unavailable status lacks an unknown rule')
    if value['reason'] in ('invalid-runtime','evidence-limit') and any((counts,weights,hits,charges)):
        raise ClamShieldError('Invalid failed RBL replay evidence')
    for name,weight in weights.items():
        if weight is None:
            if hits[name]!=0 or charges[name]!=0:raise ClamShieldError('Unavailable RBL meta cannot have a charged hit')
            continue
        if (name.startswith('__') and (weight!=0 or charges[name]!=0) or
                abs(charges[name]-weight*hits[name])>1e-8):
            raise ClamShieldError('RBL replay charge contradicts the engine weight')
    return deepcopy(value)
