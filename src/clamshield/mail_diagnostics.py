"""Bounded operational causes, without exception text, paths or message data."""
import math
import re
import subprocess


def failure(exc,phase):
    result={'phase':phase,'type':type(exc).__name__}
    if isinstance(exc,OSError) and exc.errno is not None:result['errno']=exc.errno
    if isinstance(exc,subprocess.TimeoutExpired) and type(exc.timeout) in (int,float) and math.isfinite(exc.timeout):
        result['timeout_seconds']=exc.timeout
    trace=exc.__traceback__
    while trace:
        frame=trace.tb_frame
        if frame.f_globals.get('__name__','').startswith('clamshield.'):
            result['location']=frame.f_code.co_name+':'+str(trace.tb_lineno)
        trace=trace.tb_next
    cause=exc.__cause__
    if cause is not None and cause is not exc:
        # A fixed depth, with no arbitrary exception attributes or text.
        causes=[];seen={id(exc)}
        while cause is not None and id(cause) not in seen and len(causes)<3:
            seen.add(id(cause));item={'type':type(cause).__name__}
            if isinstance(cause,OSError) and cause.errno is not None:item['errno']=cause.errno
            causes.append(item);cause=cause.__cause__
        result['causes']=causes
    return result


def valid(value):
    if (not isinstance(value,dict) or not {'phase','type'}<=set(value) or
            set(value)-{'phase','type','errno','location','timeout_seconds','causes'} or
            not isinstance(value['phase'],str) or not re.fullmatch('[a-z-]{1,40}',value['phase']) or
            not isinstance(value['type'],str) or not re.fullmatch('[A-Za-z_][A-Za-z_0-9]{0,63}',value['type'])):return False
    if 'errno' in value and (type(value['errno']) is not int or not 0<=value['errno']<=65535):return False
    if 'location' in value and (not isinstance(value['location'],str) or not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]{0,127}:[0-9]{1,7}',value['location'])):return False
    if 'timeout_seconds' in value and (type(value['timeout_seconds']) not in (int,float) or not math.isfinite(value['timeout_seconds']) or value['timeout_seconds']<0):return False
    if 'causes' in value:
        if not isinstance(value['causes'],list) or len(value['causes'])>3:return False
        for item in value['causes']:
            if not isinstance(item,dict) or set(item)-{'type','errno'} or not valid(dict(item,phase='cause')):return False
    return True
