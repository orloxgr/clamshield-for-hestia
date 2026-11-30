"""Bounded SpamAssassin meta expressions; no eval or executable configuration.

Unknown/skipped RBL inputs are nonnegative unknown counts, never invented misses.
Interval evaluation can still prove expressions such as known_hit || skipped_hit.
"""
import re

from .errors import ClamShieldError

NAME=re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,127}')
TOKEN=re.compile(r'\s*(\d+|[A-Za-z_][A-Za-z0-9_]*|&&|\|\||==|!=|<=|>=|[!+&|<>()])')
PRECEDENCE={'||':1,'&&':2,'|':3,'&':4,'==':5,'!=':5,'<':6,'>':6,'<=':6,'>=':6,'+':7}
COMPARISONS={'==','!=','<','>','<=','>='}


def _truth(value):
    low,high=value
    return True if low>0 else False if high==0 else None


class Expression:
    def __init__(self,text):
        if not isinstance(text,str) or not text.strip() or len(text)>4096:raise ClamShieldError('Invalid RBL meta expression')
        at=0;tokens=[]
        while at<len(text):
            if not text[at:].strip():break
            match=TOKEN.match(text,at)
            if match is None:raise ClamShieldError('Unsupported RBL meta expression')
            tokens.append(match[1]);at=match.end()
            if len(tokens)>512:raise ClamShieldError('RBL meta token limit exceeded')
        self.tokens=tokens;self.at=0;self.names=frozenset(token for token in tokens if NAME.fullmatch(token))
        self.tree=self._expression(0,0)
        if self.at!=len(tokens):raise ClamShieldError('Invalid RBL meta syntax')
        self.text=' '.join(tokens)

    def _expression(self,minimum,depth):
        if depth>32 or self.at>=len(self.tokens):raise ClamShieldError('RBL meta nesting/syntax limit')
        token=self.tokens[self.at];self.at+=1
        if token=='!':left=('!',self._expression(8,depth+1))
        elif token=='(':
            left=('group',self._expression(0,depth+1))
            if self.at>=len(self.tokens) or self.tokens[self.at]!=')':raise ClamShieldError('Unclosed RBL meta expression')
            self.at+=1
        elif token.isdigit():
            if len(token)>7 or int(token)>1000000:raise ClamShieldError('RBL meta constant limit')
            left=('number',int(token))
        elif NAME.fullmatch(token):left=('name',token)
        else:raise ClamShieldError('Invalid RBL meta operand')
        while self.at<len(self.tokens) and PRECEDENCE.get(self.tokens[self.at],-1)>=minimum:
            operator=self.tokens[self.at]
            if operator in COMPARISONS and left[0] in COMPARISONS:
                raise ClamShieldError('Chained RBL meta comparisons need review')
            self.at+=1;right=self._expression(PRECEDENCE[operator]+1,depth+1)
            left=(operator,left,right)
        return left

    def truth(self,values):
        if (not isinstance(values,dict) or len(values)>4096 or any(not isinstance(name,str) or not NAME.fullmatch(name) or
                value is not None and (type(value) is not int or not 0<=value<=1000) for name,value in values.items())):
            raise ClamShieldError('Invalid RBL meta hit evidence')
        return _truth(self._value(self.tree,values))

    def _value(self,tree,values):
        operator=tree[0]
        if operator=='number':return (tree[1],tree[1])
        if operator=='name':
            value=values.get(tree[1]);return (0,1000) if value is None else (value,value)
        if operator=='group':return self._value(tree[1],values)
        left=self._value(tree[1],values);a,b=left
        if operator=='!':
            truth=_truth(left);return (0,1) if truth is None else (int(not truth),)*2
        right=self._value(tree[2],values);c,d=right
        if operator=='+':return (a+c,b+d)
        if operator=='&&':
            truth=_truth(left)
            return (0,0) if truth is False else right if truth is True else (0,d)
        if operator=='||':
            truth=_truth(left)
            return left if truth is True else right if truth is False else (min(1,c),max(b,d))
        if operator in ('&','|'):
            if a==b and c==d:return ((a&c) if operator=='&' else (a|c),)*2
            if operator=='&' and (b==0 or d==0):return (0,0)
            return (0,(1<<max(b,d).bit_length())-1)
        if operator in ('==','!='):
            result=(1,1) if a==b==c==d else (0,0) if b<c or d<a else (0,1)
            return (1-result[1],1-result[0]) if operator=='!=' else result
        if operator=='>':return (1,1) if a>d else (0,0) if b<=c else (0,1)
        if operator=='>=':return (1,1) if a>=d else (0,0) if b<c else (0,1)
        if operator=='<':return (1,1) if b<c else (0,0) if a>=d else (0,1)
        if operator=='<=':return (1,1) if b<=c else (0,0) if a>d else (0,1)
        raise ClamShieldError('Unknown RBL meta operator')
