import unittest

from clamshield.errors import ClamShieldError
from clamshield.rbl_meta import Expression


class MetaTests(unittest.TestCase):
    def test_known_logic_arithmetic_counts_and_precedence(self):
        cases=[('A || B && C',dict(A=1,B=0,C=0),True),('!(A || B)',dict(A=0,B=0),True),
            ('(A + B + C) > 2',dict(A=1,B=1,C=1),True),('A & 2',dict(A=3),True),
            ('A != B',dict(A=1,B=1),False),('(A > B) == C',dict(A=3,B=1,C=1),True),
            ('A <= B',dict(A=2,B=1),False),('A >= B',dict(A=2,B=1),True),
            ('(A || B) + C > 2',dict(A=2,B=0,C=1),True)]
        for text,values,expected in cases:
            with self.subTest(text=text):self.assertIs(expected,Expression(text).truth(values))

    def test_skipped_inputs_never_become_false_but_decisive_content_is_retained(self):
        for text,values,expected in [('!SKIPPED',{},None),('KNOWN || SKIPPED',{'KNOWN':1},True),
                ('KNOWN && SKIPPED',{'KNOWN':0},False),('KNOWN && !SKIPPED',{'KNOWN':1},None),
                ('KNOWN + SKIPPED > 0',{'KNOWN':1},True),('SKIPPED > 1000',{},False),
                ('SKIPPED == 0',{},None),('SKIPPED & 0',{},False)]:
            with self.subTest(text=text):self.assertIs(expected,Expression(text).truth(values))

    def test_interval_answers_are_sound_for_concrete_unknown_assignments(self):
        for text in ('A || B','A && !B','A + B > 0','A + B > 2','(A | B) > 0','A & B',
                     '(A || B) + C > 2','A != B','A >= B','A <= B'):
            expression=Expression(text);partial=expression.truth({'A':1,'B':None,'C':0})
            actual={expression.truth({'A':1,'B':value,'C':0}) for value in range(1001)}
            if partial is not None:self.assertEqual({partial},actual,text)

    def test_text_is_not_python_perl_regex_or_an_executable_configuration(self):
        for text in ('__import__("os")','A;system("id")','A / 0','A =~ /secret/','A.B','A\x00',
                     'rules_matching(A*)','A > B > C','A and B','A +','()','9'*100,'('*34+'A'+')'*34):
            with self.subTest(text=text[:30]),self.assertRaises(ClamShieldError):Expression(text)
        for value in (None,{},1):
            with self.assertRaises(ClamShieldError):Expression(value)

    def test_evidence_is_bounded_nonnegative_hit_counts(self):
        expression=Expression('__META && HEADER')
        self.assertEqual({'__META','HEADER'},expression.names)
        for values in (None,{'__META':True},{'HEADER':-1},{'HEADER':1001},{'A\nB':1}):
            with self.assertRaises(ClamShieldError):expression.truth(values)


if __name__=='__main__':unittest.main()
