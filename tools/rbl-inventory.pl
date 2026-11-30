#!/usr/bin/perl
# Managed by clamshield. Private parser inventory, never a runtime/access proof.
use strict;
use warnings;
use Mail::SpamAssassin;
use Mail::SpamAssassin::Conf;
use JSON::PP;
{
  package ClamShield::RblInventoryMeta;
  our @ISA=qw(Mail::SpamAssassin::Plugin);
  sub capture {
    my ($self,$options)=@_;my $conf=$options->{conf};
    my $saved=$conf->{clamshield_rbl_meta_inventory} //= {};
    for my $name (keys %{$conf->{tests}//{}}) {
      next unless ($conf->{test_types}{$name}//-1)==$Mail::SpamAssassin::Conf::TYPE_META_TESTS;
      my $text=$conf->{tests}{$name};
      die "Meta inventory limit\n" if ref($text) || length($text)>4096;
      $saved->{$name}=$text;
    }
  }
  sub finish_parsing_end {shift->capture(@_)}
  sub user_conf_parsing_end {shift->capture(@_)}
}
BEGIN {$INC{'ClamShield/RblInventoryMeta.pm'}=__FILE__}
my ($mode,$path)=@ARGV;
die "Invalid inventory mode\n" unless defined($mode) &&
  (($mode eq 'native' && @ARGV==1) || ($mode eq 'owned' && @ARGV==2 && $path =~ m{\A/[A-Za-z0-9_./-]+\z}));
my @user=getpwuid($<);
die "Inventory requires isolated mail user\n" unless @user && $user[0] eq 'debian-spamd';
$ENV{HOME}=$user[7];
my $sa=Mail::SpamAssassin->new({
  userprefs_filename=>$mode eq 'native' ? $user[7].'/.spamassassin/user_prefs' : '/dev/null',
  dont_copy_prefs=>1,local_tests_only=>0,
  post_config_text=>"loadplugin ClamShield::RblInventoryMeta\n".
    ($mode eq 'owned' ? "bayes_auto_learn 0\nuse_bayes 0\ninclude $path\n" : ''),
});
die "Invalid installed configuration\n" if $sa->lint_rules() || $sa->{conf}{errors};
my $conf=$sa->{conf};my @rules;
for my $name (sort keys %{$conf->{test_types}}) {
  my $entry={name=>$name,
    scores=>[map {defined($conf->{scoreset}[$_]{$name}) ? 0+$conf->{scoreset}[$_]{$name} : undef} (0..3)],
    flags=>$conf->{tflags}{$name}//'',rbl=>$conf->{rbl_evals}{$name},uri=>$conf->{uridnsbls}{$name},
    dependencies=>$conf->{meta_dependencies}{$name}//[],
    meta=>($conf->{test_types}{$name}==$Mail::SpamAssassin::Conf::TYPE_META_TESTS ?
      $conf->{clamshield_rbl_meta_inventory}{$name} : undef),
  };
  push @rules,$entry;
}
die "Inventory rule limit\n" if @rules>12000;
# Raw endpoint/argument data can contain keys. Root callers must keep this result
# private, normalize it and expose only catalog identities/explicit review gaps.
print JSON::PP->new->canonical->encode({schema=>1,version=>$Mail::SpamAssassin::VERSION,
  skip_rbl_checks=>0+$conf->{skip_rbl_checks},skip_uribl_checks=>0+$conf->{skip_uribl_checks},
  dns_query_blocked=>$conf->{dns_query_blocked}//{},rules=>\@rules});
