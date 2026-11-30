# Managed by clamshield. Read-only MIME/URI discovery and delegation proof.
package ClamShield::RblSubjects;
use strict;
use warnings;
use Mail::SpamAssassin::Plugin;
use Mail::SpamAssassin::Conf;
use JSON::PP;
use Digest::SHA qw(sha256_hex);
our @ISA = qw(Mail::SpamAssassin::Plugin);
my $producer_sha256;
{
  open my $source, '<', __FILE__ or die 'Cannot identify RBL subject producer';
  local $/; $producer_sha256 = sha256_hex(<$source>); close $source;
}

sub new {
  my ($class, $main) = @_;
  my $self = bless $class->SUPER::new($main), $class;
  $self->register_eval_rule('check_clamshield_rbl');
  $self->register_method_priority('parsed_metadata', -10);
  $main->{conf}->{parser}->register_commands([
    {setting=>'clamshield_rbl_revision', is_priv=>1, default=>'', code=>sub {
      my ($conf, $key, $value) = @_;
      return $Mail::SpamAssassin::Conf::INVALID_VALUE unless $value =~ /\A[a-f0-9]{64}\z/;
      $conf->{$key} = $value; return;
    }},
    {setting=>'clamshield_rbl_managed_zone', is_priv=>1, code=>sub {
      my ($conf, $key, $value) = @_;
      return $Mail::SpamAssassin::Conf::INVALID_VALUE unless valid_domain($value);
      my $zones = $conf->{clamshield_rbl_managed_zones} //= {};
      return $Mail::SpamAssassin::Conf::INVALID_VALUE if keys(%$zones) >= 128 && !$zones->{$value};
      $zones->{$value} = 1; return;
    }},
  ]);
  return $self;
}

sub valid_domain {
  my ($value) = @_;
  return 0 unless defined($value) && !ref($value) && length($value) <= 253 && $value =~ /\./;
  return 0 if $value =~ /[^a-z0-9.-]/ || $value =~ /\A[0-9.]+\z/;
  for my $label (split /\./, $value, -1) {
    return 0 unless $label =~ /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/;
  }
  return 1;
}

sub delegated {
  my ($pms) = @_;
  my $zones = $pms->{conf}->{clamshield_rbl_managed_zones};
  my $blocked = $pms->{conf}->{dns_query_blocked};
  return 0 unless ref($zones) eq 'HASH' && keys(%$zones) && keys(%$zones) <= 128 &&
                  ref($blocked) eq 'HASH' && keys(%$blocked) <= 2048;
  for my $zone (keys %$zones) {
    return 0 unless defined($blocked->{$zone}) && $blocked->{$zone} =~ /\A1\z/;
    for my $entry (keys %$blocked) {
      next unless lc($entry) eq $zone || lc($entry) =~ /\.\Q$zone\E\z/;
      return 0 unless defined($blocked->{$entry}) && $blocked->{$entry} =~ /\A1\z/;
    }
  }
  return 1;
}

sub check_start {
  my ($self, $options) = @_;
  $options->{permsgstatus}->set_tag('CLAMSHIELDRBLSUBJECTS', \&subjects);
}

sub parsed_metadata {
  my ($self, $options) = @_;
  # SA's supported discovery API runs under the normal message-check deadline,
  # including any administrator-configured CNAME discovery. Reporting below
  # reads the completed cache and must never initiate DNS after checking ends.
  $options->{permsgstatus}->get_uri_detail_list();
}

sub check_clamshield_rbl {
  my ($self, $pms, $revision) = @_;
  return 0 unless defined($revision) && $revision =~ /\A[a-f0-9]{64}\z/ &&
    ($pms->{conf}->{clamshield_rbl_revision} // '') eq $revision;
  my $probe = $pms->get('X-ClamShield-RBL-Probe') // ''; $probe =~ s/\A\s+|\s+\z//g;
  return $probe eq $revision && delegated($pms) ? 1 : 0;
}

sub subjects {
  my ($pms) = @_;
  my $conf = $pms->{conf};
  my $zones = $conf->{clamshield_rbl_managed_zones} // {};
  my $proven = delegated($pms);
  my $reason = !$proven ? 'delegation-unverified' :
    ($pms->{rule_errors} || $pms->{deadline_exceeded}) ? 'parser-incomplete' : undef;
  my %domains;
  # Use SA's MIME/HTML decoding, redirector handling and registry boundaries.
  # Never parse raw headers into an IP identity or export URI paths/query text.
  my $uris = $pms->{uri_detail_list_run} ? $pms->get_uri_detail_list() : undef;
  $reason //= 'parser-incomplete' unless $pms->{uri_detail_list_run};
  $reason //= 'discovery-limit' if $pms->{uri_truncated};
  if (ref($uris) ne 'HASH') { $reason //= 'invalid-domain'; $uris = {}; }
  my @uris = sort keys %$uris;
  if (@uris > 10000) { $reason //= 'discovery-limit'; $#uris = 9999; }
  my $skip = $conf->{uridnsbl_skip_domains} // {};
  for my $uri (@uris) {
    next if $conf->{uridnsbl_skip_mailto} && $uri =~ /\Amailto:/i;
    my $info = $uris->{$uri};
    if (ref($info) ne 'HASH' || ref($info->{hosts}) ne 'HASH' || !keys(%{$info->{hosts}})) {
      $reason //= 'invalid-domain' if $uri =~ /\Ahttps?:\/\//i;
      next;
    }
    for my $host (keys %{$info->{hosts}}) {
      my $domain = $info->{hosts}->{$host};
      # IP-literal links are not eligible for DBL domain queries.
      next if $host =~ /\A[0-9.]+\z/ || $host =~ /:/;
      if (!valid_domain($domain)) { $reason //= 'invalid-domain'; next; }
      next if $skip->{lc($host)} || $skip->{$domain};
      $domains{$domain} = 1;
    }
  }
  my @domains = sort keys %domains;
  if (@domains > 20) { $reason //= 'discovery-limit'; $#domains = 19; }
  return JSON::PP->new->canonical->ascii->encode({
    schema=>1, revision=>$conf->{clamshield_rbl_revision} // '',
    producer_sha256=>$producer_sha256,
    zones_sha256=>sha256_hex(join("\n", sort keys %$zones)."\n"),
    delegated=>$proven ? JSON::PP::true : JSON::PP::false,
    complete=>defined($reason) ? JSON::PP::false : JSON::PP::true,
    reason=>$reason, domains=>\@domains,
  });
}
1;
