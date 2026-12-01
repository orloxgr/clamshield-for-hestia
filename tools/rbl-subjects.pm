# Managed by clamshield. Read-only MIME/URI discovery and delegation proof.
package ClamShield::RblSubjects;
use strict;
use warnings;
use Mail::SpamAssassin::Plugin;
use Mail::SpamAssassin::Conf;
use JSON::PP;
use Digest::SHA qw(sha256_hex);
use Scalar::Util qw(looks_like_number);
use Socket qw(AF_INET AF_INET6 inet_pton);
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
    {setting=>'clamshield_rbl_meta_plan', is_priv=>1, code=>sub {
      my ($conf,$key,$value)=@_;
      return $Mail::SpamAssassin::Conf::INVALID_VALUE unless $value =~ /\A[a-f0-9]{64}\z/;
      my $plans=$conf->{clamshield_rbl_meta_plans} //= {};
      return $Mail::SpamAssassin::Conf::INVALID_VALUE if keys(%$plans)>=2 && !$plans->{$value};
      $plans->{$value}=1;return;
    }},
    {setting=>'clamshield_rbl_meta_input', is_priv=>1, code=>sub {return register_name($_[0],$_[1],$_[2],128);}},
    {setting=>'clamshield_rbl_meta_rule', is_priv=>1, code=>sub {return register_name($_[0],$_[1],$_[2],64);}},
    {setting=>'clamshield_rbl_restriction_digest', is_priv=>1, code=>sub {
      my ($conf,$key,$value)=@_;
      return $Mail::SpamAssassin::Conf::INVALID_VALUE unless $value =~ /\A[a-f0-9]{64}\z/;
      my $values=$conf->{$key} //= {};
      return $Mail::SpamAssassin::Conf::INVALID_VALUE if keys(%$values)>=2048 && !$values->{$value};
      $values->{$value}=1;
      # Apply at this exact config position. A later administrator allow
      # remains visible and invalidates delegation, as with a plain deny.
      my $blocked=$conf->{dns_query_blocked} // {};
      my $zones=$conf->{clamshield_rbl_managed_zones} // {};
      for my $zone (keys %$blocked) {
        next unless sha256_hex(lc($zone)) eq $value;
        for my $base (keys %$zones) {
          next unless lc($zone) eq $base || lc($zone) =~ /\.\Q$base\E\z/;
          $blocked->{$zone}=1;last;
        }
      }
      return;
    }},
  ]);
  return $self;
}

sub register_name {
  my ($conf,$key,$value,$limit)=@_;
  return $Mail::SpamAssassin::Conf::INVALID_VALUE unless $value =~ /\A[A-Za-z_][A-Za-z0-9_]{0,127}\z/;
  my $names=$conf->{$key} //= {};
  return $Mail::SpamAssassin::Conf::INVALID_VALUE if keys(%$names)>=$limit && !$names->{$value};
  $names->{$value}=1;return;
}

sub numeric {
  my ($value,$bound)=@_;
  return defined($value) && !ref($value) && looks_like_number($value) && $value==$value && abs($value)<=$bound;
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
  my $pms=$options->{permsgstatus};
  $pms->{clamshield_rbl_meta_hits}={};$pms->{clamshield_rbl_meta_charges}={};
  $pms->set_tag('CLAMSHIELDRBLSUBJECTS', \&subjects);
}

sub hit_rule {
  my ($self,$options)=@_;my $pms=$options->{permsgstatus};my $name=$options->{rulename};
  my $wanted=$pms->{conf}->{clamshield_rbl_meta_rule};
  return unless ref($wanted) eq 'HASH' && $wanted->{$name};
  return unless ($pms->{conf}->{test_types}{$name}//-1)==$Mail::SpamAssassin::Conf::TYPE_META_TESTS;
  my $hits=$pms->{clamshield_rbl_meta_hits} //= {};
  my $charges=$pms->{clamshield_rbl_meta_charges} //= {};
  my $score=$name =~ /\A__/ ? 0 : $options->{score};
  if (!numeric($score,100) || ++$hits->{$name}>1) {$pms->{clamshield_rbl_meta_invalid}=1;return;}
  $charges->{$name} += $score;
}

sub replay {
  my ($pms)=@_;my $conf=$pms->{conf};
  my $plans=$conf->{clamshield_rbl_meta_plans};return undef unless ref($plans) eq 'HASH' && keys(%$plans);
  my $set=$conf->get_score_set();my $score=$pms->get_score();my $required=$pms->get_required_score();
  my $invalid=$pms->{clamshield_rbl_meta_invalid} || !numeric($score,1000000) || !numeric($required,1000000) ||
    !numeric($set,3) || $set<0 || int($set)!=$set;
  # Use spamd's own formatter, including its non-spam threshold clamp. Exim
  # truncates this wire value, not the unrounded engine score recorded below.
  my $wire=$invalid ? 0 : Mail::SpamAssassin::Util::get_tag_value_for_score($score,$required,$pms->is_spam());
  my $result={schema=>2,plans=>[sort keys %$plans],score_set=>$invalid ? 0 : 0+$set,
    engine_score=>numeric($score,1000000) ? 0+$score : 0,
    required_score=>numeric($required,1000000) ? 0+$required : 0,native_score_int=>int(($wire+.001)*10),
    complete=>JSON::PP::true,reason=>undef,counts=>{},weights=>{},hits=>{},charges=>{}};
  my $reason=($pms->{rule_errors} || $pms->{deadline_exceeded}) ? 'engine-incomplete' : undef;
  my $ready=$pms->{tests_already_hit};
  if (ref($ready) ne 'HASH') {$invalid=1;$ready={};}
  for my $name (sort keys %{$conf->{clamshield_rbl_meta_input}//{}}) {
    my $count=$ready->{$name};
    if (!defined($count)) {$result->{counts}{$name}=undef;$reason //= 'unready-input';next;}
    if (!numeric($count,1000) || $count<0 || int($count)!=$count) {$invalid=1;next;}
    $result->{counts}{$name}=0+$count;
  }
  for my $name (sort keys %{$conf->{clamshield_rbl_meta_rule}//{}}) {
    my $weight=$name =~ /\A__/ ? 0 : $conf->{scores}{$name};
    if (!defined($weight) || ($conf->{test_types}{$name}//-1)!=$Mail::SpamAssassin::Conf::TYPE_META_TESTS) {
      # A shared request can include a meta that exists only in the other
      # service's configuration. It is unknown here, never a zero-score rule.
      $result->{weights}{$name}=undef;$result->{hits}{$name}=0;$result->{charges}{$name}=0;
      $reason //= 'unavailable-rule';next;
    }
    if (!numeric($weight,100)) {$invalid=1;next;}
    $result->{weights}{$name}=0+$weight;
    $result->{hits}{$name}=0+($pms->{clamshield_rbl_meta_hits}{$name}//0);
    $result->{charges}{$name}=0+($pms->{clamshield_rbl_meta_charges}{$name}//0);
    $invalid=1 if abs($result->{charges}{$name}-$weight*$result->{hits}{$name})>0.00000001;
  }
  if ($invalid) {
    $reason='invalid-runtime';$result->{$_}={} for qw(counts weights hits charges);
  }
  if (defined($reason)) {$result->{complete}=JSON::PP::false;$result->{reason}=$reason;}
  return $result;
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
  my (%domains,%hosts);
  # Use SA's MIME/HTML decoding, redirector handling and registry boundaries.
  # Never parse raw headers into an IP identity or export URI paths/query text.
  my $uris = $pms->{uri_detail_list_run} ? $pms->get_uri_detail_list() : undef;
  $reason //= 'parser-incomplete' unless $pms->{uri_detail_list_run};
  $reason //= 'discovery-limit' if $pms->{uri_truncated};
  if (ref($uris) ne 'HASH') { $reason //= 'invalid-domain'; $uris = {}; }
  my @uris = sort keys %$uris;
  if (@uris > 10000) { $reason //= 'discovery-limit'; $#uris = 9999; }
  my $host_reason=$reason;
  my $skip = $conf->{uridnsbl_skip_domains} // {};
  for my $uri (@uris) {
    next if $conf->{uridnsbl_skip_mailto} && $uri =~ /\Amailto:/i;
    my $info = $uris->{$uri};
    if (ref($info) ne 'HASH' || ref($info->{hosts}) ne 'HASH' || !keys(%{$info->{hosts}})) {
      $reason //= 'invalid-domain' if $uri =~ /\Ahttps?:\/\//i;
      $host_reason //= 'invalid-domain' if $uri =~ /\Ahttps?:\/\//i;
      next;
    }
    for my $host (keys %{$info->{hosts}}) {
      my $domain = $info->{hosts}->{$host};
      # Literal IPs are URI-host subjects, never DBL domain inputs or sender IPs.
      if ($host =~ /\A[0-9.]+\z/ || $host =~ /:/) {
        my $ip=lc($host);$ip =~ s/\A\[|\]\z//g;
        next if $skip->{lc($host)} || $skip->{$ip};
        if (defined(inet_pton($ip =~ /:/ ? AF_INET6 : AF_INET,$ip))) {$hosts{$ip}=undef;}
        else {$host_reason //= 'invalid-domain';}
        next;
      }
      if (!valid_domain($domain) || !valid_domain($host) || !($host eq $domain || $host =~ /\.\Q$domain\E\z/)) {
        $reason //= 'invalid-domain';$host_reason //= 'invalid-domain';next;
      }
      next if $skip->{lc($host)} || $skip->{$domain};
      $domains{$domain} = 1;
      $hosts{$host}=$domain;
    }
  }
  my @domains = sort keys %domains;
  if (@domains > 20) { $reason //= 'discovery-limit'; $#domains = 19; }
  my @hosts=sort keys %hosts;
  if (@hosts>20) {$host_reason //= 'discovery-limit';$#hosts=19;}
  my $result={
    schema=>3, revision=>$conf->{clamshield_rbl_revision} // '',
    producer_sha256=>$producer_sha256,
    zones_sha256=>sha256_hex(join("\n", sort keys %$zones)."\n"),
    delegated=>$proven ? JSON::PP::true : JSON::PP::false,
    complete=>defined($reason) ? JSON::PP::false : JSON::PP::true,
    reason=>$reason, domains=>\@domains,
    hosts=>[map {{host=>$_,domain=>$hosts{$_}}} @hosts],
    hosts_complete=>defined($host_reason) ? JSON::PP::false : JSON::PP::true,hosts_reason=>$host_reason,
  };
  my $meta=replay($pms);
  if (defined($meta)) {$result->{meta}=$meta;}
  my $encoded=JSON::PP->new->canonical->ascii->encode($result);
  if (length($encoded)>8000 && defined($meta)) {
    # Stay inside the existing native transport bound. Never truncate counts
    # and pretend missing fields were negative; preserve a fixed failure state.
    $meta->{$_}={} for qw(counts weights hits charges);
    $meta->{complete}=JSON::PP::false;$meta->{reason}='evidence-limit';
    $encoded=JSON::PP->new->canonical->ascii->encode($result);
  }
  # Keep the existing native8192-byte transport bound. Truncating discovery
  # changes its explicit coverage, never turns omitted hosts into negatives.
  while (length($encoded)>8000 && @{$result->{hosts}}) {
    pop @{$result->{hosts}};$result->{hosts_complete}=JSON::PP::false;
    $result->{hosts_reason} //= 'discovery-limit';
    $encoded=JSON::PP->new->canonical->ascii->encode($result);
  }
  while (length($encoded)>8000 && @{$result->{domains}}) {
    pop @{$result->{domains}};$result->{complete}=JSON::PP::false;
    $result->{reason} //= 'discovery-limit';
    $encoded=JSON::PP->new->canonical->ascii->encode($result);
  }
  return $encoded;
}
1;
