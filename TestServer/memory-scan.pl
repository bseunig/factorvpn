# Counts the test secrets in a core file: password, Base32 secret, decoded key, and password and
# secret as UTF-16. "factorvpn-testserver" (container name) is not the password.
#   perl TestServer/memory-scan.pl CORE [KEY-PEM-LINE KEY-HEX]
# With a private key: also a line of its PEM text and its raw value in both byte orders (OpenSSL).
my ($line, $hex) = splice(@ARGV, 1, 2);
my $c = do { local $/; <> };
my $w = sub { join "\\x00", map { quotemeta } split //, $_[0] };
my @p = (qr/factorvpn-test(?!s)/, qr/JBSWY3DPEHPK3PXP/, qr/Hello!\xde\xad\xbe\xef/,
         qr/@{[$w->("factorvpn-test")]}\x00(?!s\x00)/, qr/@{[$w->("JBSWY3DPEHPK3PXP")]}/);
if (defined $hex) {
  my $raw = pack("H*", $hex);
  push @p, qr/\Q$line\E/, qr/\Q$raw\E/, qr/\Q@{[scalar reverse $raw]}\E/;
}
print join(" ", map { my $n = () = $c =~ /$_/g; $n } @p), "\n";
