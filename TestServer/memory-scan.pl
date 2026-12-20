# Counts the test secrets in a core file: password, Base32 secret, decoded key, and password and
# secret as UTF-16. "factorvpn-testserver" (container name) is not the password.
#   perl TestServer/memory-scan.pl CORE
my $c = do { local $/; <> };
my $w = sub { join "\\x00", map { quotemeta } split //, $_[0] };
my @p = (qr/factorvpn-test(?!s)/, qr/JBSWY3DPEHPK3PXP/, qr/Hello!\xde\xad\xbe\xef/,
         qr/@{[$w->("factorvpn-test")]}\x00(?!s\x00)/, qr/@{[$w->("JBSWY3DPEHPK3PXP")]}/);
print join(" ", map { my $n = () = $c =~ /$_/g; $n } @p), "\n";
