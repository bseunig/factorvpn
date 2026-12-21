# Sicherheit

## Eine Lücke melden

Bitte melden Sie Sicherheitslücken **nicht** als öffentliches Issue, sondern vertraulich über GitHub:
[Security > Report a vulnerability](https://github.com/bseunig/factorvpn/security/advisories/new).

Hilfreich sind die Version (FactorVPN > Einstellungen > Updates), die macOS-Version und eine Beschreibung, wie sich das Problem auslösen lässt. Schicken Sie bitte **keine echten Zugangsdaten**, TOTP-Secrets, Profile oder privaten Schlüssel; der Testserver in `TestServer/` genügt für Beispiele.

## Unterstützte Fassungen

Sicherheitsupdates gibt es für die jeweils neueste veröffentlichte Fassung. FactorVPN sucht selbst danach.

Lücken in OpenVPN 3 Core, OpenSSL und Sparkle betreffen auch FactorVPN. Korrigierte Fassungen dieser Bibliotheken werden zeitnah übernommen und als Update ausgeliefert.

## Was FactorVPN schützt und was nicht

- Ein gespeichertes TOTP-Secret schwächt den zweiten Faktor. Das ist bekannt und gewollt, siehe [README](README.md).
- „Änderungen schützen“ schützt die Oberfläche, nicht gegen andere Programme desselben Benutzers. Passwort und Secret schützt der Zugriffsschutz des Schlüsselbund-Eintrags.
- Bei On-Demand liegt eine Kopie der Zugangsdaten im System-Schlüsselbund. Administratoren dieses Macs könnten sie auslesen; die App weist vor dem Einschalten darauf hin.
- Updates werden nur mit gültiger Signatur von Feed und DMG installiert.
