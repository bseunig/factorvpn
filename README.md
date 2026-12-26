# FactorVPN

Nativer OpenVPN-Client für macOS 27 auf Macs mit Apple-Chip. FactorVPN speichert zu jeder Verbindung Benutzername, Passwort und ein TOTP-Secret und setzt bei jeder Anmeldung einen frischen Einmalcode an das Passwort. Für VPN-Zugänge, die Passwort und Code in einem Feld erwarten, entfällt so das Abtippen aus der Authenticator-App.

> **Vollständig mit Claude entwickelt.** Quelltext, Tests, Skripte und Dokumentation dieses Projekts hat Claude, das KI-Modell von Anthropic, in [Claude Code](https://claude.com/claude-code) geschrieben. Ein Mensch hat die fertige App getestet, den Code aber nicht geprüft. Mehr dazu unter [Entwicklung mit Claude](#entwicklung-mit-claude).

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/verbindung-dunkel.png"><img src="docs/screenshots/verbindung.png" width="900" alt="Hauptfenster von FactorVPN mit drei Verbindungen; „Büro“ ist verbunden, darunter stehen Dauer, Tunnel-IP, Server, Verschlüsselung und Datenmenge"></picture>

## Wichtiger Hinweis zum zweiten Faktor

**Ein gespeichertes TOTP-Secret schwächt den zweiten Faktor.** Der Code soll beweisen, dass Sie ein zweites Gerät besitzen. Liegt das Secret neben dem Passwort auf demselben Mac, genügt dieser Mac für beide Faktoren. FactorVPN schützt die Daten mit dem Schlüsselbund und auf Wunsch mit Touch ID bei jedem Verbinden, aber diese Schwächung bleibt.

**Betreiber eines VPN können das untersagen.** Klären Sie vor der Nutzung, ob Ihre Organisation das Speichern des TOTP-Secrets erlaubt. Wenn nicht, ist FactorVPN für diesen Zugang nicht geeignet: Eine Eingabe des Codes von Hand sieht die App nicht vor.

## Funktionen

- OpenVPN 3 Core: UDP und TCP, IPv4 und IPv6, mehrere Server, TLS 1.2 und 1.3, AES-GCM und ChaCha20-Poly1305, `tls-auth`, `tls-crypt`, `tls-crypt-v2`, Passwort, Zertifikat oder beides, Auth-Token, Static Challenge
- Import von `.ovpn` und `.conf`, auch aus `.zip`- und `.tgz`-Exporten von Firewalls; unsichere Profile (BF-CBC, DES, `secret`, TLS unter 1.2, schwache Zertifikate) werden mit Begründung abgelehnt; ausführende Optionen (`up`, `down`, `plugin` …) werden nie ausgeführt
- Drei Abfragestufen je Verbindung: keine Abfrage; Touch ID oder Passwort beim Verbinden; Touch ID oder Passwort auch nach Ruhezustand, Netzwechsel oder Abbruch
- On-Demand, Neuverbinden nach Ruhezustand und Netzwechsel, Menüleistensymbol, „Code kopieren“
- Bedienung vollständig per Tastatur und mit VoiceOver; Oberfläche auf Deutsch

Nicht möglich: TAP (Layer 2) und `fragment`; beides unterstützt OpenVPN 3 Core nicht.

## Voraussetzungen und Einrichtung

- macOS 27 auf einem Mac mit Apple-Chip
- DMG von den [Releases](https://github.com/bseunig/factorvpn/releases) laden, öffnen und FactorVPN auf „Applications“ ziehen. Die App muss im Ordner „Programme“ liegen.
- Beim ersten Start führt FactorVPN durch zwei Freigaben, die nur Sie erteilen können:
  1. die Systemerweiterung unter Systemeinstellungen > Allgemein > Anmeldeobjekte & Erweiterungen > Netzwerkerweiterungen
  2. die VPN-Konfiguration („FactorVPN möchte VPN-Konfigurationen hinzufügen“ > Erlauben)

### Schritt für Schritt

| | |
| --- | --- |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/einrichtung-dunkel.png"><img src="docs/screenshots/einrichtung.png" width="900" alt="Einrichtungsfenster mit vier Schritten; Schritt 2, „System Extension aktivieren“, ist an der Reihe"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/leer-dunkel.png"><img src="docs/screenshots/leer.png" width="900" alt="Leeres Hauptfenster mit der Taste „Profil importieren“ und einer Ablagefläche für Dateien"></picture> |
| **1. Einrichten:** Der Assistent führt durch die Freigaben. | **2. Profil importieren:** Datei auswählen oder ins Fenster ziehen. |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/import-dunkel.png"><img src="docs/screenshots/import.png" width="900" alt="Importvorschau mit Server, Protokoll, Anmeldung, Verschlüsselung und Steuerkanal"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/anmeldung-dunkel.png"><img src="docs/screenshots/anmeldung.png" width="900" alt="Formular mit Benutzername, Passwort, TOTP-Secret und dem aktuellen Code"></picture> |
| **3. Vorschau prüfen:** FactorVPN zeigt, was das Profil enthält. | **4. Anmeldung eintragen:** Das TOTP-Secret lässt sich auch aus einem QR-Bild übernehmen. |

## Sicherheit in Kürze

- Zugangsdaten liegen im Schlüsselbund Ihres Benutzers. Die Netzwerkerweiterung erhält sie nur für die Dauer einer Sitzung und überschreibt sie danach. Nur für On-Demand legt sie selbst eine Kopie im System-Schlüsselbund an, die nur sie ohne Rückfrage lesen kann; Administratoren dieses Macs könnten sie auslesen.
- App und Erweiterung sprechen über einen XPC-Kanal, der nur die FactorVPN-App desselben Builds annimmt.
- Die VPN-Konfiguration gilt für den ganzen Mac. Andere Benutzer desselben Macs sehen nur, dass ein VPN aktiv ist, nicht welches und wohin. Verbinden können sie sich erst, wenn die laufende Verbindung beendet ist.
- Passwörter, Codes, Secrets, Tokens und Schlüssel erscheinen in keinem Protokoll, auch nicht in der Stufe „Ausführlich“. Benutzername, Server und Adressen protokolliert FactorVPN als private Daten.

## Updates

FactorVPN sucht täglich nach Updates und installiert sie selbst; beides lässt sich unter Einstellungen > Updates abschalten. Feed und DMG müssen gültig signiert sein. Übertragen werden dabei keine Nutzungsdaten.

Eine laufende Verbindung trennt FactorVPN für ein Update nie. Installiert wird nach dem Trennen oder beim Beenden. Läuft der Tunnel dabei weiter, tauscht FactorVPN die Netzwerkerweiterung erst nach dem Trennen aus. Nur bei eingeschaltetem On-Demand ist dafür eine kurze Unterbrechung nötig; danach fragt die App.

## Vollständig entfernen

„Hilfe > FactorVPN vollständig entfernen …“ löscht Verbindungen, Schlüsselbund-Einträge, die Kopien für On-Demand, die VPN-Konfiguration und die Netzwerkerweiterung; macOS fragt dabei nach dem Passwort eines Administrators. Danach FactorVPN aus „Programme“ in den Papierkorb ziehen. Die letzten Dateien der Netzwerkerweiterung löscht macOS beim nächsten Neustart.

Das Entfernen gilt für den ganzen Mac. Gespeicherte Verbindungen **anderer** Benutzer liegen in deren Schlüsselbund, den nur sie selbst öffnen können; sie sollten ihre Verbindungen vorher in FactorVPN löschen.

Zurück bleiben leere Ordner, die macOS für jede App in der Sandbox anlegt und die eine App selbst nicht löschen darf. Sie enthalten keine Zugangsdaten. Wer auch sie entfernen will, gibt nach dem Neustart im Terminal ein:

```sh
rm -rf ~/Library/Containers/dev.seunig.FactorVPN ~/Library/Caches/dev.seunig.FactorVPN \
  ~/Library/"Group Containers"/V9PYQ4Z4R8.dev.seunig.FactorVPN \
  ~/Library/"Application Scripts"/{dev.seunig.FactorVPN,V9PYQ4Z4R8.dev.seunig.FactorVPN}
sudo rm -rf /var/root/Library/Containers/dev.seunig.FactorVPN.Tunnel \
  /var/root/Library/"Group Containers"/V9PYQ4Z4R8.dev.seunig.FactorVPN \
  /var/root/Library/"Application Scripts"/{dev.seunig.FactorVPN.Tunnel,V9PYQ4Z4R8.dev.seunig.FactorVPN}
```

## Aus den Quellen bauen

Benötigt Xcode 27.3 oder neuer und ein Apple-Developer-Konto (Signieren mit Apple Development).

```sh
git clone --recurse-submodules https://github.com/bseunig/factorvpn.git
cd factorvpn
Vendor/build.sh            # OpenSSL 3.5 (statisch), asio und OpenVPN 3 Core mit Patches
xcodebuild -project FactorVPN.xcodeproj -scheme FactorVPN -configuration Debug \
  -destination 'platform=macOS' -derivedDataPath build/DerivedData -allowProvisioningUpdates build \
  && Scripts/install-debug-build.sh
```

Weitere Befehle (Tests, Testserver, Abnahmeskripte) stehen in [CLAUDE.md](CLAUDE.md), die Spezifikation in [SPEC.md](SPEC.md). Der Testserver in `TestServer/` läuft in Docker und verwendet nur Wegwerf-Zertifikate und das öffentliche Test-Secret `JBSWY3DPEHPK3PXP`.

## Entwicklung mit Claude

FactorVPN ist vollständig mit Claude entstanden: App, Netzwerkerweiterung, OpenVPN-Brücke, Tests, Testserver, Release-Skripte und Dokumentation. Ein Mensch gab die Ziele vor, traf die Entscheidungen und übernahm die Schritte, die Claude nicht ausführen kann, etwa Freigaben in macOS, Zertifikate und Touch ID. Er hat auch die fertige App getestet. Eine Prüfung des Codes durch Menschen hat nicht stattgefunden. Nicht von Claude stammen die unter [Lizenz](#lizenz) genannten Komponenten.

Gearbeitet wurde in Etappen nach [SPEC.md](SPEC.md), jede mit Tests und einer Abnahme am Ende. Die Arbeitsregeln für Claude stehen in [CLAUDE.md](CLAUDE.md).

## Lizenz

FactorVPN steht unter der [Mozilla Public License 2.0](LICENSE). Sicherheitslücken bitte wie in [SECURITY.md](SECURITY.md) beschrieben melden.

FactorVPN enthält:

| Komponente | Lizenz |
| --- | --- |
| OpenVPN 3 Core 3.11.8 | Mozilla Public License 2.0 (Lizenzwahl aus MPL 2.0 / AGPL 3.0) |
| OpenSSL 3.5 | Apache License 2.0 |
| asio 1.24 | Boost Software License 1.0 |
| Sparkle 2.11 | MIT |

Die Lizenztexte zeigt die App unter Einstellungen > Erweitert > Lizenzen. Die Änderungen an OpenVPN 3 Core stehen als Patches in [`Vendor/patches/`](Vendor/patches), darunter `otp-hook.patch`. `Vendor/build.sh` wendet sie auf den festen Tag des Submodules `Vendor/openvpn3` an.

OpenVPN ist eine eingetragene Marke von OpenVPN Inc. FactorVPN ist ein unabhängiges Projekt und steht in keiner Verbindung zu OpenVPN Inc.
