# MeinVPN – Spezifikation

Nativer OpenVPN-Client für macOS 27 (Apple Silicon), verteilt als direkter Download außerhalb des App Store. Er läuft ohne Geräteregistrierung auf jedem Mac mit Apple-Chip und macOS 27. `MeinVPN` ist ein Arbeitstitel; „OpenVPN“ darf nicht im App-Namen stehen (Marke).

Besonderheit: Die App speichert neben Benutzername und Passwort ein TOTP-Secret und setzt bei **jeder** Anmeldung einen frischen Code an das Passwort. Dass das den zweiten Faktor schwächt, ist bekannt und gewollt.

## 1. Arbeitsregeln für Claude Code

- Etappen aus Abschnitt 10 der Reihe nach bearbeiten. Nach jeder Etappe: bauen, Tests ausführen, committen, Abnahme melden, **anhalten**.
- Nichts behaupten, was nicht ausgeführt wurde. Fehlgeschlagenes und Ungeprüftes ausdrücklich nennen.
- Apple-APIs und Xcode-Verhalten in der aktuellen Dokumentation nachschlagen statt aus dem Gedächtnis zu ergänzen.
- Sparsam kommentieren: nur das Warum, wo es nicht offensichtlich ist.
- Keine Geheimnisse in Repo, Logs, Testausgaben, Absturzberichten oder Prompts. Nach echten Zugangsdaten wird nie gefragt; getestet wird gegen den Testserver.
- Keine Drittanbieter-Pakete außer Sparkle und den für OpenVPN 3 Core nötigen. TOTP mit CryptoKit selbst umsetzen.
- Schritte, die nur der Benutzer erledigen kann (Apple-Anmeldung, Zertifikate und Profile, System Extension und VPN-Konfiguration erlauben, Touch ID), klar ansagen und darauf warten.
- SIP bleibt an. Keine Lösung, die ein Abschalten von SIP oder Gatekeeper verlangt, weder beim Entwickeln noch beim Nutzer.
- Swift 6 mit strikter Nebenläufigkeit. Oberfläche auf Deutsch, Texte über String Catalog.

## 2. Festgelegte Technik

| Bereich | Vorgabe |
| --- | --- |
| Ziel | macOS 27.0, arm64, Xcode 27.3 oder neuer |
| Oberfläche | SwiftUI; AppKit nur, wo SwiftUI nicht reicht |
| VPN | `NEPacketTunnelProvider` als **System Extension**, aktiviert über `OSSystemExtensionRequest`, gesteuert über `NETunnelProviderManager` |
| OpenVPN | OpenVPN 3 Core, Tag `release/3.11.8` oder neuerer stabiler Tag, Lizenzwahl MPL 2.0 |
| Krypto | aktuelle unterstützte OpenSSL-Version, statisch gelinkt |
| Brücke | schmale Objective-C++-Schicht; keine C++-Typen in Swift |
| Signierung | Entwicklung: Apple Development, automatisch. Veröffentlichung: Developer ID, notarisiert, per Skript (Abschnitt 12) |
| Austausch App ↔ Extension | XPC über `NEMachServiceName` |
| Updates | Sparkle 2 (2.11.0 oder neuer) |
| Sandbox | App und Extension in der App Sandbox, Hardened Runtime aktiv |

Apple lässt für Developer ID nur die System Extension zu; als App Extension geht ein Packet Tunnel Provider nur über den App Store (TN3134). Folgen, die überall zu beachten sind:

- Die Extension läuft als **root** in einem langlebigen Prozess, der mehrere Tunnel nacheinander bedient. Das Ende eines Tunnels beendet den Prozess nicht, also Zustand und Geheimnisse ausdrücklich aufräumen.
- Sie hat keinen Zugriff auf den Data-Protection-Schlüsselbund und keinen Benutzerkontext. App-Group-Container von App und Extension liegen an verschiedenen Orten und taugen nicht zum Datenaustausch.
- Sie gilt für den ganzen Mac. Mehrere Benutzer können die App gleichzeitig geöffnet haben.

Kein zusätzlicher privilegierter Helfer.

Entitlements:

| Target | Entitlements |
| --- | --- |
| App | App Sandbox, Network Extensions (`packet-tunnel-provider`), `com.apple.developer.system-extension.install`, App Group, Keychain Access Group, `network.client` (Updates), `files.user-selected.read-write`, Mach-Lookup-Ausnahme für Sparkle (`-spks`, `-spki`) |
| Extension | App Sandbox, Network Extensions (`packet-tunnel-provider`), App Group, `network.client`; `network.server` nur, falls nachweislich nötig |

Die App Group beginnt mit der Team-ID, `NEMachServiceName` mit der App Group. Der Dienstname endet auf die Build-Nummer (`….xpc.$(CURRENT_PROJECT_VERSION)`), Grund in 12.2. Für Developer ID heißt der Network-Extension-Wert in **beiden** Targets `packet-tunnel-provider-systemextension`; das erledigt das Release-Skript.

### 2.1 Entwickeln mit System Extension

- Die App muss aus `/Applications` laufen. Build-Post-Action kopiert sie mit `ditto` dorthin, das Run-Schema startet diese Kopie.
- `main.swift` der Extension protokolliert als Erstes eine Zeile und ruft dann `NEProvider.startSystemExtensionMode()` auf.
- Debug-Menü mit „Extension aktivieren“ und „deaktivieren“. Ablauf nach Änderungen: deaktivieren, bauen, aktivieren. `CFBundleVersion` bei jedem Build erhöhen, sonst kann die alte Fassung weiterlaufen. Entfernte Fassungen verschwinden erst nach einem Neustart.
- Zustand mit `systemextensionsctl list` prüfen. Debugger nur als root anhängen.

```
MeinVPN/        App: UI, Profile, Authentifizierung
Tunnel/         System Extension mit Packet Tunnel Provider
Shared/         Modelle, TOTP, XPC-Protokoll
OpenVPNBridge/  Objective-C++-Brücke
Vendor/         openvpn3 (Submodule auf festem Tag), Patches, Build-Skripte
TestServer/     Docker-Setup
Release/        Signieren, Notarisieren, DMG, Appcast
```

## 3. OpenVPN 3 Core einbinden

1. Skript `Vendor/build.sh` baut reproduzierbar für arm64/macOS 27 mit festgeschriebenen Versionen und geprüften SHA-256-Summen. Nötige Bibliotheken (asio, fmt, lz4, OpenSSL, ggf. jsoncpp/xxhash) aus dem Core-Repo ableiten (`vcpkg.json`, `deps/`).
2. `client/ovpncli.cpp` **und** `openvpn/crypto/data_epoch.cpp` mitkompilieren, sonst fehlen beim Linken Symbole.
3. `otp-hook.patch` anwenden. Er ergänzt `ProvideCreds::passwordProvider`.
4. `OPENVPN_EXTERNAL_TUN_FACTORY` definieren und einen eigenen `TunClient` schreiben, der Pakete über `packetFlow` liest und schreibt. Der normale macOS-Weg des Core würde selbst ein utun-Gerät und Routen anlegen und braucht root. Nicht per privater API oder Dateideskriptor-Suche an das utun-Gerät gehen.
5. Der Core läuft in der Extension als root und verarbeitet Daten aus dem Netz. Nur benötigte Teile einbauen, Compiler-Härtung einschalten (`-fstack-protector-strong`, libc++-Hardening), Ausnahmen an der Brücke abfangen.
6. Servereinstellungen über `TunProp::configure_builder` mit `TunBuilderCapture` einsammeln und in `NEPacketTunnelNetworkSettings` übersetzen: IPv4/IPv6, ein- und ausgeschlossene Routen, MTU, DNS-Server, Suchdomänen, Split-DNS. `block-ipv6` beachten; bei „Gesamter Verkehr“ eine IP-Familie, die der Server nicht anbietet, in den Tunnel leiten und verwerfen, statt sie am Tunnel vorbeizulassen.
7. Threads: `packetFlow`-Callbacks laufen nicht auf dem Core-Thread und werden in dessen `io_context` gereicht. `connect()` blockiert und braucht einen eigenen Thread.
8. Mit externem Tun ist die Schlaf- und Netzerkennung des Core nicht aktiv. Das übernimmt der Provider mit `sleep`/`wake` und `NWPathMonitor`.

## 4. Anmeldung und TOTP (Kernfunktion)

### 4.1 Bereits praktisch geprüft

Test unter Linux mit Core 3.11.8, OpenVPN-Server 2.6.19, TOTP-Prüfung und Neuverhandlung alle 70 s:

| Fall | Ergebnis |
| --- | --- |
| Code einmal erzeugt, fest übergeben | Abbruch mit `AUTH_FAILED` bei der ersten Neuverhandlung |
| wie oben, Profil mit `auth-nocache` | Abbruch mit `NEED_CREDS` |
| mit `otp-hook.patch`, auch mit `auth-nocache` | 2 Neuverhandlungen und 1 Neuverbindung, 4 von 4 Codes akzeptiert |
| mit Patch, Server mit `auth-gen-token` | ein Code beim Verbinden, danach Token |

Folge: Der Code wird **nicht** vor `connect()` berechnet, sondern im `passwordProvider` im Moment jeder Anmeldung. Unter macOS ist das noch nicht getestet.

### 4.2 TOTP

- RFC 6238, SHA-1/256/512, 6 oder 8 Stellen, Periode einstellbar; Standard SHA-1, 6, 30 s.
- Eingabe als Base32 (Leerzeichen, Bindestriche, Kleinbuchstaben tolerieren), `otpauth://`-URI oder Bild eines QR-Codes.
- Unit-Tests mit den RFC-6238-Testvektoren.

### 4.3 Anmeldearten je Verbindung

- nur Passwort
- **Passwort + Code** (Standard bei hinterlegtem Secret)
- Code + Passwort (OPNsense verwendet je nach Server-Einstellung diese Reihenfolge)
- Static Challenge, wenn das Profil `static-challenge` enthält (eigenes Antwortfeld des Protokolls)
- nur Zertifikat

Profile ohne Client-Zertifikat brauchen `disableClientCert`, sonst meldet der Core „Missing External PKI alias“. Beim Import automatisch erkennen.

### 4.4 Fehlversuche

- Bei `AUTH_FAILED` mit TOTP genau **einmal** automatisch wiederholen, und zwar erst im nächsten Zeitfenster. Manche Server lehnen einen schon benutzten Code ab.
- Danach anhalten, klare Meldung zeigen, nicht weiter probieren (Gefahr der Kontosperre). Diese Grenze gilt auch bei On-Demand.
- Netzfehler dagegen mit wachsendem Abstand wiederholen, höchstens alle 60 s.
- Hinweis auf eine falsche Systemuhr, wenn der Code abgelehnt wurde.

## 5. Schlüsselbund und Authentifizierung

### 5.1 Speicherung

- Verantwortlich ist die **App**: Data-Protection-Schlüsselbund des angemeldeten Benutzers, `ThisDeviceOnly`, keine iCloud-Synchronisierung.
- Pro Verbindung **ein** Eintrag mit Passwort, TOTP-Secret, Schlüssel-Passphrase und dem vollständigen Profil (enthält oft den privaten Schlüssel). So genügt eine Abfrage.
- Die Extension erhält die Daten beim Verbinden per XPC und hält sie nur im Arbeitsspeicher. Einzige Ausnahme ist On-Demand (5.4).
- In `providerConfiguration` und UserDefaults stehen nur Verbindungs-ID und unkritische Werte. `providerConfiguration` gilt als lesbar für andere.
- Gespeicherte Geheimnisse zeigt die Oberfläche nie an; sie lassen sich nur ersetzen.

### 5.2 Abfrage beim Verbinden, je Verbindung wählbar

| Stufe | Verbinden | Neuverbinden | Zugriffsschutz des Eintrags |
| --- | --- | --- | --- |
| Keine Abfrage | frei | frei | `AfterFirstUnlockThisDeviceOnly`, App liest ohne Nachfrage |
| **Beim Verbinden** (Standard) | Touch ID oder Passwort | frei | `WhenUnlockedThisDeviceOnly` + `.userPresence` |
| Immer | Touch ID oder Passwort | Touch ID oder Passwort | `WhenUnlockedThisDeviceOnly` + `.userPresence` |

Begriffe:

- **Verbinden:** Start durch den Benutzer oder nach dem Ende einer Sitzung (Trennen, Abmelden, Neustart, Absturz der Extension).
- **Neuverbinden:** neuer Aufbau nach Ruhezustand, Netzwechsel oder Abbruch.
- **Neuverhandlung:** Schlüsselwechsel in einer bestehenden Verbindung, meist stündlich. Hier wird **nie** gefragt, auch nicht bei „Immer“.

Umsetzung:

- Eine Network Extension kann kein Touch ID anzeigen. Die **App** liest den Eintrag mit `LAContext`, übergibt ihn per XPC und startet danach den Tunnel.
- Übergabe: Die App sendet die Daten mit Verbindungs-ID und erhält ein einmaliges Token. Es gilt 30 Sekunden und wird in `startVPNTunnel(options:)` mitgegeben. Geheimnisse selbst nie in `options` übergeben.
- Beim Ende jedes Tunnels überschreibt die Extension die Daten, auch wenn ihr Prozess weiterläuft. Nicht eingelöste Übergaben verfallen.
- Die App darf während der Verbindung beendet werden; der Tunnel bleibt bestehen und Neuverhandlungen funktionieren weiter.
- Stufe „Immer“: Bei Verbindungsverlust löscht die Extension die Daten, beendet den Tunnel mit einem eigenen Grund, und die App fragt neu. Ist der Mac gesperrt, erst nach dem Entsperren fragen. Läuft die App nicht, bleibt die Verbindung getrennt. Während einer Abfrage keine zweite öffnen.
- Startversuche ohne gültiges Token (Systemeinstellungen, andere Programme) lehnt die Extension mit verständlicher Meldung ab, außer bei eingerichtetem On-Demand.
- Passwort als Ersatz muss immer gehen (zugeklappter Mac, externe Tastatur), daher `.userPresence` und nicht `.biometryCurrentSet`.
- Ein Wechsel der Stufe verlangt Authentifizierung und legt den Eintrag mit neuem Zugriffsschutz neu an.

### 5.3 Schutz der Einstellungen

- Schalter „Änderungen schützen“, Standard **an**. Gilt für App-Einstellungen sowie Hinzufügen, Bearbeiten, Exportieren und Löschen von Verbindungen.
- Nach der Anmeldung bleibt der Bereich 5 Minuten offen (wählbar: sofort sperren, 1, 5, 15 Minuten). Bei „sofort sperren“ gibt „Entsperren …“ in den Einstellungen genau eine Änderung frei, höchstens 60 Sekunden lang. Er sperrt außerdem bei Bildschirmsperre, Ruhezustand und Beenden.
- Auch das Ausschalten des Schutzes verlangt Authentifizierung.
- Trennen geht immer ohne Abfrage.
- Grenze, im Hilfetext nennen: Das ist ein Schutz der Oberfläche. Einfache Einstellungswerte kann ein Prozess desselben Benutzers ändern, und die VPN-Konfiguration lässt sich in den Systemeinstellungen löschen. Passwort und Secret schützt der Zugriffsschutz des Schlüsselbund-Eintrags. Die Stufe einer Verbindung daher aus dem Eintrag ableiten, nicht aus UserDefaults.

### 5.4 On-Demand

Bei On-Demand startet macOS den Tunnel ohne die App. Die Extension braucht die Daten dann selbst und kann nur den dateibasierten **System-Schlüsselbund** nutzen.

- Nur mit „Keine Abfrage“ möglich. Den Schalter sonst deaktivieren und den Grund anzeigen.
- Beim Einschalten erklären: Passwort und Secret werden zusätzlich systemweit abgelegt, Administratoren dieses Macs könnten sie auslesen. Erst nach Zustimmung und Authentifizierung fortfahren.
- Die **Extension** schreibt die Kopie, nicht die App. Zugriff per ACL auf die Extension beschränken.
- Kopie löschen, sobald On-Demand ausgeschaltet, die Stufe geändert, die Verbindung gelöscht oder die Extension entfernt wird. Änderungen an den Zugangsdaten übernehmen.
- Lässt sich die Kopie nicht löschen, wird eine strengere Stufe nicht gespeichert und die Verbindung nicht gelöscht. Verwaiste Kopien räumt die App beim Start auf.
- Die Attribute des Eintrags kann jeder Benutzer lesen: Dort steht nur die Benutzer-ID, Benutzername und Server liegen im geschützten Inhalt.

### 5.5 XPC absichern

Der Dienst ist im ganzen System erreichbar, jeder Prozess kann eine Verbindung versuchen.

- App verbindet sich mit der Option `.privileged`.
- Extension prüft jede Verbindung mit einer Code-Signing-Anforderung: Apple-Anker, eigene Team-ID, Bundle-ID der App, derselbe Build; in veröffentlichten Fassungen zusätzlich Developer ID. Alles andere sofort ablehnen. Nicht über die Prozess-ID prüfen.
- Benutzer-ID der Verbindung bestimmen. Ein Benutzer sieht, steuert und überschreibt nur eigene Sitzungen und Kopien. Andere Benutzer erfahren höchstens, dass ein VPN aktiv ist; trennen darf es jeder Administrator.
- Schmales, versioniertes Protokoll mit Größenbegrenzung und fester Typliste. Bei abweichender Version von App und Extension erst aktualisieren, dann verbinden.
- Tests: falsch signierter Client, fremder Benutzer, abgelaufenes und doppelt benutztes Token, übergroße Nachricht.

## 6. Protokolle und Verschlüsselung

Grundsatz: alles, was OpenVPN 3 Core aktuell und sicher unterstützt. Unsicheres wird beim Import erkannt, erklärt und abgelehnt, nie still heruntergestuft.

| Stufe | Inhalt |
| --- | --- |
| **Standard** | UDP und TCP, IPv4 und IPv6, mehrere `remote`-Einträge; TLS 1.2 und 1.3; AES-128/192/256-GCM und ChaCha20-Poly1305; `tls-auth`, `tls-crypt`, `tls-crypt-v2`; Passwort, Zertifikat oder beides; Auth-Token |
| **Kompatibel** (je Verbindung, Standard aus, mit Hinweis) | AES-CBC mit HMAC für ältere Gegenstellen (`enableNonPreferredDCAlgorithms`) |
| **Abgelehnt** | BF-CBC, DES, CAST5, RC2; `secret` (statischer Schlüssel ohne TLS); TLS unter 1.2; `cipher none`, `auth none`; Zertifikate mit SHA-1 oder RSA unter 2048 Bit |
| **Technisch nicht möglich** | TAP/Layer 2 und `fragment` (unterstützt der Core nicht) |

Core-Konfiguration: `enableLegacyAlgorithms = false`, `tlsVersionMinOverride = "tls_1_2"`, `tlsCertProfileOverride = "preferred"`, `compressionMode = "no"`. Damit verstehen Profile mit `comp-lzo` oder `compress` nur noch den Rahmen ohne echte Kompression. Schickt der Server komprimierte Daten, mit klarer Meldung abbrechen.

Serverzertifikat immer prüfen. Fehlt `remote-cert-tls server` oder `verify-x509-name`, beim Import warnen.

Die Infoansicht zeigt TLS-Version, Datenverschlüsselung und Protokoll der laufenden Verbindung.

## 7. Import

- `.ovpn` und `.conf` per Dateidialog und Drag-and-drop; `.zip` und `.tgz` (übliche Firewall-Exporte) mit zugehörigen Zertifikatsdateien.
- Externe Dateien (`ca`, `cert`, `key`, `tls-auth`, `pkcs12` …) einbetten, fehlende gezielt nachfragen.
- Archive sind nicht vertrauenswürdig: Pfade mit `..`, absolute Pfade, Links und übergroße Inhalte ablehnen.
- `up`, `down`, `plugin`, `script-security` und andere ausführende Optionen nie ausführen; Hinweis anzeigen.
- Entpacken, Einbetten und Prüfen geschieht in der App, nie in der Extension.
- Prüfung über `eval_config`, danach Vorschau: Server, Protokoll, Anmeldeart, Verschlüsselung, Warnungen. Erst dann die Zugangsdaten abfragen.

## 8. Oberfläche

### 8.1 Gestaltung

- Standardelemente von macOS 27 verwenden; Liquid Glass entsteht dort von selbst. Eigene `glassEffect`-Flächen nur bei schwebenden Bedienelementen, nie hinter Listen oder Formularen.
- Hell/Dunkel, Akzentfarbe, „Transparenz reduzieren“, „Kontrast erhöhen“, „Bewegung reduzieren“, VoiceOver und Tastaturbedienung unterstützen.
- Status nie nur über Farbe zeigen, immer auch über Symbol und Text.

### 8.2 Hauptfenster

- `NavigationSplitView`: links Verbindungen mit Status, rechts Details der Auswahl.
- Details: große Verbinden/Trennen-Taste, Status, Dauer, Tunnel-IP, Server, Verschlüsselung, Datenmenge.
- Symbolleiste: Hinzufügen, Bearbeiten, Protokoll. Suche ab etwa acht Verbindungen.
- Leerer Zustand mit „Profil importieren“ und Ablagefläche.

### 8.3 Ersteinrichtung

Ablauf beim ersten Start, jeder Schritt mit kurzer Erklärung und sichtbarem Zustand:

1. Läuft die App nicht aus `/Applications`, zum Verschieben auffordern.
2. System Extension aktivieren. Verlangt macOS eine Freigabe, den passenden Bereich der Systemeinstellungen öffnen und auf das Ergebnis warten.
3. VPN-Konfiguration erlauben.
4. Erstes Profil importieren.

Abgelehnte, ausstehende und einen Neustart verlangende Zustände anzeigen und später wieder aufnehmen. Unter „Hilfe“ gibt es „MeinVPN vollständig entfernen“: Tunnel beenden, VPN-Konfigurationen, Schlüsselbund-Einträge samt Systemkopien und Extension entfernen.

### 8.4 Editor (Hinzufügen und Bearbeiten)

- Allgemein: Name, Symbol, Serverauswahl.
- Anmeldung: Benutzername, Passwort, Anmeldeart, TOTP-Secret (Text, URI oder QR-Bild) mit aktuellem Code und Restzeit zum Vergleich mit der Authenticator-App. Bei gespeicherten Secrets erst nach Authentifizierung.
- Sicherheit: Stufe aus 5.2, Kompatibilitätsschalter mit Erklärung.
- Verbindung: On-Demand (immer, nur bestimmte WLANs, außer in vertrauten WLANs), Protokoll erzwingen, gesamter Verkehr oder nur Serverrouten.
- „Verbindung testen“.

### 8.5 Menüleiste

- `MenuBarExtra`, abschaltbar; Symbol zeigt getrennt, verbindet, verbunden, Fehler.
- Verbindungen mit Schnellverbinden, Trennen, „Code kopieren“ (nach Authentifizierung, Zwischenablage nach 30 s leeren, falls unverändert), Fenster öffnen, Einstellungen, Beenden.

### 8.6 Einstellungen

- Allgemein: Start bei Anmeldung (`SMAppService`), Menüleistensymbol, Dock-Symbol, Mitteilungen, beim Start verbinden.
- Updates: automatisch suchen (Standard an), automatisch laden und installieren (Standard an), „Jetzt suchen“.
- Verbindung: automatisch neu verbinden, Verhalten nach Ruhezustand, beim Ruhezustand trennen, beim Abmelden trennen (Standard an; setzt auch die Extension durch, falls die App beendet ist), Zeitlimit, Datenverkehr außerhalb des VPN blockieren (`includeAllNetworks`), lokales Netz erlauben (`excludeLocalNetworks`). Routen des Tunnels gelten immer verbindlich (`enforceRoutes`).
- Sicherheit: „Änderungen schützen“, Dauer der Freigabe, Standardstufe für neue Verbindungen.
- Erweitert: Protokollstufe, Protokoll exportieren, Lizenzen.

Dock- und Menüleistensymbol dürfen nicht gleichzeitig aus sein. Es ist immer nur eine Verbindung aktiv; beim Wechsel wird die laufende sauber getrennt.

### 8.7 App-Icon

Ebenen als SVG auf voller Arbeitsfläche liefern, Zusammenbau als `.icon` in Icon Composer. Idee: einfacher Schild mit Tunnelbogen, wenige große Formen, kein Text. Standard, dunkel, klar und getönt prüfen. Kein OpenVPN-Logo nachahmen.

## 9. Verbindung halten und Protokoll

- Nach Ruhezustand und Netzwechsel: auf nutzbares Netz warten, kurz entprellen, dann neu verbinden. Während des Aufbaus `reasserting` setzen.
- Sperren allein trennt nicht; meist ist es der Ruhezustand. Beides testen.
- Logging über `Logger` mit `privacy: .private` für Benutzername, Server und IPs. Passwort, Code, Secret, Token und Schlüssel nie protokollieren, auch nicht bei höchster Stufe. Ein Test sucht die Geheimnisse des Testservers in allen Protokollen.

## 10. Etappen

**1 – Grundgerüst.** Targets, Entitlements, leere System Extension, abgesicherter XPC-Kanal, erste Fassung von `Release/release.sh`. *Abnahme:* Nach den Freigaben startet die Extension bei aktivem SIP, `startTunnel` erscheint im Protokoll, eine XPC-Testnachricht kommt an, ein falsch signierter Client wird abgewiesen. Die leere App läuft zusätzlich als notarisierte Developer-ID-Fassung. So zeigen sich Signierungsprobleme früh.

**2 – OpenVPN-Kern und Testserver.** Build-Skript, Patch, Brücke, `TestServer/`. *Abnahme:* Kommandozeilentest ohne Tunnel (`OPENVPN_FORCE_TUN_NULL`) besteht auf macOS alle Fälle aus 4.1.

**3 – Tunnel.** Eigener `TunClient`, Netzwerkeinstellungen, DNS, Statusübergabe. *Abnahme:* Ping und HTTP durch den Tunnel zum Testserver; Vollzugriff und Split-Tunnel; kein Verkehr der Extension durch den eigenen Tunnel.

**4 – Anmeldung und Sicherheit.** TOTP, Schlüsselbund, Token-Übergabe, drei Stufen, On-Demand-Ablage, Wiederholungslogik, Schutz der Einstellungen. *Abnahme:* Alle Stufen bei Verbinden, Ruhezustand, Netzwechsel und Neuverhandlung; zwei Neuverhandlungen ohne Abbruch; nach zwei abgelehnten Codes ist Schluss; die Tests aus 5.5 bestehen; nach dem Trennen hält die Extension keine Zugangsdaten mehr.

**5 – Oberfläche.** Ersteinrichtung, Hauptfenster, Import, Editor, Menüleiste, Einstellungen, On-Demand. *Abnahme:* Alle Abläufe per Tastatur; Vorschauen hell und dunkel; abgelehnte Profile zeigen den Grund.

**6 – Feinschliff.** Icon, Barrierefreiheit, Protokollprüfung, Lizenzen, README. *Abnahme:* Eine Stunde Dauerbetrieb mit kurzer Neuverhandlung ohne Abbruch, auch bei beendeter App; zweiter Benutzer auf demselben Mac sieht keine fremden Verbindungen.

**7 – Verteilung.** Release-Skript, DMG, Sparkle, vollständiges Entfernen. *Abnahme:* Das über den Browser geladene DMG läuft auf einem Mac oder in einer macOS-VM ohne Xcode und ohne Geräteregistrierung; drei aufeinanderfolgende Updates ersetzen App und Extension, XPC funktioniert danach jedes Mal ohne Neustart, auch wenn beim Beenden noch ein Tunnel lief; ein manipuliertes Update wird abgelehnt; nach dem Entfernen bleibt nichts zurück.

## 11. Testserver

Docker-Container mit aktuellem OpenVPN-Server, Wegwerf-Zertifikaten und dem öffentlichen Test-Secret `JBSWY3DPEHPK3PXP`. Schlüsseldateien in `.gitignore`.

```
dev tun
topology subnet
verify-client-cert none
username-as-common-name
script-security 2
auth-user-pass-verify /etc/openvpn/auth.sh via-file
keepalive 5 20
reneg-sec 70 70
```

Varianten:

1. ohne Token (wie oben)
2. mit `hand-window 20` und `auth-gen-token 600`
3. Prüfskript lehnt bereits benutzte Codes ab
4. Reihenfolge Code + Passwort
5. TCP mit `tls-crypt-v2`
6. AES-256-CBC (nur mit Kompatibilitätsschalter erreichbar)
7. BF-CBC bzw. `secret` als Profile, die der Import ablehnen muss

Echte Gegenstellen (OPNsense/pfSense, Securepoint, Sophos) testet der Benutzer selbst.

## 12. Signieren und Verteilen

### 12.1 Release-Skript

Xcode kennt die abweichenden Entitlement-Werte für Developer ID nach Apples Angaben nicht, der normale Export über „Direct Distribution“ scheitert (r. 108838909). Zuerst prüfen, ob die installierte Xcode-Version das inzwischen kann. Wenn nicht, erledigt es `Release/release.sh` nach Apples Anleitung „Exporting a Developer ID Network Extension“ (developer.apple.com/forums/thread/737894):

1. Archiv mit normaler Development-Signatur erzeugen, App mit `ditto` herauskopieren.
2. Entitlements von App und Extension auslesen und den Network-Extension-Wert auf `packet-tunnel-provider-systemextension` ändern. `get-task-allow` darf nicht enthalten sein.
3. In beide Bundles das jeweilige Developer-ID-Profil einsetzen.
4. Von innen nach außen mit `Developer ID Application` signieren (Sparkle mit `Installer.xpc`, `Autoupdate` und `Updater.app`, weitere Bibliotheken, Extension, App), mit `--timestamp` und `-o runtime`. Kein `--deep` beim Signieren.
5. Signatur und Entitlements prüfen.
6. DMG bauen und signieren, mit `notarytool submit --wait` einreichen, bei Ablehnung das Protokoll zeigen, danach das Ticket mit `stapler` anheften.
7. Mit `spctl` prüfen, anschließend mit gesetztem Quarantäne-Attribut starten.
8. Appcast mit `generate_appcast` erzeugen und signieren.
9. Zusammenfassung zeigen (Version, Build, Prüfsumme, Änderungen) und erst nach Bestätigung des Benutzers veröffentlichen: GitHub Release mit DMG, danach der Appcast.

Das Skript bricht beim ersten Fehler ab. Zertifikate, Profile und Zugangsdaten liegen nie im Repo; `notarytool` liest sie aus dem Schlüsselbundprofil `MeinVPN-Notary`.

Der Benutzer legt selbst an:

- Zertifikat „Developer ID Application“
- App-IDs für App und Extension mit Network Extensions und App Group, für die App zusätzlich System Extension
- zwei Developer-ID-Profile, je eines für App und Extension
- Notar-Zugang mit `xcrun notarytool store-credentials "MeinVPN-Notary"`
- Sparkle-Schlüssel mit `generate_keys`, samt Sicherung außerhalb des Macs

### 12.2 Automatische Updates

**Sparkle einrichten**

- `SUEnableInstallerLauncherService = YES` wegen der Sandbox, dazu die Mach-Lookup-Ausnahmen aus Abschnitt 2. Den Downloader-Dienst nicht einbauen.
- `SUPublicEDKey` setzen, `SUVerifyUpdateBeforeExtraction`, `SURequireSignedFeed` und `SURequireFeedBundleIdentifier` einschalten, `SUAllowsPackageUpdates` ausschalten.
- `SUFeedURL` ist in jeder ausgelieferten Fassung fest eingebaut. Daher eine dauerhaft eigene HTTPS-Adresse verwenden (eigene Domain, z. B. über GitHub Pages) und vor dem ersten Release beim Benutzer erfragen. Das DMG selbst liegt bei GitHub Releases.
- Der private Sparkle-Schlüssel bleibt im Schlüsselbund des Benutzers, nie im Repo oder in Protokollen.
- Keine Nutzungsdaten oder Systemprofile übertragen.

**Extension mit aktualisieren**

Sparkle tauscht nur die App. macOS arbeitet weiter mit seiner eigenen Kopie der alten Extension, bis die neue App sie ersetzt.

1. Updates im Hintergrund laden, aber eine laufende VPN-Verbindung nie dafür trennen. Installiert wird nach dem Trennen oder beim Beenden der App.
2. Beim Start vergleicht die App ihre Build-Nummer mit der aktiven Extension. Bei Abweichung die neue Fassung aktivieren (`actionForReplacingExtension` → `.replace`), eine ältere nie über eine neuere.
3. Läuft noch ein Tunnel mit der alten Extension, den Status nur über `NEVPNConnection` anzeigen und die Extension erst nach dem Trennen ersetzen.
4. Danach XPC prüfen. Antwortet die neue Extension nicht, einige Male wiederholen und dann einen Neustart des Macs vorschlagen, mit einfacher Erklärung.
5. Verlangt macOS eine erneute Freigabe oder einen Neustart (`willCompleteAfterReboot`), den Ablauf aus 8.3 wieder aufnehmen.

**Bekanntes macOS-Problem:** Nach dem Ersetzen einer Network System Extension kann XPC bis zum Neustart ausfallen, vor allem, wenn dabei ein Tunnel lief (FB17032197, bis Juni 2026 ohne Korrektur, developer.apple.com/forums/thread/779395). Der empfohlene Umweg ist ein eigener Dienstname je Build, daher die Build-Nummer in `NEMachServiceName`. Die App spricht immer den Namen ihrer eigenen Build-Nummer an. Vor Etappe 7 prüfen, ob es inzwischen eine Korrektur gibt.

### 12.3 Weitergabe

- MPL 2.0: geänderte Dateien von OpenVPN 3 Core samt `otp-hook.patch` öffentlich bereitstellen und in der App darauf verweisen.
- Lizenztexte aller eingebauten Bibliotheken anzeigen.
- README nennt deutlich, dass ein gespeichertes TOTP-Secret den zweiten Faktor schwächt und Betreiber des VPN das untersagen können.
- `SECURITY.md` mit Kontakt. Sicherheitsupdates von OpenVPN 3 Core und OpenSSL zeitnah ausliefern.
