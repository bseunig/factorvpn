# FactorVPN

Nativer OpenVPN-Client für macOS 27 mit TOTP, verteilt per Developer ID. Die vollständige Spezifikation steht in [SPEC.md](SPEC.md); „MeinVPN“ dort heißt hier FactorVPN.

## Arbeitsregeln (SPEC.md, Abschnitt 1)

- Etappen aus SPEC.md Abschnitt 10 der Reihe nach. Nach jeder Etappe: bauen, Tests ausführen, committen, Abnahme melden, **anhalten**.
- Nichts behaupten, was nicht ausgeführt wurde. Fehlgeschlagenes und Ungeprüftes ausdrücklich nennen.
- Apple-APIs und Xcode-Verhalten in der aktuellen Dokumentation nachschlagen statt aus dem Gedächtnis.
- Sparsam kommentieren: nur das Warum, wo es nicht offensichtlich ist.
- Keine Geheimnisse in Repo, Logs, Testausgaben, Absturzberichten oder Prompts. Nie nach echten Zugangsdaten fragen; getestet wird gegen den Testserver.
- Keine Drittanbieter-Pakete außer Sparkle und den für OpenVPN 3 Core nötigen. TOTP mit CryptoKit selbst.
- Schritte, die nur der Benutzer erledigen kann (Apple-Anmeldung, Zertifikate, Profile, Freigabe von System Extension und VPN-Konfiguration, Touch ID), klar ansagen und darauf warten.
- SIP und Gatekeeper bleiben an, beim Entwickeln und beim Nutzer.
- Swift 6 mit strikter Nebenläufigkeit. Oberfläche auf Deutsch (Entwicklungssprache `de`), Texte über String Catalogs.

## Aufbau

| Ordner | Inhalt |
| --- | --- |
| `FactorVPN/` | App (SwiftUI, Standard-Isolation `MainActor`); Updates mit Sparkle (Swift-Paket, feste Version) in `UpdateController.swift` |
| `Tunnel/` | System Extension mit Packet Tunnel Provider (Standard-Isolation `nonisolated`) |
| `Shared/` | in App, Extension und CoreCheck: Kennungen, XPC-Protokoll, TOTP |
| `OpenVPNBridge/` | Objective-C++-Brücke zu OpenVPN 3 Core; keine C++-Typen in Swift |
| `CoreCheck/` | Kommandozeilen-Prüfprogramm für Core und Brücke (`OPENVPN_FORCE_TUN_NULL`) |
| `Vendor/` | `openvpn3` (Submodule auf festem Tag), `patches/`, `build.sh`; Ergebnis in `Vendor/build/` (nicht im Repo) |
| `TestServer/` | Docker-Testserver (OrbStack), Varianten aus SPEC 11, Abnahmetest der Etappe 2 |
| `Config/` | `Base.xcconfig`, `OpenVPNCore.xcconfig` (Core-Pfade, Defines, Härtung); `BuildNumber.xcconfig` entsteht bei jedem Build und ist nicht im Repo |
| `Scripts/` | Build-Nummer, Kopie nach `/Applications`, XPC-Prüfprogramm |
| `Release/` | `release.sh` (bauen, notarisieren, Appcast, `--publish`), `notes/` (Versionshinweise je Version), `vm/` (Test-VM für die Abnahme) |

Das Projekt nutzt das JSON-Format `project.xcproj`. Änderungen an Zielen, Gruppen und Build-Einstellungen mit `xcrun xcodeproj` (siehe `xcrun xcodeproj help`). Schemata liegen in `FactorVPN.xcodeproj/xcshareddata/xcschemes/`.

Kennungen: App `dev.seunig.FactorVPN`, Extension `dev.seunig.FactorVPN.Tunnel`, App Group `V9PYQ4Z4R8.dev.seunig.FactorVPN`, `NEMachServiceName` = App Group + `.xpc.<Build-Nummer>`.

## Befehle

```sh
# Bauen (Debug) und nach /Applications kopieren. Die Build-Pre-Action setzt eine neue Build-Nummer.
xcodebuild -project FactorVPN.xcodeproj -scheme FactorVPN -configuration Debug \
  -destination 'platform=macOS' -derivedDataPath build/DerivedData -allowProvisioningUpdates build \
  && Scripts/install-debug-build.sh

# Unit-Tests
xcodebuild -project FactorVPN.xcodeproj -scheme FactorVPN -configuration Debug \
  -destination 'platform=macOS' -derivedDataPath build/DerivedData -allowProvisioningUpdates test

# UI-Tests (Etappe 5, 6): alle Abläufe nur per Tastatur, dazu Barrierefreiheits-Audit aller Fenster (AccessibilityAuditTests),
# App in der Simulation (ohne Extension, Schlüsselbund und VPN-Konfiguration). Jeder Audit-Test bekommt einen eigenen
# Runner: Nach performAccessibilityAudit findet XCTest neue Fenster späterer App-Starts nicht mehr zuverlässig.
# Braucht Tastaturnavigation (AppleKeyboardUIMode = 2), einmalig
# `automationmodetool enable-automationmode-without-authentication`, entsperrten Bildschirm, keine laufende
# FactorVPN-Instanz; Tastatur und Maus während des Laufs nicht benutzen. Mit „Kontrast erhöhen“ zusätzlich
# TEST_RUNNER_AUDIT_STRICT_CONTRAST=1 übergeben (Kontrastbefunde lassen den Test dann scheitern).
Scripts/run-ui-tests.sh [TEST_RUNNER_AUDIT_STRICT_CONTRAST=1]

# OpenVPN-3-Abhängigkeiten bauen (OpenSSL 3.5 LTS statisch, asio, Core mit Patches); einmalig und nach Pin-Änderungen
git submodule update --init && Vendor/build.sh

# Core-Abnahme gegen den Docker-Testserver (OrbStack muss laufen; dauert gut 10 Minuten)
TestServer/run-core-tests.sh [fixed nocache provider token]

# Tunnel-Abnahme (Etappe 3) mit dem Debug-Build in /Applications; FactorVPN darf nicht laufen.
# --activate ersetzt vorher die Extension. "full" leitet den ganzen Mac etwa eine Minute in den Container.
# ipv4only und blockipv6 prüfen, dass IPv6 nicht am Tunnel vorbeiläuft (leiten ebenfalls den ganzen Mac um).
TestServer/run-tunnel-tests.sh [--activate] [split full ipv4only blockipv6]

# Anmelde-Abnahme (Etappe 4): Stufen × Verbinden/Neuverhandlung/Netzwechsel, Abbruch nach zwei Codes,
# Token-Fälle, Variante 3, On-Demand. onConnect/always fragen Touch ID; --sleep schickt den Mac je Stufe
# in den Ruhezustand; der Netzwechsel schaltet WLAN kurz aus. Braucht vorher Scripts/xpc-probe.sh.
# "static" prüft die Static Challenge gegen Variante 8, "rejected" (Touch ID) eine abgelehnte Neuverhandlung
# in der Stufe „Immer“, "orphan" eine verwaiste On-Demand-Kopie.
TestServer/run-auth-tests.sh [--activate] [--sleep] [never onConnect always lockout tokens reuse ondemand static rejected orphan]

# Protokollprüfung (Etappe 6): sucht die Geheimnisse des Testservers in allen Protokollen. --profile erzeugt
# ein Konfigurationsprofil, das private Werte und Debug-Meldungen von FactorVPN sichtbar macht (macOS 27
# beachtet Enable-Private-Data nur aus einem Profil); der Benutzer installiert und entfernt es in
# Systemeinstellungen > Allgemein > Geräteverwaltung. Danach mit sudo die nur für root lesbaren Orte.
TestServer/run-log-audit.sh --profile
TestServer/run-log-audit.sh
sudo TestServer/log-audit-root.sh build/log-audit/<Lauf>

# Dauerbetrieb (Etappe 6): je Variante SOAK_MINUTES (60) mit reneg-sec 70 und beendeter App
TestServer/run-soak-test.sh [3 2]

# Prüfungen mit sudo (selbst im Terminal starten): Speicherabzug der Extension vor/nach dem Trennen,
# fremder Benutzer (nobody) gegen Status und On-Demand-Kopie
TestServer/run-root-checks.sh

# String Catalogs mit neuen Texten füllen (xcodebuild build tut das nicht, Xcode selbst schon)
xcodebuild -exportLocalizations -project FactorVPN.xcodeproj -localizationPath build/xcloc -exportLanguage de

# XPC-Abnahme: falsch signierte Clients und übergroße Nachrichten müssen abgewiesen werden
# (Extension muss aktiv sein); --foreign zusätzlich als Benutzer nobody (sudo)
Scripts/xpc-probe.sh [--foreign]

# Zustand der System Extension und Protokoll (in zsh /usr/bin/log, `log` ist dort ein Builtin)
systemextensionsctl list
/usr/bin/log show --last 15m --info --predicate 'subsystem == "dev.seunig.FactorVPN"'

# Notarisierte Developer-ID-Fassung mit signiertem Appcast (braucht Developer-ID-Zertifikat, Notar-Profil
# FactorVPN-Notary und den Sparkle-Schlüssel "FactorVPN" im Schlüsselbund). --test signiert mit einem
# Wegwerf-Schlüssel und lässt sich nicht veröffentlichen.
Release/release.sh [--version 1.0.1] [--test] [--install]
# Veröffentlichen erst nach Rückfrage: GitHub Release, dann Appcast im Zweig gh-pages
Release/release.sh --publish <Build>

# Test-VM (Etappe 7): sauberes macOS ohne Xcode in build/vm; Befehle und Reihenfolge stehen im Skript.
# feed-server.sh vertritt dort die echte Feed-Adresse, auch mit manipulierten Updates.
Release/vm/vm.sh
Release/vm/feed-server.sh publish <Build> [tamper-dmg|tamper-feed|unsigned|wrong-key|wrong-bundle]
Release/vm/feed-server.sh serve
```

## Entwickeln mit der System Extension

- Die App läuft nur aus `/Applications`. In Xcode kopiert die Pre-Action von „Run“ den Build dorthin und startet `/Applications/FactorVPN.app`. Das Kopieren hängt bewusst nicht am Build: Xcode baut im Hintergrund automatisch (Vorschau), und eine ausgetauschte App unter einem laufenden Prozess besteht die XPC-Signaturprüfung nicht mehr.
- Die Build-Nummer stammt aus der Pre-Action des jeweils vorigen Builds (Xcode liest die xcconfig vor der Pre-Action). Sie ist trotzdem bei jedem Build neu, und nur darauf kommt es an.
- Nach Änderungen an der Extension: bauen, in der App „Debug > Extension aktivieren“ (ersetzt die ältere Fassung). Entfernte Fassungen verschwinden erst nach einem Neustart.
- Der Core liegt auf einem System-Header-Pfad; Xcode übersetzt bei Änderungen dort nicht neu. `Vendor/build.sh` schreibt deshalb `Vendor/build/core-stamp.xcconfig`, dessen Define die Brücke nach jedem Core-Neubau neu übersetzen lässt. Nach Patch-Änderungen also immer `Vendor/build.sh` ausführen.
- Die Extension läuft als root und für den ganzen Mac. Debugger nur als root anhängen.
- Die VPN-Konfiguration merkt sich die Signatur-Anforderung der Extension. Nach einem Wechsel zwischen Developer-ID- und Entwicklungsfassung muss sie neu gespeichert werden, sonst meldet macOS „VPN-App ist nicht installiert“ (der Debug-Testablauf tut das selbst).
- Sockets der Extension verlassen den Mac nur über die primäre Schnittstelle. Der Testserver wird deshalb über die en0-Adresse des Macs angesprochen (OrbStack veröffentlicht den Port dort), nicht über OrbStacks `bridge100`.
- Der Core verlangt, dass der Tun nach `tun_start` verbunden ist; `setTunnelNetworkSettings` wird darum im io-Thread abgewartet.
- Geheimnisse reisen per XPC als eigener Datenblock (`SecretPayload`) neben dem JSON und liegen in der Extension nur in `SecretBytes`, die beim Ende des Tunnels überschrieben werden. Die Sperre in `SecretBytes` ist nicht rekursiv: im Block von `withUnsafeBytes`/`withBytesIfPresent` dasselbe Objekt nicht erneut anfassen.
- Debug-Starts tun nur etwas, wenn `FACTORVPN_TEST_ACTION` oder `FACTORVPN_TEST_PROFILE_BASE64` gesetzt ist (Testskripte).
- On-Demand startet nach jedem Fehlschlag sofort neu; die wachsende Wartezeit zählt deshalb die Extension über Sitzungen hinweg (`TunnelRegistry`).
- Schlüsselbund der App: Zugangsdaten in einem geschützten Eintrag (Stufe = dessen Zugriffsschutz), die unkritischen Einstellungen in einem zweiten, ungeschützten. macOS fragt sonst schon beim Lesen der Attribute eines geschützten Eintrags nach Touch ID.
- Die Netzbeobachtung der Extension zählt eigene `utun`-Schnittstellen nicht mit; sie wechseln bei jedem Setzen der Netzwerkeinstellungen und lösten sonst eine Schleife von Neuverbindungen aus.
- Abnahme mit Ruhezustand: `pmset sleepnow` schaltet bei zugeklapptem Mac mit externem Bildschirm nur den Bildschirm aus; der Benutzer wählt Apple-Menü > Ruhezustand. Die private WLAN-Adresse muss für den Netzwechsel-Test „Aus“ oder „Fest“ sein, sonst wechselt die Adresse des Macs und damit die des Testservers.

- Die XPC-Anforderung verlangt denselben Build auf beiden Seiten (`Identifiers.appCodeRequirement(build:)`), außerhalb von Debug auch Developer ID. Nach jedem Neubau gehören App und Extension also nur nach dem Aktivieren zusammen.
- `enforceRoutes` gilt nicht für Standardrouten: macOS sperrt dann, was nur die Standardroute trifft (gemessen auf macOS 27.3). `TunnelNetworkPlan` setzt deshalb zusätzlich die beiden Hälften des Adressraums (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`).
- Die Sandbox der Extension verbietet `utmpx`; wer am Bildschirm angemeldet ist, liefert `ConsoleSessions` aus dem Dynamic Store. Nach `cancelTunnelWithError` ruft macOS `stopTunnel` nicht auf: selbst aufräumen.
- `curl -6` mit Namen verbindet auch über IPv4 (`::ffff:…`); IPv6-Prüfungen nur mit fester Adresse. IPv6 am Tunnel vorbei wurde in der Test-VM mit einer gesetzten Standardroute und `tcpdump` geprüft.
- Verwaiste On-Demand-Kopien löscht die App beim Start. Debug-Builds nehmen die Testverbindung davon aus, außer mit `FACTORVPN_TEST_PRUNE=1`.
- Texte des Core (Serverantworten, Profilteile) nur `.private` protokollieren; öffentlich sind Domäne und Code (`TunnelError.logText`).
- Was der Core als Anweisung liest, muss auch der Import sehen: `setenv opt X`, `# OVPN_ACCESS_SERVER_…`-Kommentare und mehrfache Blöcke behandelt `ProfileDocument`. Bei einem Core-Update prüfen, ob neue Wege dazugekommen sind.

## Oberfläche (Etappe 5)

- Eine VPN-Konfiguration „FactorVPN“ für alle Verbindungen (bis Etappe 4 hieß sie „FactorVPN Test“; der neue Name kommt beim nächsten Speichern). Die Testskripte finden sie deshalb über ihre Dienstkennung, nicht über den Namen.
- Simulation für UI-Tests und Bildschirmfotos (nur DEBUG): Startargumente `-FactorVPNSimulation YES`, `-FactorVPNSimulationConnections <n>` (Standard 3), `-FactorVPNSimulationFreshSetup YES`. Startargumente kommen als Text an; Zahlen mit `integer(forKey:)` lesen.
- In Xcode-Vorschauen überspringt die Profilprüfung `eval_config` des Core: C++-Ausnahmen, die der Core intern fängt, lassen sich unter dem Vorschau-JIT nicht abwickeln und beenden den Vorschauprozess.
- Fokus beim Erscheinen eines Fensters oder Blatt-Schritts mit `initialFocus` setzen: AppKit wählt kurz nach dem Erscheinen selbst einen Ersthelfer und überschreibt `onAppear` und `defaultFocus`.
- Jede Funktion des Fensters und der Menüleiste hat einen Menübefehl mit Kurzbefehl (`AppCommands`). Bestätigungsdialoge für Löschen haben bewusst keine Standardtaste: Tab zu „Löschen“, Leertaste.
- In UI-Tests Texte im Bedienungshilfen-Baum suchen (Bezeichnungen wie „Ablagefläche für Profile“) und auf das Hauptfenster oder die Seitenleiste eingrenzen: das Menü des Menüleistensymbols listet alle Verbindungen ebenfalls.

## Feinschliff (Etappe 6)

- App-Icon: `FactorVPN/AppIcon.icon` (Icon Composer) mit SVG-Ebenen in `Assets/`. Darstellungen prüfen ohne Xcode-Oberfläche: `"/Applications/Xcode.app/Contents/Applications/Icon Composer.app/Contents/Executables/ictool" FactorVPN/AppIcon.icon --export-image --output-file x.png --platform macOS --rendition Default|Dark|ClearLight|ClearDark|TintedLight|TintedDark --width 512 --height 512 --scale 1`.
- Lizenztexte liegen in `FactorVPN/Licenses/` und stammen aus den Quellen in `Vendor/`. Nach einer Pin-Änderung in `Vendor/build.sh` Texte und Versionen in `LicensesView.swift` nachziehen.
- Die VPN-Konfiguration gilt für den ganzen Mac (`loadAllFromPreferences` liefert sie jedem Benutzer). Läuft der Tunnel oder On-Demand eines anderen Benutzers (`otherUserSession`, `configurationUsedByOtherUser`), speichert und trennt die App nichts; geänderte Optionen wirken beim nächsten eigenen Verbinden. Simulation: `-FactorVPNSimulationOtherUser YES`.
- Der Host der Unit-Tests startet das App-Modell nicht (`AppModel.isUnitTestHost`): Er würde sonst die VPN-Konfiguration neu speichern, auch während ein Tunnel läuft.
- UI-Tests starten mit `-ApplePersistenceIgnoreState YES`: Ein wiederhergestelltes Protokollfenster liegt sonst über dem Hauptfenster und verfälscht Kontrast-Audits.
- Barrierefreiheits-Audit: Unbenannte SwiftUI-Layoutgruppen, Picker ohne AXPress und Kontrast von Systemtext (sekundäre Farbe, Fenstertitel, `ContentUnavailableView`) meldet XCTest auch bei reinen Standardelementen. Der Test führt sie getrennt auf; eigene Befunde lassen ihn scheitern.
- Für den Dauerlauf und die Protokollprüfung nichts nach `/Applications` installieren: Die Skripte lesen dort den Dienstnamen der aktiven Extension.

## Verteilung (Etappe 7)

- Feed-Adresse und öffentlicher Update-Schlüssel stehen in `Config/Base.xcconfig` und in jeder ausgelieferten Fassung: nie ändern. `UpdateTests` prüft die Sparkle-Einstellungen der Info.plist.
- Debug-Builds starten Sparkle nicht. Updates nur mit `release.sh --test` in der VM prüfen.
- Nach einem Update läuft die alte Extension weiter, bis kein Tunnel mehr besteht (`AppModel.reconcileExtension`, Entscheidung in `ExtensionUpdateAction.decide`). Solange antwortet sie der neuen App nicht: Status nur über `NEVPNConnection`, die VPN-Konfiguration nicht speichern, den Besitzer des Tunnels aus der Verbindungs-ID der Konfiguration ableiten.
- On-Demand hält den Tunnel dauerhaft; dort ersetzt nur „Update abschließen“ mit Zustimmung. `onDemandPausedForUpdate` schaltet On-Demand auch nach einem Absturz dazwischen wieder ein.
- Der Dienstname je Build umgeht FB17032197; die Updates in der VM kamen damit ohne Neustart aus.
- `NSApplication.hide` statt eines unterdrückten Fensters nach stillen Updates: `defaultLaunchBehavior(.suppressed)` ließ das Dock-Symbol wirkungslos.
- Beim Entfernen erst die eigene Extension aktivieren, falls eine ältere läuft, sonst bleiben On-Demand-Kopien im System-Schlüsselbund. Leere Sandbox-Ordner kann die App nicht löschen (README).
- Passwörter in der VM gibt der Benutzer ein, auch das der VM selbst.
