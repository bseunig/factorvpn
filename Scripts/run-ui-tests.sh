#!/bin/zsh
# UI tests (stages 5 and 6). After performAccessibilityAudit the XCTest runner no longer reliably
# finds windows that later app instances open (Settings after ⌘,), so the keyboard flows and every
# audit test get a runner of their own. Keep the list below in step with AccessibilityAuditTests.swift.
# Extra arguments go to every xcodebuild call, e.g. TEST_RUNNER_AUDIT_STRICT_CONTRAST=1.
set -uo pipefail
cd ${0:A:h:h}
base=(xcodebuild -project FactorVPN.xcodeproj -scheme FactorVPN-UITests -configuration Debug
      -destination 'platform=macOS' -derivedDataPath build/DerivedData -allowProvisioningUpdates "$@")
$base test -skip-testing:FactorVPNUITests/AccessibilityAuditTests; keyboard=$?
audit=0
for name in 'setup(dark:)' 'emptyMainWindow()' 'mainWindowDisconnectedAndConnected(dark:)' 'otherUsersTunnel()' \
            'searchWithManyConnections()' 'editor()' 'importSheet(file:)' 'logWindow()' 'settingsPanesAndLicense()'; do
  $base test-without-building "-only-testing:FactorVPNUITests/AccessibilityAuditTests/$name" || audit=1
done
print "Tastaturabläufe: $([[ $keyboard == 0 ]] && print bestanden || print FEHLGESCHLAGEN)"
print "Barrierefreiheits-Audit: $([[ $audit == 0 ]] && print bestanden || print FEHLGESCHLAGEN)"
(( keyboard == 0 && audit == 0 ))
