#!/bin/zsh
# Clean macOS VM for the release acceptance (Virtualization framework, nothing third-party).
#   Release/vm/vm.sh install              download macOS from Apple and install it (once, ~20 GB download)
#   Release/vm/vm.sh first-start          creates the account "tester" (admin, automatic login, SSH)
#   Release/vm/vm.sh authorize            allows this Mac's test key to log in, once after first-start
#   Release/vm/vm.sh prepare              copies prepare-guest.sh, which the user runs in the VM
#   Release/vm/vm.sh start | stop         opens the VM in a window / shuts it down
#   Release/vm/vm.sh save|restore <name>  copies the VM's disk (APFS clone); VM must be off
#   Release/vm/vm.sh do <command> …       clicks and types in the VM window, see runCommands in vm-tool.swift
#   Release/vm/vm.sh ip | ssh [command]   address of / shell in the VM
# Everything lives in build/vm (not in git). The password only protects this throwaway VM.
set -euo pipefail
root=${0:A:h:h:h}
vm=$root/build/vm/macos
bundle=$root/build/vm/FactorVPN-Test-VM.app
tool=$bundle/Contents/MacOS/vm-tool
key=$root/build/vm/ssh-key
export FACTORVPN_VM_USER=tester FACTORVPN_VM_PASSWORD=factorvpn-vm

build() {
  mkdir -p ${tool:h}
  [[ $tool -nt $root/Release/vm/vm-tool.swift ]] 2>/dev/null && return
  xcrun swiftc -swift-version 6 -O -target arm64-apple-macos27.0 -o $tool $root/Release/vm/vm-tool.swift
  local entitlements=$root/build/vm/vm-tool.entitlements
  print '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.security.virtualization</key><true/></dict></plist>' > $entitlements
  plutil -create xml1 $bundle/Contents/Info.plist
  plutil -insert CFBundleIdentifier -string dev.seunig.FactorVPN.TestVM $bundle/Contents/Info.plist
  plutil -insert CFBundleName -string FactorVPN-Test-VM $bundle/Contents/Info.plist
  plutil -insert CFBundleExecutable -string vm-tool $bundle/Contents/Info.plist
  plutil -insert CFBundlePackageType -string APPL $bundle/Contents/Info.plist
  codesign -f -s - --entitlements $entitlements $bundle
}
running() { pgrep -qf "^$tool run"; }
ip() { awk '/ip_address=/ {split($1, a, "="); ip = a[2]} /hw_address=1,d6:a7:58:8e:78:7$/ {print ip; exit}' /var/db/dhcpd_leases; }
guest() {
  ssh -i $key -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -o ConnectTimeout=5 $FACTORVPN_VM_USER@$(ip) "$@"
}

case ${1:-} in
  install) build; exec $tool install $vm ;;
  first-start) build; exec $tool run $vm --provision ;;
  start) build; running && { print "VM läuft schon"; exit 0; }
         nohup $tool run $vm >$root/build/vm-run.log 2>&1 &
         for _ in {1..60}; do sleep 3; guest true 2>/dev/null && exit 0; done; exit 1 ;;
  stop) guest "sudo -n shutdown -h now" || pkill -TERM -f "^$tool run"
        for _ in {1..60}; do running || exit 0; sleep 1; done; exit 1 ;;
  save) running && { print -u2 "Erst die VM ausschalten"; exit 1; }
        rm -rf $vm-${2:?Name fehlt}; cp -cR $vm $vm-$2; rm -f $vm-$2/Restore.ipsw ;;
  restore) running && { print -u2 "Erst die VM ausschalten"; exit 1; }
        [[ -d $vm-${2:?Name fehlt} ]] || { print -u2 "Kein Stand $2"; exit 1; }
        for f in Disk.img AuxiliaryStorage; do rm -f $vm/$f; cp -c $vm-$2/$f $vm/$f; done ;;
  authorize) # asks for the VM's password; afterwards the test key logs in
        [[ -f $key ]] || ssh-keygen -q -t ed25519 -N '' -C factorvpn-vm -f $key
        ssh -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
          $FACTORVPN_VM_USER@$(ip) 'mkdir -p -m 700 .ssh && cat >> .ssh/authorized_keys' <$key.pub ;;
  prepare) # copies the test CA and prepare-guest.sh; run the latter in the VM's Terminal
        guest 'cat > ca.crt' <$root/build/vm/tls/ca.crt
        guest 'cat > prepare-guest.sh' <${0:A:h}/prepare-guest.sh
        guest "cp prepare-guest.sh prepare-guest.command; chmod +x prepare-guest.command; open prepare-guest.command"; print "Jetzt im Terminal der VM die Passwörter eingeben" ;;
  do) shift; print -rl -- "$@" >$vm/commands.txt; count=$(grep -c "Befehle ausgeführt" $root/build/vm-run.log || true)
      pkill -USR1 -f "^$tool run"
      for _ in {1..120}; do (( $(grep -c "Befehle ausgeführt" $root/build/vm-run.log) > count )) && exit 0; sleep 0.25; done; exit 1 ;;
  ip) ip ;;
  ssh) shift; guest "$@" ;;
  *) sed -n '2,12s/^# \{0,1\}//p' $0; exit 2 ;;
esac
