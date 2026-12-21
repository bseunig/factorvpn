#!/bin/zsh
# Runs inside the test VM, in its Terminal, started by the user (asks for the VM's password).
# Everything here concerns the throwaway VM only: password-free sudo for the test scripts, the hosts
# entry and test CA for the update feed, and a second standard user for the multi-user tests.
set -eu
print "$USER ALL=(ALL) NOPASSWD: ALL" | sudo tee /etc/sudoers.d/factorvpn-test >/dev/null
sudo chmod 440 /etc/sudoers.d/factorvpn-test
grep -q factorvpn.seunig.dev /etc/hosts || print "192.168.64.1 factorvpn.seunig.dev" | sudo tee -a /etc/hosts >/dev/null
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/ca.crt
id zweiter >/dev/null 2>&1 || { print "Passwort für den zweiten Benutzer „zweiter“ festlegen:"; sudo sysadminctl -addUser zweiter -fullName Zweiter -password -; }
sudo pmset -a displaysleep 0 sleep 0
curl -fsS https://factorvpn.seunig.dev/appcast.xml >/dev/null && print "Fertig: Feed erreichbar." || print "Der Feed ist nicht erreichbar (läuft feed-server.sh serve?)"
