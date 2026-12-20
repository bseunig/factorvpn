"""Checks one CoreCheck run against the expected outcome from SPEC 4.1.

Usage: evaluate.py <case> <client.json> <server.log> <client.log>
Prints one line starting with BESTANDEN or FEHLGESCHLAGEN plus the observed facts.
"""

import json
import re
import sys

case, client_path, server_path, client_log_path = sys.argv[1:5]

try:
    with open(client_path, encoding="utf-8") as f:
        run = json.load(f)
except (OSError, ValueError) as e:
    print(f"FEHLGESCHLAGEN {case}: keine Ausgabe von CoreCheck ({e})")
    sys.exit(0)
with open(server_path, encoding="utf-8", errors="replace") as f:
    server = f.read()
with open(client_log_path, encoding="utf-8", errors="replace") as f:
    client_log = f.read()

events = run["events"]
names = [e["name"] for e in events]
calls = run["providerCalls"]
auth_ok = len(re.findall(r"FACTORVPN-AUTH result=ok kind=code", server))
auth_reject = len(re.findall(r"FACTORVPN-AUTH result=reject", server))
soft_resets = len(re.findall(r"TLS: soft reset", server))
connected = names.count("CONNECTED")
status = f"{run['connectStatus']} {run['connectMessage']}".strip()


def first(name):
    return next((e["t"] for e in events if e["name"] == name), None)


facts = (
    f"Ereignisse={','.join(names)} Provider-Aufrufe={calls} Server: angenommen={auth_ok} "
    f"abgelehnt={auth_reject} Neuverhandlungen={soft_resets} connect()={status or 'ok'} "
    f"Token am Ende={run['sessionTokenAtEnd']}"
)

problems = []
if not events or first("CONNECTED") is None:
    problems.append("keine Verbindung")
# The password is "factorvpn-test"; the server's certificate name "factorvpn-testserver" is not a secret.
secret = re.compile(r"factorvpn-test(?!server)|JBSWY3DPEHPK3PXP")
if secret.search(client_log) or secret.search(json.dumps(run)):
    problems.append("Passwort oder Secret im Client-Protokoll")
if secret.search(server):
    problems.append("Passwort oder Secret im Server-Protokoll")

if case == "fixed":
    t = first("AUTH_FAILED")
    if t is None:
        problems.append("kein AUTH_FAILED")
    elif t < 60:
        problems.append(f"AUTH_FAILED zu früh ({t}s), nicht bei der Neuverhandlung")
    if auth_ok != 1 or auth_reject < 1:
        problems.append("Server sollte genau 1 Code annehmen und danach ablehnen")
elif case == "nocache":
    t = first("NEED_CREDS")
    if t is None and "NEED_CREDS" not in status:
        problems.append("kein NEED_CREDS")
    elif t is not None and t < 60:
        problems.append(f"NEED_CREDS zu früh ({t}s)")
    if "AUTH_FAILED" in names:
        problems.append("AUTH_FAILED statt NEED_CREDS")
elif case == "provider":
    if len(calls) != 4:
        problems.append(f"{len(calls)} statt 4 Provider-Aufrufe")
    if auth_ok != 4 or auth_reject != 0:
        problems.append(f"Server nahm {auth_ok} an und lehnte {auth_reject} ab, erwartet 4 und 0")
    if soft_resets < 2:
        problems.append(f"nur {soft_resets} Neuverhandlungen")
    if connected != 2 or not run["reconnectRequested"]:
        problems.append(f"{connected} statt 2 Verbindungen (1 Neuverbindung)")
    if any(e["fatal"] for e in events):
        problems.append("fataler Fehler")
elif case == "token":
    if len(calls) != 1:
        problems.append(f"{len(calls)} statt 1 Provider-Aufruf")
    if auth_ok != 1:
        problems.append(f"Server nahm {auth_ok} statt 1 Code an")
    if soft_resets < 2:
        problems.append(f"nur {soft_resets} Neuverhandlungen")
    if any(e["error"] for e in events):
        problems.append("Fehlerereignis")
    if not run["sessionTokenAtEnd"]:
        problems.append("kein Token am Ende")
else:
    problems.append("unbekannter Fall")

verdict = "BESTANDEN" if not problems else "FEHLGESCHLAGEN"
detail = f" – {'; '.join(problems)}" if problems else ""
print(f"{verdict} {case}{detail}\n    {facts}")
