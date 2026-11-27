#!/usr/bin/env python3
"""make-de-catkeys.py — writes locales/de.catkeys from locales/en.catkeys and
the German texts below (SnitchBox's own German where it says the same thing).
Fails, listing them, if a key has no translation: run it after `make catkeys`.

    python3 tools/make-de-catkeys.py
"""
import pathlib
import sys

DE = {
    # alert window
    "{0, plural, one{# connection is waiting for the answer.} other{# connections are waiting for the answer.}}":
        "{0, plural, one{# Verbindung wartet auf die Antwort.} other{# Verbindungen warten auf die Antwort.}}",
    "%1 – PowerSnitch": "%1 – PowerSnitch",
    "Address:": "Adresse:",
    "Allow": "Erlauben",
    "Any connection": "Jede Verbindung",
    "Deny": "Verbieten",
    "Details": "Einzelheiten",
    "Lifetime:": "Gültigkeit:",
    "Only %1": "Nur %1",
    "Only %1 and port %2": "Nur %1 und Port %2",
    "Only domain %1": "Nur Domain %1",
    "Only domain %1 and port %2": "Nur Domain %1 und Port %2",
    "Only from %1": "Nur von %1",
    "Only from %1 and port %2": "Nur von %1 und Port %2",
    "Only from domain %1": "Nur von Domain %1",
    "Only from domain %1 and port %2": "Nur von Domain %1 und Port %2",
    "Only port %1": "Nur Port %1",
    "Other names:": "Weitere Namen:",
    "Program:": "Programm:",
    "The decision applies to:": "Die Entscheidung gilt für:",
    "The program behind this connection isn't known, so the answer only applies to this attempt: a rule without a program would apply to every program.":
        "Das Programm hinter dieser Verbindung ist unbekannt, deshalb gilt die Antwort nur für diesen Versuch: Eine Regel ohne Programm gälte für jedes Programm.",
    "unknown": "unbekannt",
    "wants to accept a connection from %1 on port %2.": "möchte eine Verbindung von %1 auf Port %2 annehmen.",
    "wants to connect to %1 on port %2.": "möchte sich mit %1 auf Port %2 verbinden.",
    # about
    "An application firewall for Renku OS: it shows which program wants to connect where, holds the connection and lets you allow or deny it. A native port of SnitchBox.":
        "Eine Anwendungs-Firewall für Renku OS: Sie zeigt, welches Programm sich wohin verbinden will, hält die Verbindung an und lässt Sie sie erlauben oder verbieten. Eine native Portierung von SnitchBox.",
    "Based on SnitchBox by MatzeRunner8 (MIT).": "Beruht auf SnitchBox von MatzeRunner8 (MIT).",
    # core
    "Address assignment (DHCP)": "Adressvergabe (DHCP)",
    "Allow incoming connections": "Erlaube eingehende Verbindungen",
    "Allow outgoing connections": "Erlaube ausgehende Verbindungen",
    "Any process": "Jeder Prozess",
    "Blocklist ": "Blockliste ",
    "Deny incoming connections": "Verbiete eingehende Verbindungen",
    "Deny outgoing connections": "Verbiete ausgehende Verbindungen",
    "Discover devices on the local network (mDNS, LLMNR, SSDP)": "Geräte im lokalen Netz finden (mDNS, LLMNR, SSDP)",
    "Filter stopped": "Filter beendet",
    "For 10 minutes": "Für 10 Minuten",
    "For 1 day": "Für 1 Tag",
    "For 2 hours": "Für 2 Stunden",
    "For 30 days": "Für 30 Tage",
    "For 7 days": "Für 7 Tage",
    "Forever": "Für immer",
    "from {0}": "von {0}",
    "from any computer": "von jedem Rechner",
    "from domain {0}": "von Domain {0}",
    "from the local network": "aus dem lokalen Netzwerk",
    "from the system's DNS servers": "von den DNS-Servern des Systems",
    "Name resolution (DNS)": "Namensauflösung (DNS)",
    "No matching rule - the next attempt will ask": "Keine passende Regel – der nächste Versuch fragt nach",
    "No answer in time - denied": "Keine Antwort rechtzeitig – verboten",
    "Once": "Einmal",
    "One-time decision": "Einmalige Entscheidung",
    ", port {0}": ", Port {0}",
    "Silent mode": "Stiller Modus",
    "Silent mode: allow all": "Stiller Modus: alles erlauben",
    "Silent mode: deny all": "Stiller Modus: alles verbieten",
    "Software updates": "Software-Aktualisierungen",
    "Software updates (pkgman, HaikuDepot, SoftwareUpdater)": "Software-Aktualisierungen (pkgman, HaikuDepot, SoftwareUpdater)",
    "Time synchronisation (NTP)": "Uhrzeit abgleichen (NTP)",
    "to {0}": "zu {0}",
    "to any server": "zu jedem Server",
    "to domain {0}": "zu Domain {0}",
    "to the local network": "ins lokale Netzwerk",
    "to the system's DNS servers": "zu den DNS-Servern des Systems",
    "Unknown process": "Unbekannter Prozess",
    "Until {0}": "Bis {0}",
    "Until quit": "Bis zum Beenden",
    "Until restart": "Bis zum Neustart",
    # main window
    "{0, plural, one{# denied domain} other{# denied domains}}": "{0, plural, one{# gesperrte Domain} other{# gesperrte Domains}}",
    "{0, plural, one{# made to apply to the next copy or version of its program} other{# made to apply to the next copy or version of their program}}":
        "{0, plural, one{# gilt künftig auch für die nächste Kopie oder Version ihres Programms} other{# gelten künftig auch für die nächste Kopie oder Version ihres Programms}}",
    "{0, plural, one{# program} other{# programs}}": "{0, plural, one{# Programm} other{# Programme}}",
    "{0, plural, one{# remote} other{# remotes}}": "{0, plural, one{# Gegenstelle} other{# Gegenstellen}}",
    "{0, plural, one{# removed: another rule already decides the same} other{# removed: other rules already decide the same}}":
        "{0, plural, one{# entfernt: Eine andere Regel entscheidet schon dasselbe} other{# entfernt: Andere Regeln entscheiden schon dasselbe}}",
    "{0, plural, one{# removed: its program is gone} other{# removed: their program is gone}}":
        "{0, plural, one{# entfernt: Ihr Programm gibt es nicht mehr} other{# entfernt: Ihr Programm gibt es nicht mehr}}",
    "{0, plural, one{# rule} other{# rules}}": "{0, plural, one{# Regel} other{# Regeln}}",
    "A blocklist denies all programs connections to the listed domains and their subdomains. Your own allow rules for a host or domain take precedence.":
        "Eine Blockliste verbietet allen Programmen Verbindungen zu den aufgeführten Domains und ihren Subdomains. Eigene Erlauben-Regeln für einen Host oder eine Domain gehen vor.",
    "About PowerSnitch…": "Über PowerSnitch…",
    "Action": "Aktion",
    "Address": "Adresse",
    "Alert mode – ask": "Warnmodus – nachfragen",
    "All": "Alle",
    "Allow…": "Erlauben…",
    "Allowed": "Erlaubt",
    "All programs": "Alle Programme",
    "Another firewall holds the filter": "Eine andere Firewall hält den Filter",
    "Asking": "Fragt",
    "Blocklists": "Blocklisten",
    "Cancel": "Abbrechen",
    "Cleaning up changes no decision. It would turn %before% into %after%:\\n\\n":
        "Das Aufräumen ändert keine Entscheidung. Aus %before% würden %after%:\\n\\n",
    "Clean up": "Aufräumen",
    "Clean up…": "Aufräumen…",
    "Clear history": "Verlauf leeren",
    "Connections since the PowerSnitch server started.": "Verbindungen seit dem Start des PowerSnitch-Servers.",
    "Count": "Anzahl",
    "Create a rule that allows the selected connection.": "Eine Regel anlegen, die die ausgewählte Verbindung erlaubt.",
    "Create a rule that denies the selected connection.": "Eine Regel anlegen, die die ausgewählte Verbindung verbietet.",
    "Delete": "Löschen",
    "Delete rule": "Regel löschen",
    "Denied": "Verboten",
    "Deny…": "Verbieten…",
    "Direction": "Richtung",
    "Downloading the list…": "Die Liste wird geladen…",
    "Downloading the lists…": "Die Listen werden geladen…",
    "Edit…": "Bearbeiten…",
    "Edit rule…": "Regel bearbeiten…",
    "Entries": "Einträge",
    "Export…": "Exportieren…",
    "Export rules": "Regeln exportieren",
    "Filter active": "Filter aktiv",
    "Filter off": "Filter aus",
    "%from% of the same kind combined into %into%": "%from% gleicher Art zu %into% zusammengefasst",
    "Import…": "Importieren…",
    "(imported)": "(importiert)",
    "Imported %rules% and %denied%.": "Importiert: %rules% und %denied%.",
    "Import rules": "Regeln importieren",
    "← incoming": "← eingehend",
    "Keep it on": "Eingeschaltet lassen",
    "Last": "Zuletzt",
    "Lifetime": "Gültigkeit",
    "%list%: %error%": "%list%: %error%",
    "%list% is up to date.": "%list% ist aktuell.",
    "Mode:": "Modus:",
    "Name": "Name",
    "Network filter": "Netzwerkfilter",
    "Network monitor": "Netzwerkmonitor",
    "New rule…": "Neue Regel…",
    "No connection filter in this system": "Kein Verbindungsfilter in diesem System",
    "No profile": "Kein Profil",
    "No rule": "Ohne Regel",
    "not yet": "noch nicht",
    "OK": "OK",
    "On": "An",
    "→ outgoing": "→ ausgehend",
    "Port": "Port",
    "Profile": "Profil",
    "Profile:": "Profil:",
    "Program": "Programm",
    "%programs% · %remotes%": "%programs% · %remotes%",
    "Quit": "Beenden",
    "Remote": "Gegenstelle",
    "%remotes% · last %time%": "%remotes% · zuletzt %time%",
    "Remove": "Entfernen",
    "Remove duplicate and superfluous rules, and combine rules of the same kind.":
        "Doppelte und überflüssige Regeln entfernen und Regeln gleicher Art zusammenfassen.",
    "Rule": "Regel",
    "Rules": "Regeln",
    "Rule turned on": "Regel eingeschaltet",
    "Search rules:": "Regeln suchen:",
    "Server not running": "Server läuft nicht",
    "Settings…": "Einstellungen…",
    "Silent mode – allow all": "Stiller Modus – alles erlauben",
    "Silent mode – deny all": "Stiller Modus – alles verbieten",
    "State": "Zustand",
    "Subscribe": "Abonnieren",
    "Suggestions": "Vorschläge",
    "That isn't a web address. It should start with https://.": "Das ist keine Web-Adresse. Sie sollte mit https:// beginnen.",
    "The address of a list (.lsrules, hosts file or one domain per line), or pick a suggestion.":
        "Die Adresse einer Liste (.lsrules, hosts-Datei oder eine Domain je Zeile) oder ein Vorschlag.",
    "The file couldn't be read as rules or as a blocklist. PowerSnitch reads .lsrules files, hosts files and lists with one domain per line.":
        "Die Datei ließ sich weder als Regeln noch als Blockliste lesen. PowerSnitch liest .lsrules-Dateien, hosts-Dateien und Listen mit einer Domain je Zeile.",
    "The rules are already tidy: nothing to clean up.": "Die Regeln sind schon aufgeräumt.",
    "The rules couldn't be saved there.": "Die Regeln ließen sich dort nicht speichern.",
    "Turn off": "Ausschalten",
    "Turn on": "Einschalten",
    "Turn on/off": "Ein-/ausschalten",
    "Unknown program": "Unbekanntes Programm",
    "Updated": "Aktualisiert",
    "Update now": "Jetzt aktualisieren",
    "Without the network filter, every program can connect anywhere. Turn it off?":
        "Ohne den Netzwerkfilter kann sich jedes Programm überallhin verbinden. Ausschalten?",
    # rule editor
    "Action:": "Aktion:",
    "Addresses": "Adressen",
    "Addresses or ranges such as 192.168.1.10, 10.0.0.0/8 or 1.2.3.4-1.2.3.9, separated by commas.":
        "Adressen oder Bereiche wie 192.168.1.10, 10.0.0.0/8 oder 1.2.3.4-1.2.3.9, durch Kommas getrennt.",
    "\\\"%address%\\\" isn't an address or a range.": "„%address%“ ist keine Adresse und kein Bereich.",
    "All profiles": "Alle Profile",
    "Any server": "Jeder Server",
    "Choose…": "Wählen…",
    "Choose a program": "Ein Programm wählen",
    "Direction:": "Richtung:",
    "Domains": "Domains",
    "Domains such as example.com; they include all their subdomains. Separate several with commas.":
        "Domains wie example.com; sie umfassen alle ihre Subdomains. Mehrere durch Kommas trennen.",
    "Edit rule": "Regel bearbeiten",
    "Empty means any port. Examples: 443, 80, 443 or 8000-8100.": "Leer heißt jeder Port. Beispiele: 443, 80, 443 oder 8000-8100.",
    "Enter at least one remote, or choose \\\"Any server\\\".": "Mindestens eine Gegenstelle eingeben oder „Jeder Server“ wählen.",
    "High priority (overrides all other rules)": "Hohe Priorität (geht allen anderen Regeln vor)",
    "Host names such as www.example.com, separated by commas.": "Hostnamen wie www.example.com, durch Kommas getrennt.",
    "Hosts": "Hosts",
    "Incoming": "Eingehend",
    "Local network": "Lokales Netzwerk",
    "New rule": "Neue Regel",
    "Notes:": "Notizen:",
    "Outgoing": "Ausgehend",
    "Port:": "Port:",
    "Protocol:": "Protokoll:",
    "Remote:": "Gegenstelle:",
    "Save": "Sichern",
    "Separate several entries with commas.": "Mehrere Einträge durch Kommas trennen.",
    "TCP and UDP": "TCP und UDP",
    "The full path of a program, a file name such as curl, a pattern with * for one folder or file name, or empty for any program.":
        "Der volle Pfad eines Programms, ein Dateiname wie curl, ein Muster mit * für einen Ordner- oder Dateinamen oder leer für jedes Programm.",
    "The port isn't valid. Use a number from 0 to 65535, a list such as 80, 443, or a range such as 8000-8100.":
        "Der Port ist ungültig. Möglich sind eine Zahl von 0 bis 65535, eine Liste wie 80, 443 oder ein Bereich wie 8000-8100.",
    "The rule couldn't be saved: the PowerSnitch server doesn't answer.": "Die Regel ließ sich nicht sichern: Der PowerSnitch-Server antwortet nicht.",
    "The system's DNS servers": "Die DNS-Server des Systems",
    # settings
    "{0, plural, one{# rule applies only in the profile \\\"%name%\\\". Deleting the profile turns it into a rule for all profiles.} other{# rules apply only in the profile \\\"%name%\\\". Deleting the profile turns them into rules for all profiles.}}":
        "{0, plural, one{# Regel gilt nur im Profil „%name%“. Wird das Profil gelöscht, gilt sie in allen Profilen.} other{# Regeln gelten nur im Profil „%name%“. Wird das Profil gelöscht, gelten sie in allen Profilen.}}",
    "Add profile": "Profil hinzufügen",
    "Add profile…": "Profil hinzufügen…",
    "Also monitor incoming connections": "Auch eingehende Verbindungen überwachen",
    "(connected)": "(verbunden)",
    "Delete profile": "Profil löschen",
    "Don't switch automatically": "Nicht automatisch wechseln",
    "General": "Allgemein",
    "Keep the profile": "Profil beibehalten",
    "Like other networks": "Wie andere Netzwerke",
    "Name:": "Name:",
    "No network is connected.": "Kein Netzwerk verbunden.",
    "Other networks:": "Andere Netzwerke:",
    "PowerSnitch settings": "PowerSnitch-Einstellungen",
    "Profile per network": "Profil je Netzwerk",
    "Profiles": "Profile",
    "Restore factory rules": "Werksregeln wiederherstellen",
    "Rules can apply only in a certain profile, for example stricter ones on the road. Pick the active profile in the main window.":
        "Regeln können nur in einem bestimmten Profil gelten, etwa strengere unterwegs. Das aktive Profil wählen Sie im Hauptfenster.",
    "Update blocklists daily": "Blocklisten täglich aktualisieren",
    "When you connect to an assigned network, PowerSnitch switches the profile. You can still switch by hand; that choice lasts until the next network change.":
        "Beim Verbinden mit einem zugeordneten Netzwerk schaltet PowerSnitch das Profil um. Von Hand umschalten geht weiterhin; diese Wahl gilt bis zum nächsten Netzwerkwechsel.",
}

root = pathlib.Path(__file__).resolve().parent.parent
lines = (root / "locales" / "en.catkeys").read_text().split("\n")
header = lines[0].split("\t")
out = ["\t".join([header[0], "German", header[2], header[3]])]
missing = []
for line in lines[1:]:
    if not line:
        continue
    key, context, comment, _ = line.split("\t")
    if key not in DE:
        missing.append(f"{context}: {key}")
        continue
    out.append("\t".join([key, context, comment, DE[key]]))
if missing:
    print("no German for:\n  " + "\n  ".join(missing), file=sys.stderr)
    sys.exit(1)
(root / "locales" / "de.catkeys").write_text("\n".join(out) + "\n")
print(f"locales/de.catkeys: {len(out) - 1} texts")
