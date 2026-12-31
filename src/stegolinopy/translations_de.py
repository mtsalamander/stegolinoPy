"""German (de) translations for stegolinopy.
Last updated: 2026-12-31 20:33

What it is for:
    The German message table registered with stegolinopy.i18n. Keys must match
    the English template keys used at call sites (tr("key")); values are
    the German wording. Placeholders follow the same {name} convention.

Flow:
    On import, register_language("de", TABLE) merges this table into the
    i18n store. i18n.detect_language()/set_language() decide when it applies.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from stegolinopy.i18n import register_language

TABLE: dict[str, str] = {
    # --- generic UI ---
    "ready": "Bereit",
    "cancelling": "Wird abgebrochen...",
    "paused": "Pausiert",
    "flow_complete": "Ablauf abgeschlossen",
    "pipeline_complete": "Pipeline abgeschlossen",
    "step_n_of_total": "Schritt {index}/{total}: {lane} {label}",
    "steps_queued_module": "{count} Schritte für Modul '{module}' in der Warteschlange",
    "cleared": "Gelöscht",
    "findings_count": "{count} Findings",
    "nothing_to_export": "Nichts zu exportieren",
    "exported": "{count} Findings nach {path} exportiert",
    "exported_pcap": "{packets} Pakete nach {path} exportiert",
    "imported": "{count} Findings aus {path} importiert",
    "import_failed": "Import von {path} fehlgeschlagen: {error}",
    "import_empty": "Die importierte Datei enthält keine Findings",
    "no_findings_yet": "(noch keine Findings — starte zuerst einen Scan)",
    "no_finding": "(kein Finding)",
    "no_data_captured": "(keine Daten aufgezeichnet)",
    "layer_field": "Schicht / Feld",
    "packet_field": "Paket / Feld",
    "name": "Name",
    "value": "Wert",
    "offset": "Versatz",
    "length": "Länge",
    "finding": "Finding:",
    "module": "Modul:",
    "host": "Host:",
    "port": "Port:",
    "protocol_log": "Protokoll-Log",
    "client": "Client",
    "server": "Server",
    "what_is_this_good_for": "Wofür ist das gut?",
    "click_anything_help": (
        "Willkommen bei stegolinopy. Klicke auf alles — Modul-Checkboxen, Port-Presets, "
        "Tabellenüberschriften oder eine Finding-Zeile — dieses Feld erklärt, was es ist "
        "und warum es wichtig ist."
    ),
    "cleared_help": "Alle Findings gelöscht. Starte einen Scan oder klicke eine Modul-Checkbox für mehr Infos.",
    "scan_finished_help": (
        "Scan beendet: {count} Finding(s). Klicke eine Zeile an, um zu erfahren, was ihr "
        "Modul prüft und was der Port normalerweise trägt; doppelklicke zum Inspizieren "
        "der Aufzeichnung."
    ),
    "scan_cancelled_declined": "Scan abgebrochen: Du hast das Scannen öffentlicher Adressen abgelehnt.",
    "scan_progress": "{done}/{total} Probes gescannt ({pct}%) — ETA ~{eta}s",
    "scan_done": "Scan beendet: {done}/{total} Probes in {elapsed:.1f}s",
    "progress_card": "Scan-Fortschritt",
    "self_test_running": "Selbsttest läuft...",
    "running_pytest": "Pytest läuft...",
    "test_runner_failed": "Test-Runner fehlgeschlagen: {exc}",
    "a_scan_is_running": "Ein Scan läuft bereits",
    "enter_target": "Gib einen Bereich zum Scannen ein (z. B. 10.0.0.1-10.0.0.50 oder 10.0.0.0/24)",
    "no_targets_parsed": "Keine Ziele aus der Eingabe geparst",
    "select_module": "Wähle mindestens ein Modul",
    "restricted_target": "beschränktes Ziel",
    "confirm_scan": "Scan bestätigen",
    "confirm_public_scan": (
        "Du bist dabei, Adressen zu scannen, die nicht privat/reserviert sind:\n\n"
        "  {shown}\n\n"
        "Das Scannen öffentlicher Adressen kann auf Netzwerken, die dir gehören, illegal "
        "oder unerwünscht sein. Fahre nur fort, wenn du eine ausdrückliche Erlaubnis hast.\n\n"
        "Fortfahren?"
    ),
    "clear_confirm": "Alle {n} Befunde aus der Ansicht löschen? Der Scanverlauf bleibt erhalten.",
    "blocked_by_policy": "Durch Scan-Einschränkungspolicy blockiert ({policy}):\n{reason}",
    "blocked_hint": (
        "Wechsle denrestrict-Modus (Nur privat / Nur öffentlich / Beliebig) "
        "oder entferne das unzulässige Ziel."
    ),
    "policy_private_info": (
        "Nur-privater Modus (Standard): Nur private/reservierte Bereiche (RFC 1918, "
        "Loopback, Link-Local, CGNAT, ::1, fe80::/10, fc00::/7) dürfen gescannt werden. "
        "Öffentliche IPs werden blockiert."
    ),
    "policy_public_info": (
        "Nur-öffentlicher Modus: Nur global routbare (öffentliche) IPs dürfen gescannt "
        "werden; private Bereiche werden blockiert. Du wirst vor jedem Scan gefragt."
    ),
    "policy_any_info": (
        "Beliebiger Modus: Alle Bereiche erlaubt — auch öffentliche IPs. Du wirst vor jedem "
        "Scan gefragt, der eine öffentliche IP betrifft."
    ),
    "policy_label": "Einschränkung:",
    "policy_private": "Nur privat",
    "policy_public": "Nur öffentlich",
    "policy_any": "Beliebig",
    "policy_status": "Policy: {mode}",
    # --- port presets ---
    "preset_top": "Top-54 Ports (SSH, HTTPS, Datenbanken, Message-Broker): ein schneller "
                "erster Durchgang, der die wichtigen Dienste findet.",
    "preset_wellknown": "Ports 1-1024 sind von IANA für Systemdienste reserviert; das Scannen "
                        "findet Standard-Infrastruktur (DNS, SMTP, RPC usw.).",
    "preset_all": "Ports 1-65535: die gesamte TCP-Oberfläche. Langsam — erhöhe Nebenläufigkeit "
                  "und Timeout; nützlich zum Auditieren unbekannter Hosts oder Finden eigener Dienste.",
    "preset_custom": "Gib eine eigene kommagetrennte Liste oder Bereiche ein (z. B. '22,80,8000-8100'), "
                     "um genau das zu prüfen, was dich interessiert.",
    "top_ports_preset": "Top-Port-Preset: {count} Ports",
    "wellknown_preset": "Wohlbekannt-Preset: 1-1024",
    "all_ports_preset": "Alle-Ports-Preset: 1-65535 (langsam; hohe Nebenläufigkeit verwenden)",
    "custom_ports": "Eigene Ports: kommagetrennte Liste oder Bereich eingeben",
    # --- buttons ---
    "start_scan": "Scan starten",
    "stop": "Stopp",
    "theme": "Dunkelmodus",
    "self_test": "Selbsttest",
    "run_tests": "Tests ausführen",
    "flow": "Ablauf",
    "osi_model": "OSI-Modell",
    "export_json": "JSON exportieren",
    "export_pcap": "PCAP exportieren",
    "export_csv": "CSV exportieren",
    "export_html": "HTML exportieren",
    "import_json": "JSON importieren",
    "import_pcap": "PCAP importieren",
    "history": "Verlauf",
    "mascot_switched": "Maskottchen: {name}",
    "play": "Abspielen",
    "pause": "Pause",
    "step": "Einzeln",
    "reset": "Zurücksetzen",
    "speed": "Geschwindigkeit:",
    # --- history window ---
    "history_window_title": "Scan-Verlauf",
    "history_col_id": "Scan #",
    "history_col_started": "gestartet",
    "history_col_duration": "Dauer",
    "history_col_targets": "Ziele",
    "history_col_findings": "Befunde",
    "history_compare": "Vergleichen",
    "history_delete": "Löschen",
    "history_refresh": "Aktualisieren",
    "history_need_two": "Bitte genau zwei Scans zum Vergleichen auswählen.",
    "history_need_one": "Bitte genau einen Scan zum Löschen auswählen.",
    "history_confirm_delete": "Scan #{id} aus dem Verlauf löschen?",
    "history_deleted": "Scan #{id} gelöscht.",
    "history_empty": "Noch keine Scans aufgezeichnet.",
    "history_db": "Verlauf-Datenbank: {path}",
    "history_diff_title": "Scan {old} → Scan {new}: neu vs. behoben",
    "history_diff_new": "Neue Befunde ({count})",
    "history_diff_resolved": "Behobene Befunde ({count})",
    "history_scan_missing": "Kein Scan mit der ID {id} in der Verlauf-Datenbank.",
    "history_col_origin": "Herkunft",
    "history_origin_scan": "Scan",
    "history_origin_import": "Import",
    # --- module labels/columns ---
    "modules_frame": "Module (Klicke auf einen Namen, um zu erfahren, was er prüft)",
    "connection_frame": "Verbindung",
    "findings_frame": "Protokoll-Befunde (Doppelklick auf eine Zeile zum Prüfen)",
    "cve_frame": "CVEs (Doppelklick auf eine Zeile für alle Details)",
    "tab_scan": "Scan",
    "tab_analysis": "Analyse",
    "tab_tools": "Werkzeuge",
    "tab_cve": "CVE",
    "tab_devices": "Geräte",
    "devices.empty_hint": (
        "Wähle einen IP-Bereich, um das Netzwerk zu kartieren: ARP-Cache-Einträge "
        "erscheinen sofort, der Live-Sweep holt Hosts ein, sobald sie antworten."
    ),
    "devices.summary": "{total} Gerät(e): {live} live, {arp} nur ARP",
    "devices.blocked": "{count} Host(s) von der Restriktionsrichtlinie übersprungen",
    "devices.open_ports": "offene Port(s): {ports}",
    "devices.nothing_found": (
        "Keine Geräte in diesem Bereich gefunden — er ist vielleicht leer, gefiltert "
        "oder über das Sweep-Limit hinaus."
    ),
    "devices.col.status": "Status",
    "devices.col.ip": "IP-Adresse",
    "devices.col.hostname": "Hostname",
    "devices.col.mac": "MAC",
    "devices.col.vendor": "Hersteller",
    "devices.col.ports": "Offene Ports",
    "devices.col.latency": "Latenz",
    "devices.col.iface": "Schnittstelle",
    "devices.status.live": "live",
    "devices.status.arp": "nur ARP",
    "cve.hero.tagline": "Jeder Befund, abgeglichen mit dem CVE-Katalog",
    "cve.pane.select_hint": "Wähle eine CVE-Zeile, um ihren Datensatz hier anzusehen.",
    "cve_id_col": "CVE-ID",
    "cve_score_col": "CVSS",
    "cve_status_col": "NVD-Status",
    "timeout_label": "Timeout (s):",
    "concurrency_label": "Nebenläufigkeit:",
    "range_label": "Bereich:",
    "invalid_range_spec": (
        "Ungültiger Bereich {spec!r}: bitte einen Von-Bis-Bereich (10.0.0.1-10.0.0.50), "
        "ein CIDR (10.0.0.0/24) oder eine einzelne IP eingeben."
    ),
    "range_too_large": (
        "Bereich {spec!r} ist zu groß: Ein Bereich darf höchstens {cap} Adressen abdecken."
    ),
    "pytest_not_found": "pytest ist nicht installiert oder nicht im PATH",
    "json": "JSON",
    "all_files": "Alle Dateien",
    "pcap_files": "PCAP-Mitschnitt",
    "csv_files": "CSV-Tabelle",
    "html_files": "HTML-Seite",
    "details_frame": "Details (Doppelklick auf eine Zeile)",
    "protocol_analysis": "Protokollanalyse (Doppelklick auf eine Zeile mit Aufzeichnung)",
    "severity": "Schweregrad",
    "osi_layer_col": "OSI-Schicht",
    "target": "Ziel",
    "capture": "Aufzeichnung",
    "frames": "Rahmen",
    "timing_col": "Dauer",
    "summary": "Zusammenfassung",
    # --- CLI ---
    "cli_description": "Netzwerk-Scanner mit modularer Architektur",
    "cli_range_help": (
        "Zu scannder Bereich: Von-Bis (10.0.0.1-10.0.0.50), CIDR (10.0.0.0/24) "
        "oder einzelne IP (max. 65.536 Adressen)"
    ),
    "cli_ports_help": "zu scannende Ports (z. B. 80 443 1-1024)",
    "cli_timeout_help": "Timeout in Sekunden",
    "cli_concurrency_help": "Max gleichzeitige Verbindungen",
    "cli_format_help": "Ausgabeformat: text, json, csv, html",
    "cli_self_test_help": "Einen lokalen Loopback-Server scannen",
    "cli_osi_model_help": "Die ISO/OSI-7-Schichten-Zuordnung von stegolinopy ausgeben und beenden",
    "cli_analyze_pcap_help": "Eine klassische libpcap-Mitschnittdatei analysieren anstelle eines Scans",
    "cli_wake_help": (
        "Wake-on-LAN-Magic-Pakete an diese MAC-Adressen senden und beenden — das "
        "explizite Opt-in zum Wecken; nur MAC-Literale (3c:22:fb:00:11:22), kein Scan"
    ),
    "cli_verbose_help": "Ausführliche Logging-Ausgabe",
    "cli_scan_range_help": (
        "Welche IP-Bereiche gescannt werden dürfen: private (Standard, nur RFC 1918 + "
        "reserviert), public (nur global routbar), any (keine Einschränkung)"
    ),
    "cli_allow_range_help": "Kommagetrennte CIDR-Liste, die ausdrücklich gescannt werden darf "
                            "(überschreibt den --scan-range-Modus für diese Bereiche)",
    "cli_deny_range_help": "Kommagetrennte CIDR-Liste, die ausdrücklich vom Scannen blockiert wird "
                           "(deny gewinnt gegenüber allow und --scan-range)",
    "cli_lang_help": "Sprache für die Ausgabe: en, de, fr (Standard: Systemsprache)",
    "cli_history_list_help": "Listet die letzten Scans aus der Verlauf-Datenbank auf und beendet sich",
    "cli_history_limit_help": "Wie viele der letzten Scans --history-list anzeigt (Standard: 20)",
    "cli_history_diff_help": "Vergleicht zwei aufgezeichnete Scans per ID (ALT NEU) und beendet sich",
    "self_test_ok": "Selbsttest OK: {count} Findings gegen lokalen Server",
    "interrupted": "Unterbrochen",
    "no_targets_parsed_err": "Keine Ziele geparst",
    "invalid_port_range": "ungültiger Portbereich: {spec!r}",
    "invalid_port": "ungültiger Port: {port}",
    "invalid_mac": "ungültige MAC-Adresse: {mac}",
    "wake_send_failed": (
        "Wake-on-LAN-Paket für {mac} konnte nicht gesendet werden — "
        "Details im Log"
    ),
    "unknown_restriction_mode": "unbekannter Restrict-Modus: {mode!r}",
    "denied_by_deny_list": "durch explizite Deny-Liste blockiert ({net})",
    "not_private_range": "kein privater/reservierter Bereich (Modus 'private')",
    "is_private_range": "ist ein privater/reservierter Bereich (Modus 'public')",
    # --- reporters ---
    "scanned_summary": "{targets} Ziel(e) gescannt, {findings} Findings",
    # --- OSI model ---
    "osi_title": "stegolinopy - OSI-Modell",
    "osi_header": (
        "ISO/OSI-7-Schichtenmodell — klicke eine Schicht an, um zu sehen, welche Protokolle "
        "und stegolinopy-Komponenten dort liegen."
    ),
    "osi_what_lives_here": "Was liegt hier?",
    "osi_tip": (
        "Tipp: TCP liegt auf Schicht 4 (Transport), IP/ICMP auf Schicht 3 (Netzwerk), "
        "Ethernet/ARP/MAC auf Schicht 2 (Sicherung), Kabel/Funk auf Schicht 1."
    ),
    "osi_no_components": "(keine stegolinopy-Komponenten dieser Schicht zugeordnet)",
    "osi_table_title": "ISO/OSI-Modell -> stegolinopy-Zuordnung",
    # --- OSI layers (name + role) ---
    "osi.layer.7.name": "Anwendung",
    "osi.layer.7.role": (
        "Netzwerk-Anwendungen und -Protokolle (HTTP, DNS, SSH, SNMP, TLS-Handshake-Inhalt)"
    ),
    "osi.layer.6.name": "Darstellung",
    "osi.layer.6.role": (
        "Datenrepräsentation: Verschlüsselung, Kompression, Syntax (TLS-Datensätze, ASN.1/BER)"
    ),
    "osi.layer.5.name": "Sitzung",
    "osi.layer.5.role": (
        "Sitzungssteuerung zwischen Anwendungen (TLS-Wiederaufnahme, NetBIOS-Dienst)"
    ),
    "osi.layer.4.name": "Transport",
    "osi.layer.4.role": "Ende-zu-Ende-Zustellung: TCP (zuverlässig, geordnet) und UDP (Best-Effort)",
    "osi.layer.3.name": "Netzwerk",
    "osi.layer.3.role": "Adressierung und Routing: IP, ICMP, CIDR-Subnetze, NAT",
    "osi.layer.2.name": "Sicherung",
    "osi.layer.2.role": "Rahmenzustellung auf einem Link: Ethernet, MAC-Adressen, ARP, VLAN",
    "osi.layer.1.name": "Physisch",
    "osi.layer.1.role": "Bits auf der Leitung: Kabel, Funk, Hubs, Signalpegel",
    # --- OSI layer map entries ---
    "osi.map.http.name": "HTTP / HTTPS",
    "osi.map.http.note": "Web-Protokolle: Anfragen/Antworten über TCP (443/80)",
    "osi.map.dns.name": "DNS",
    "osi.map.dns.note": "Namensauflösungsanfragen/-antworten; üblicherweise UDP/TCP Port 53",
    "osi.map.ssh.name": "SSH",
    "osi.map.ssh.note": "Remote-Terminal-Protokoll; sein KEXINIT verhandelt Algorithmen auf L7",
    "osi.map.snmp.name": "SNMP",
    "osi.map.snmp.note": "Gerätemanagement-Protokoll (UDP/161); fragt MIB-Objekte wie sysDescr ab",
    "osi.map.ntp.name": "NTP",
    "osi.map.ntp.note": "Zeitsynchronisation (UDP/123)",
    "osi.map.smtpprobe.name": "SMTP",
    "osi.map.smtpprobe.note": "E-Mail-Zustellprotokoll (TCP/25): Begrüßung + EHLO-Erweiterungen",
    "osi.map.ftpprobe.name": "FTP",
    "osi.map.ftpprobe.note": "Dateiübertragungs-Kontrollprotokoll (TCP/21): Kontrollkanal",
    "osi.map.redisprobe.name": "Redis",
    "osi.map.redisprobe.note": "Protokoll für In-Memory-Datenspeicher (TCP/6379): RESP-Kommandos",
    "osi.map.mqttprobe.name": "MQTT",
    "osi.map.mqttprobe.note": "IoT-Publish/Subscribe-Messaging (TCP/1883): CONNECT/CONNACK",
    "osi.map.modbusprobe.name": "Modbus TCP",
    "osi.map.modbusprobe.note": "ICS/SCADA-Feldbus-Protokoll (TCP/502): MBAP-Rahmen, Funktionscodes",
    "osi.map.vncprobe.name": "VNC (RFB)",
    "osi.map.vncprobe.note": "Framebuffer-Fernzugriffsprotokoll (TCP/5900): Versions- + Sicherheitshandshake",
    "osi.map.ldapprobe.name": "LDAP",
    "osi.map.ldapprobe.note": "Verzeichniszugriffsprotokoll (TCP/389): BER-kodierte BindRequest/Response",
    "osi.map.tls.name": "TLS",
    "osi.map.tls.note": "Kryptografisches Protokoll für HTTP/HTTPS; Handshake auf L7, Datensätze über L6/L4",
    "osi.map.modules.name": "stegolinopy-Module",
    "osi.map.modules.note": "jedes eingebaute Scan-Modul spricht ein Anwendungsprotokoll",
    "osi.map.tls_records.name": "TLS-Datensätze (Verschlüsselung)",
    "osi.map.tls_records.note": "Cipher-Suiten verschlüsseln/authentifizieren Anwendungsdaten",
    "osi.map.asn1.name": "ASN.1 / BER (SNMP)",
    "osi.map.asn1.note": "SNMPs Übertragungskodierung von OIDs/Werten ist ein ASN.1-Darstellungsformat",
    "osi.map.cert.name": "X.509-Zertifikate",
    "osi.map.cert.note": "DER-kodierte öffentliche Schlüssel/Signaturen von TLS-Servern",
    "osi.map.tls_session.name": "TLS-Wiederaufnahme",
    "osi.map.tls_session.note": "Sitzungs-IDs/Tickets erlauben Wiederaufnahme ohne vollen Handshake",
    "osi.map.netbios.name": "NetBIOS-Sitzungsdienst",
    "osi.map.netbios.note": "Windows-Namebasierter Sitzungsdienst (TCP/139)",
    "osi.map.tcp.name": "TCP",
    "osi.map.tcp.note": "Zuverlässiger, geordneter Byte-Strom: Folgernummern, ACKs, Fenster, Retransmission",
    "osi.map.udp.name": "UDP",
    "osi.map.udp.note": "Verbindungslose Datagramme: DNS, SNMP, NTP, QUIC reiten darauf",
    "osi.map.portscan.name": "portscan-Modul",
    "osi.map.portscan.note": "Öffnet TCP-Verbindungen (SYN/SYN-ACK/ACK/RST), um Portzustand zu testen",
    "osi.map.services.name": "Service-Katalog",
    "osi.map.services.note": "Port -> Dienst-Zuordnung (services.py) beschreibt L4-Endpunkte",
    "osi.map.ip.name": "IP (IPv4/IPv6)",
    "osi.map.ip.note": "Adressierung und Routing; Pakete springen zwischen Netzwerken",
    "osi.map.icmp.name": "ICMP",
    "osi.map.icmp.note": "Diagnostik: Echo Anfrage/Antwort (ping), TTL überschritten, Ziel nicht erreichbar",
    "osi.map.cidr.name": "CIDR / Subnetze",
    "osi.map.cidr.note": "Netzwerk-Präfixe wie 192.168.0.0/24 definieren routbare Gruppen",
    "osi.map.icmpmod.name": "icmp-Modul",
    "osi.map.icmpmod.note": "Rohe ICMP-Echo-Sockets messen Erreichbarkeit und RTT",
    "osi.map.policy.name": "Einschränkungs-Policy",
    "osi.map.policy.note": "Privat/Öffentlich-Filterung operates auf L3-Adressen",
    "osi.map.ethernet.name": "Ethernet",
    "osi.map.ethernet.note": "Rahmenzustellung auf einem lokalen Link; MAC-Adressen, MTU, VLAN-Tags",
    "osi.map.arp.name": "ARP",
    "osi.map.arp.note": "Löst IP-Adressen in MAC-Adressen auf dem lokalen Link auf",
    "osi.map.arpscan.name": "arpscan-Modul",
    "osi.map.arpscan.note": "Liest den OS-ARP-Cache, um IP -> MAC (und OUI-Hersteller) abzubilden",
    "osi.map.mac.name": "MAC-Adressen",
    "osi.map.mac.note": "Eingebrannte Hardware-Adressen; OUI-Präfix identifiziert den Hersteller",
    "osi.map.wol.name": "Wake-on-LAN",
    "osi.map.wol.note": "Magic-Packet: 6×0xFF-Sync + MAC×16, Broadcast zum Wecken eines ruhenden Netzadapter (UDP/9)",
    "osi.map.phy.name": "Kabel / Funk / Hubs",
    "osi.map.phy.note": "Das physische Medium: Bits, Signalpegel, Link-Leuchten",
    # --- module help ---
    "help.portscan": (
        "Welche TCP-Ports sind offen? Bildet die Angriffsfläche eines Hosts; geschlossene "
        "Ports sind genauso informativ (Host ist hochgefahren)."
    ),
    "help.banner": (
        "Welcher Dienst/die Version hat auf einem offenen Port geantwortet? Identifiziert die "
        "Software hinter einem Port (z. B. 'SSH-2.0-OpenSSH') für das Fingerprinting."
    ),
    "help.httpprobe": (
        "Was sagt der Webserver? HTTP-Status, Server-Header und Weiterleitungen zeigen den "
        "Stack und Fehlkonfigurationen. Sicherheits-Header (HSTS, CSP, X-Content-Type-Options, "
        "X-Frame-Options, Referrer-Policy) werden als Befunde bewertet."
    ),
    "help.tlsprobe": (
        "Ist TLS korrekt konfiguriert? Zertifikatskette, Aussteller, Ablauf, Schlüsselstärke "
        "und Hostname-Prüfung zeigen Vertrauens- und Stärkenprobleme."
    ),
    "help.icmp": (
        "Ist der Host überhaupt erreichbar? Echo-Round-Trip-Zeit misst Latenz und "
        "Paketverlust unabhängig von TCP-Diensten."
    ),
    "help.snmp": (
        "Welche Hardware steht hinter dieser IP? Fragt SNMP MIB-2 (sysDescr, sysName, "
        "sysObjectID) auf Routern/Switches/APs/Druckern ab, um das Gerät zu identifizieren."
    ),
    "help.arpscan": (
        "Welche MAC-Adresse gehört zu dieser IP? Liest den OS-ARP-Cache, um lokal verbundene "
        "IPs auf Hardware-Adressen abzubilden (mit OUI-Herrsteller-Suche)."
    ),
    "help.cve": (
        "Ist die Software hinter einem offenen Port als verwundbar bekannt? Identifiziert "
        "Produkt und Version aus dem Port-Namen und dem Service-Banner (HTTP-Dienste auf "
        "beliebigen Ports werden über den Server-Header erkannt), fragt die NVD-CVE-Datenbank "
        "ab und ordnet jeden Treffer dem Ziel zu. Doppelklick auf einen CVE-Treffer zeigt alle "
        "Details und die Begründung."
    ),
    "help.rdns": (
        "Welche Namen gehören zu dieser IP? Fragt DNS den Pointer-Eintrag (PTR) hinter jeder "
        "Ziel-IP ab und dann den Adress-Eintrag hinter dem resultierenden Hostnamen, und "
        "ordnet IPs so in beide Richtungen Names zu. Braucht einen erreichbaren DNS-Resolver; "
        "die Scan-Ziele selbst werden dabei nicht angefasst."
    ),
    "help.osfingerprint": (
        "Welches Betriebssystem läuft auf dem Ziel? Schätzt es aus dem IP-TTL und aus "
        "Banner-Texten bekannter Ports (SSH/FTP/SMTP/POP3/IMAP/Telnet/HTTP) und rät die "
        "OS-Familie mit einem Konfidenzwert. Heuristik, keine Garantie."
    ),
    "help.discovery": (
        "Welche Discovery-Dienste bietet das Ziel an? Tastet SSDP/UPnP (UDP/1900), mDNS "
        "(UDP/5353) und den NetBIOS-Namensdienst (UDP/137) ab und meldet, was antwortet. "
        "Stille ist auf Hosts ohne diese Dienste normal; unbeantwortete Abfragen blockieren nie."
    ),
    "help.sshprobe": (
        "Lauscht ein SSH-Server, und welche Algorithmen bietet er an? Sendet eine "
        "Client-Identität, liest das Server-Banner und dekodiert das KEXINIT: angebotene "
        "Schlüssel austausch-, Cipher-, MAC- und Kompressionsalgorithmen."
    ),
    "help.ntpprobe": (
        "Ist dieser Host ein NTP-Server, und wie genau ist er? Sendet eine Mode-3-Client-"
        "Anfrage an UDP/123 und meldet Stratum, Abfrageintervall, Präzision und Referenzuhr."
    ),
    "help.quicprobe": (
        "Spricht der Host QUIC/HTTP-3? Sendet eine Long-Header-Initial-Sonde an UDP/443 und "
        "dekodiert jede Version-Negotiation- oder Initial-Antwort. Echte QUIC-Server verwerfen "
        "Sonden ohne vollständigen Handshake oft; Stille ist normal."
    ),
    "help.wsprobe": (
        "Akzeptiert dieser HTTP-Server WebSocket-Upgrades? Sendet eine RFC-6455-Upgrade-Anfrage "
        "und meldet die Antwort des Servers (101 Switching Protocols oder einen Fehlerstatus)."
    ),
    "help.dnsprobe": (
        "Ist dieser Host ein DNS-Resolver, und was antwortet er? Sendet eine Standard-A-Daten-"
        "Anfrage an UDP/53 und meldet RCODE, Antworten und Rekursionsverhalten — praktisch zum "
        "Finden offener Resolver und DNS-Filterung."
    ),
    "help.smtpprobe": (
        "Ist dieser Host ein SMTP-Mailserver? Liest das 220-Begrüßungssignal, sendet EHLO und "
        "meldet die angekündigten Erweiterungen (STARTTLS, AUTH, SIZE, ...) — nur lesend, es "
        "wird nie eine Mail eingereiht."
    ),
    "help.ftpprobe": (
        "Ist dieser Host ein FTP-Server? Liest das 220-Begrüßungssignal, fragt SYST nach dem "
        "Systemtyp und sendet dann QUIT — beweist den Kontrollkanal und identifiziert die "
        "Server-Software ohne Anmeldung oder Dateiübertragung."
    ),
    "help.redisprobe": (
        "Ist dieser Host ein Redis-Datenspeicher? Sendet PING (erwartet +PONG), dann INFO "
        "server, und dekodiert Version, Modus, Laufzeit und Client-Anzahl — nur lesend, es "
        "werden keine Schlüssel geschrieben."
    ),
    "help.mqttprobe": (
        "Ist dieser Host ein MQTT-Broker? Sendet ein CONNECT mit sauberer Sitzung (MQTT 3.1.1) "
        "und dekodiert den CONNACK-Rückcode — akzeptiert, falsche Zugangsdaten, nicht "
        "autorisiert. Veröffentlicht und abonniert nichts."
    ),
    "help.modbusprobe": (
        "Ist dieser Host ein Modbus-TCP-Server (ICS/SCADA-Feldbus)? Sendet eine Read-Exception-"
        "Status-Anfrage (Funktionscode 0x07) in einem MBAP-Rahmen und meldet den Status-Byte "
        "oder Fehlercode — nur lesend, schreibt nichts."
    ),
    "help.vncprobe": (
        "Ist dieser Host ein VNC-Server? Liest das RFB-Versions-Begrüßungssignal, wiederholt es "
        "und listet die angebotenen Sicherheitstypen (None, VNC Auth, ARD, ...) — "
        "authentifiziert nie."
    ),
    "help.ldapprobe": (
        "Ist dieser Host ein LDAP-Verzeichnisservers? Sendet eine anonyme BindRequest (Version 3, "
        "leerer Name) und dekodiert den Ergebniscode — Erfolg, ungültige Zugangsdaten, "
        "unzureichende Zugriffsrechte. Liest nichts."
    ),
    "help.mascot_cycle": (
        "Wer trabt während deines Scans durchs Netzwerk? Wechselt die "
        "Maskottchen-Persönlichkeit: den klassischen Stegosaurus (gemütlicher "
        "Trab), den flotten Tyrannosaurus (schneller Schritt, RAWRR!) oder den "
        "schläfrigen Diplodocus (langsam, langer Hals, z Z z). Jede "
        "Persönlichkeit bringt eigenes Sprite, Tempo und Stimmung mit; die Wahl "
        "gilt für diese Sitzung."
    ),
    "help.wol": (
        "Kann dieser Host aus dem Ruhezustand geweckt werden? Sendet das "
        "Wake-on-LAN-Magic-Packet (6×0xFF + MAC×16, dreimal) an die Broadcast-Adresse. "
        "Ziel: eine MAC-Adresse (3c:22:fb:00:11:22) — alles andere wird übersprungen. "
        "Das Wecken ist ein explizites Opt-in (CLI: --wake), nie Teil eines normalen "
        "Scans. Fire-and-Forget — keine Antwort erwartet."
    ),
    "help.custom": "eigenes Modul (keine integrierte Erklärung)",
    # --- control tooltips ---
    "help.start_scan": "Scan starten (Cmd/Ctrl+Enter)",
    "help.stop": "Laufenden Scan abbrechen (Esc)",
    "help.theme": "Zwischen hellem und dunklem Farbschema wechseln",
    "help.self_test": "Eingebauten lokalen Loopback-Server Ende-zu-Ende scannen",
    "help.run_tests": "pytest-Testsuite ausführen und die Ausgabe in einem eigenen Fenster streamen",
    "help.osi_model": "ISO/OSI-7-Schichten-Lehrfenster",
    "help.export_json": "Alle Befunde als JSON-Datei exportieren",
    "help.export_pcap": "Die erfassten Bytes als .pcap-Datei exportieren (in Wireshark öffenbar)",
    "help.export_csv": "Alle Befunde als CSV-Tabelle exportieren (tabellenkalkulationsfähig)",
    "help.export_html": "Alle Befunde als eigenständige HTML-Seite exportieren",
    "help.import_json": "Die Findings eines gespeicherten JSON-Berichts in die Tabellen anhängen",
    "help.import_pcap": "Die Konversationen einer klassischen libpcap-Mitschnittdatei in die Tabellen anhängen",
    "help.history_compare": "Die zwei ausgewählten Scans vergleichen: neue vs. behobene Befunde",
    "help.history_delete": "Den ausgewählten Scan aus dem Verlauf löschen",
    "help.history_refresh": "Die Scan-Liste aus der Datenbank neu laden",
    "preset_help_all": "Alle vier Port-Presets erklären",
    # --- finding summaries ---
    "summary.port_open": "Port {port} ist offen ({service})",
    "summary.host_alive": "Host ist lebendig (RTT: {rtt:.2f} ms)",
    "summary.banner": "Banner: {text}",
    "summary.tls_cert": "TLS-Zertifikat für {subject} ausgestellt von {issuer}",
    "summary.cert_expired": "TLS-Zertifikat für {subject} ist am {not_after} abgelaufen",
    "summary.cert_not_yet_valid": "TLS-Zertifikat für {subject} ist erst ab {not_before} gültig",
    "summary.cert_self_signed": "TLS-Zertifikat für {subject} ist selbstsigniert",
    "summary.cert_hostname_mismatch": "TLS-Zertifikat für {subject} passt nicht zu {host}",
    "summary.cert_weak_signature": "TLS-Zertifikat für {subject} nutzt den schwachen Signaturalgorithmus {algorithm}",
    "summary.cert_weak_key": "TLS-Zertifikat für {subject} nutzt einen schwachen {bits}-Bit-RSA-Schlüssel",
    "summary.cert_expiring_soon": "TLS-Zertifikat für {subject} läuft am {not_after} ab (in {days} Tagen)",
    "summary.header_hsts_missing": "HTTP-Antwort ohne Strict-Transport-Security (HSTS)",
    "summary.header_hsts_weak": "HSTS max-age beträgt nur {max_age} s (empfohlen: mindestens 31536000)",
    "summary.header_csp_missing": "HTTP-Antwort ohne Content-Security-Policy",
    "summary.header_xcto_missing": "HTTP-Antwort ohne X-Content-Type-Options: nosniff",
    "summary.header_xfo_missing": "HTTP-Antwort ohne Clickjacking-Schutz (X-Frame-Options / CSP frame-ancestors)",
    "summary.header_referrer_missing": "HTTP-Antwort ohne Referrer-Policy",
    "summary.mac": "MAC {mac}",
    "summary.mac_vendor": "MAC {mac} ({vendor})",
    "summary.snmp_device": "Gerät: {device}",
    "summary.snmp_name": "Name: {name}",
    "summary.snmp_uptime": "Laufzeit: {uptime:.1f} s",
    "summary.snmp_services": "Dienste: {services}",
    # --- Detail-Module (rdns, osfingerprint, discovery) ---
    "summary.rdns_hostname": "Hostname: {hostname}",
    "summary.rdns_addresses": "Adressen: {addresses}",
    "summary.os_guess": "Betriebssystemfamilie: {family} (Sicherheit: {confidence}); {evidence}",
    "summary.os_ttl_evidence": "beobachtete TTL {observed} deutet auf Start-TTL {initial} ({family})",
    "summary.os_banner_evidence": "Banner auf Port {port}: {banner}",
    "summary.discovery_ssdp": "SSDP/UPnP-Gerät: {server} (ST: {st})",
    "summary.discovery_mdns": "mDNS-Name(n): {names}",
    "summary.discovery_netbios": "NetBIOS: {count} Name(n): {names}",
    # --- protocol probe modules (sshprobe, ntpprobe, quicprobe, wsprobe, dnsprobe) ---
    "summary.sshprobe_banner": "SSH-Banner: {banner}",
    "summary.sshprobe_kex": "KEXINIT erster Algorithmus: {kex}",
    "summary.ntp_server": "NTP-Server: Stratum {stratum}, Modus {mode}, Ref {ref}",
    "summary.quic_response": "QUIC-{ptype}-Paket, Version {version}",
    "summary.wsprobe_status": "WebSocket-Sonde: {status}",
    "summary.dnsprobe_answer": "DNS {rcode} für {query}",
    # --- Dienst-Sonde-Module (smtpprobe, ftpprobe, redisprobe, mqttprobe, modbusprobe, vncprobe, ldapprobe) ---
    "summary.smtpprobe": "SMTP-Server: {extensions} EHLO-Erweiterung(en); Begrüßung: {greeting}",
    "summary.ftpprobe": "FTP-Server: System {syst}; Begrüßung: {greeting}",
    "summary.redis_server": "Redis-Server: Version {version}, Modus {mode}",
    "summary.mqtt_connack": "MQTT-Broker: CONNACK-Code {code} ({meaning})",
    "summary.modbus_status": "Modbus TCP: Einheit {unit}, Fehlerstatus 0x{status:02x}",
    "summary.modbus_exception": "Modbus TCP: Einheit {unit} antwortete mit Fehlercode 0x{code:02x}",
    "summary.vnc_version": "VNC-Server: RFB {version}, {types} Sicherheitstyp(en)",
    "summary.ldapprobe": "LDAP-Bind: Ergebniscode {code} ({name})",
    "summary.wol": "Wake-on-LAN-Magic-Packet an {mac} gesendet über {addr}",
    # --- CVE lookup module ---
    "summary.cve": "{id} [{severity}, CVSS {score}]: {description}",
    "summary.cve_query": "NVD-Abfrage für {product} {version}: {count} passende CVE(s)",
    "summary.cve_no_product": "keine bekannte Produktzuordnung für Dienst '{service}'; CVE-Suche übersprungen",
    "summary.cve_lookup_failed": "NVD-Abfrage fehlgeschlagen: {error}",
    "summary.pcap": "{proto}-Konversation: {packets} Pakete, {bytes} Nutzbytes",
    "cve.severity_unknown": "unbekannt",
    # --- CVE detail messagebox ---
    "cve.dialog.title": "CVE-Details",
    "cve.dialog.no_data": "Keine CVE-Daten für diesen Befund erfasst",
    "cve.dialog.no_data_hint": (
        "Die CVE-Abfrage fand keinen NVD-Datensatz zu diesem Dienst, daher werden "
        "oben nur die vom Scanner selbst erfassten Fakten angezeigt."
    ),
    "cve.dialog.id": "CVE-ID",
    "cve.dialog.severity": "Schweregrad",
    "cve.dialog.score": "CVSS-Basiswert",
    "cve.dialog.published": "Veröffentlicht",
    "cve.dialog.modified": "Zuletzt geändert",
    "cve.dialog.status": "NVD-Status",
    "cve.dialog.source": "Quelle",
    "cve.dialog.description": "Beschreibung",
    "cve.dialog.target": "Ziel",
    "cve.dialog.port": "Port / Dienst",
    "cve.dialog.product": "Produkt",
    "cve.dialog.version": "Version",
    "cve.dialog.cpe": "CPE-Muster",
    "cve.dialog.justification": "Warum diese CVE gemeldet wird",
    "cve.dialog.justification.text": (
        "stegolinopy hat eine Verbindung zu {target} Port {port} ({service}) hergestellt und "
        "{product} {version} aus dem Service-Banner identifiziert. Die NVD-Datenbank wurde "
        "für die CPE {cpe} abgefragt; dieser Eintrag passt auf das abgefragte Produkt. "
        "stegolinopy prüft nicht, ob die Schwachstelle ausnutzbar ist — die Version vor "
        "Maßnahmen gegen die NVD-Referenzen prüfen."
    ),
    "cve.dialog.justification.text.noversion": (
        "stegolinopy hat eine Verbindung zu {target} Port {port} ({service}) hergestellt und "
        "{product} aus dem Service-Banner identifiziert. Die NVD-Datenbank wurde für dieses "
        "Produkt abgefragt; dieser Eintrag passt. Die Version konnte nicht aus dem Banner "
        "ermittelt werden, daher werden alle Versionen von {product} gemeldet. Die tatsächliche "
        "Version vor Maßnahmen gegen die NVD-Referenzen prüfen."
    ),
    # --- CVE dashboard ---
    "cve_source_col": "Quelle",
    "cve_source_live": "Live-Scan",
    "cve_source_history": "Scan-Verlauf",
    "cve.no_hits": "Noch keine CVE-Treffer erfasst.",
    # --- flow animator ---
    "flow.title": "stegolinopy - Protokoll-Ablauf",
    "flow.tcp_syn": "TCP-Segment: SYN-Flag, seq=0",
    "flow.tcp_synack": "TCP-Segment: SYN+ACK, seq=0, ack=1",
    "flow.tcp_ack": "TCP-Segment: ACK, seq=1, ack=1; Verbindung hergestellt",
    "flow.tcp_fin": "Verbindung geschlossen; Portzustand bestimmt",
    "flow.icmp_req": "ICMP-Typ 8, Code 0; Checksumme, Kennung, Sequenz",
    "flow.icmp_reply": "ICMP-Typ 0, Code 0; Checksumme, Kennung, Sequenz",
    "flow.snmp_get": "SNMP-GET-Anfrage: Community 'public', OID sysDescr (UDP/161)",
    "flow.snmp_resp": "SNMP-Antwort: Varbind OID -> Wert (sysDescr, sysName, sysObjectID)",
    "flow.arp_req": "ARP-Anfrage auf dem lokalen Link: Broadcast-Rahmen fragt nach dem Besitzer einer IP",
    "flow.arp_reply": "ARP-Antwort: der Host antwortet mit seiner MAC-Adresse (OUI zeigt den Hersteller)",
    "flow.dns_query": "DNS-Abfrage: A-Datensatz für {host}",
    "flow.dns_answer": "DNS-Antwort: {host} löst in eine IP-Adresse auf",
    "flow.dns_ptr_query": "DNS-Abfrage: PTR-Eintrag für {host}",
    "flow.dns_ptr_answer": "DNS-Antwort: Der Pointer-Eintrag nennt den Hostnamen",
    "flow.discovery_ssdp": "SSDP M-SEARCH: ST ssdp:all (UDP/1900)",
    "flow.discovery_ssdp_resp": "SSDP-Antwort: SERVER-, ST- und USN-Header",
    "flow.discovery_mdns": "mDNS PTR-Abfrage für den Reverse-Namen (UDP/5353)",
    "flow.discovery_mdns_resp": "mDNS-Antwort: PTR-Eintrag mit dem .local-Namen",
    "flow.discovery_nbns": "NBNS Node-Status-Anfrage: QTYPE 0x0021 (UDP/137)",
    "flow.discovery_nbns_resp": "NBNS-Antwort: registrierte Namentabelle + MAC-Adresse",
    "flow.banner_read": "Service-Banner-Bytes vom offenen Port gelesen",
    "flow.sshprobe_identity": "SSH-Client-Identitätsstring: SSH-2.0-stegolinopy_probe",
    "flow.sshprobe_banner": "SSH-Server-Banner: die Softwareversion des Gegenstücks",
    "flow.sshprobe_kexinit": "SSH-KEXINIT: angebotene Schlüssel austausch-, Cipher-, MAC- und Kompressionsalgorithmen",
    "flow.ntp_request": "NTP-Client-Anfrage: Mode 3, Version 4, Sende-Zeitstempel (UDP/123)",
    "flow.ntp_response": "NTP-Server-Antwort: Stratum, Abfrageintervall, Präzision, Referenzuhr, Zeitstempel",
    "flow.quic_probe": "QUIC-Long-Header-Initial-Sonde mit zufälligen Connection-IDs (UDP/443)",
    "flow.quic_response": "Server antwortet mit Version Negotiation, Initial oder bleibt still",
    "flow.ws_upgrade": "HTTP-GET mit Upgrade: websocket, Sec-WebSocket-Key, Version 13",
    "flow.ws_response": "Server akzeptiert (101 Switching Protocols) oder lehnt ab (z. B. 400/426)",
    "flow.dnsprobe_query": "DNS-Abfrage: A-Datensatz für den Sonden-Namen (UDP/53, Rekursion gewünscht)",
    "flow.dnsprobe_answer": "DNS-Antwort: RCODE, Antwort- und Autoritäts-Datensätze",
    "flow.smtpprobe_greeting": "SMTP-Begrüßung: 220 Dienst bereit (TCP/25)",
    "flow.smtpprobe_ehlo": "EHLO-Client-Identität: bietet TLS/Authentifizierung an",
    "flow.smtpprobe_extensions": "250-Antwort: angekündigte Erweiterungen (STARTTLS, AUTH, SIZE, ...)",
    "flow.ftpprobe_greeting": "FTP-Begrüßung: 220 Dienst bereit (TCP/21)",
    "flow.ftpprobe_syst": "SYST: fragt den Server nach seinem Systemtyp",
    "flow.ftpprobe_quit": "QUIT: 221 Abschied, Kontrollkanal schließt",
    "flow.redisprobe_ping": "PING: ist der Datenspeicher lebendig? (TCP/6379)",
    "flow.redisprobe_pong": "+PONG: RESP-Einfachzeichen-Antwort",
    "flow.redisprobe_info": "INFO server: fragt Version, Modus, Laufzeit ab",
    "flow.redisprobe_info_response": "$<len>-Bulk-Antwort: key:value-Felder des Servers",
    "flow.mqttprobe_connect": "CONNECT: Protokollname MQTT, Level 4, saubere Sitzung (TCP/1883)",
    "flow.mqttprobe_connack": "CONNACK: Sitzungs-present-Flag + Rückcode",
    "flow.mqttprobe_disconnect": "DISCONNECT: Client verabschiedet sich höflich",
    "flow.modbusprobe_request": "MBAP-Rahmen: Read Exception Status, Funktionscode 0x07 (TCP/502)",
    "flow.modbusprobe_response": "MBAP-Antwort: Fehlerstatus-Byte oder Fehlercode",
    "flow.vncprobe_greeting": "RFB-Versions-Begrüßung: 'RFB 003.008' (TCP/5900)",
    "flow.vncprobe_client_version": "Client wiederholt das Versions-Begrüßungssignal des Servers",
    "flow.vncprobe_security_types": "Liste der Sicherheitstypen: None, VNC Auth, ARD, ...",
    "flow.ldapprobe_bind_request": "BER-BindRequest: anonyme Bindung, LDAP-Version 3 (TCP/389)",
    "flow.ldapprobe_bind_response": "BindResponse: Ergebniscode, matchedDN, Diagnosemeldung",
    "flow.label.wol_magic": "WOL-Magic-Packet",
    "flow.wol_magic": "6×0xFF-Sync + MAC×16 = 102 Bytes, Broadcast ×3 an 255.255.255.255:9",
    "flow.http_head": "HTTP/1.1-Anfrage: HEAD / mit Host-Header",
    "flow.http_200": "HTTP-Antwort: Statuszeile und Header",
    "flow.tls_clienthello": "TLS: Client-Version, Cipher-Suiten, SNI",
    "flow.tls_serverhello": "TLS: gewählte Version und Cipher-Suite",
    "flow.tls_cert": "TLS: Server-Zertifikatskette",
    "flow.tls_keyex_server": "TLS: Key-Share-Parameter",
    "flow.tls_keyex_client": "TLS: Client-Key-Share",
    "flow.tls_finished_client": "TLS: Client finished; Handshake verschlüsselt",
    "flow.tls_finished_server": "TLS: Server finished; sicherer Kanal established",
    "flow.app_data": "verschlüsselte Anwendungsdaten (z. B. HTTP-Anfrage)",
    "flow.tcp_fin_close": "Verbindung geschlossen",
    "flow.lane_no_step": "[{lane}] Spur (kein Schritt in der Warteschlange)",
    # --- Test-Runner ---
    "testrunner.title": "stegolinopy - Test-Runner",
    "testrunner.done_ok": "Pytest beendet: alle Tests bestanden (Exit 0).",
    "testrunner.done_fail": "Pytest beendet mit Exit-Code {code}.",
    "testrunner.stopped": "Vom Benutzer angehalten.",
    "testrunner.close": "Schließen",
    # --- pipeline animator ---
    "pipeline.title": "stegolinopy - Analyse-Pipeline",
    "pipeline.targets_queued": "{count} Ziel(e) in der Warteschlange; drücke Abspielen, um die Pipeline zu animieren",
    "pipeline.stage.targets": "Ziele",
    "pipeline.stage.engine": "Engine",
    "pipeline.stage.modules": "Module",
    "pipeline.stage.capture": "Aufzeichnung",
    "pipeline.stage.parser": "Parser",
    "pipeline.stage.findings": "Findings",
    "pipeline.stage.gui": "GUI",
    "pipeline.tokens.targets": "{count} Ziele: {hosts}",
    "pipeline.tokens.engine": "plane {count} Finding(s) mit begrenzter Nebenläufigkeit",
    "pipeline.tokens.modules": "Module: {mods}",
    "pipeline.tokens.capture": "{bytes} B aufgezeichnet, {frames} Segment-Rahmen-Datensatz",
    "pipeline.tokens.parser": "parsen: {kinds} -> Schicht-Bäume",
    "pipeline.tokens.findings": "{count} Finding(s): Schweregrade {sev}",
    "pipeline.tokens.gui": "rendere Zeilen, Hexdump, Schicht-Bäume, Paket-Framing",
    "pipeline.status": "{done}/{total}: {label}",
    "none": "(keine)",
    # --- services catalog (descriptions/purposes) ---
    "svc.ftp-data": "FTP-Datenkanal: Dateiübertragungs-Datenverbindungen",
    "svc.ftp": "FTP-Steuerung: Dateiübertragungs-Kommando-/Steuerkanal",
    "svc.ssh": "Secure Shell: Remote-Terminal-Anmeldung und Tunneling",
    "svc.telnet": "Telnet: Klartext-Remote-Anmeldung (unsicher)",
    "svc.smtp": "SMTP: E-Mail-Übermittlung/-Routing zwischen Servern",
    "svc.domain": "DNS: Domain-Namensauflösung (Abfragen/Antworten)",
    "svc.dhcp-server": "DHCP-Server: dynamische Host-Konfiguration (Server)",
    "svc.dhcp-client": "DHCP-Client: dynamische Host-Konfiguration (Client)",
    "svc.tftp": "TFTP: Triviale Dateiübertragung (keine Authentifizierung)",
    "svc.pop3": "POP3: E-Mail-Abruf (Klartext)",
    "svc.rpcbind": "SunRPC: Remote-Prozedur-Aufruf-Portmapper",
    "svc.ntp": "NTP: Zeitsynchronisation",
    "svc.msrpc": "Microsoft RPC: Windows-RPC-Endpunktzuordnung",
    "svc.netbios-ns": "NetBIOS-Namendienst: Windows-Namensauflösung",
    "svc.netbios-dgm": "NetBIOS-Datengramm: Windows-NetBIOS-Datengramme",
    "svc.netbios-ssn": "NetBIOS-Sitzung: Windows-NetBIOS-Sitzungsdienst",
    "svc.imap": "IMAP: E-Mail-Zugriff (Verbleib auf dem Server)",
    "svc.snmp": "SNMP: Netzwerkgeräte-Überwachung/-Verwaltung",
    "svc.snmptrap": "SNMP-Trap: asynchrone SNMP-Benachrichtigungen",
    "svc.ldap": "LDAP: Verzeichnisdienste (Active Domain)",
    "svc.https": "HTTPS / TLS: verschlüsselter Web-Traffic",
    "svc.microsoft-ds": "SMB: Windows-Datei-/Printerfreigabe",
    "svc.submissions": "SMTPS: E-Mail-Übermittlung über TLS",
    "svc.modbus": "Modbus TCP: ICS/SCADA-Feldbus-Gateway",
    "svc.syslog": "syslog: System-Log-Weiterleitung (UDP)",
    "svc.submission": "SMTP-Einreichung: E-Mail-Einreichung (RFC 8314)",
    "svc.ldaps": "LDAPS: LDAP über TLS",
    "svc.rsync": "rsync: Dateisynchronisierung",
    "svc.ftps": "FTPS: FTP über TLS",
    "svc.imaps": "IMAPS: IMAP über TLS",
    "svc.pop3s": "POP3S: POP3 über TLS",
    "svc.socks": "SOCKS-Proxy: generisches Proxy-Tunneling",
    "svc.ms-sql-s": "Microsoft SQL Server: Datenbank-Listener",
    "svc.oracle": "Oracle TNS: Datenbank-Listener",
    "svc.pptp": "PPTP: VPN-Tunneling",
    "svc.mqtt": "MQTT: IoT-Publish/Subscribe-Broker",
    "svc.nfs": "NFS: Netzwerk-Dateisystem",
    "svc.zookeeper": "Apache ZooKeeper: verteilte Koordination",
    "svc.docker": "Docker-API: nicht authentifizierte Docker-Daemon-API",
    "svc.docker-tls": "Docker-TLS-API: TLS-Docker-Daemon-API",
    "svc.grafana": "Grafana: Metrik-Dashboards (Dev-Standard)",
    "svc.mysql": "MySQL: Datenbank-Listener",
    "svc.ms-wbt-server": "RDP: Remote-Desktop-Protokoll",
    "svc.postgresql": "PostgreSQL: Datenbank-Listener",
    "svc.amqp": "RabbitMQ: Message-Broker (AMQP)",
    "svc.vnc": "VNC: grafischer Remote-Desktop",
    "svc.redis": "Redis: In-Memory-Datenspeicher",
    "svc.weblogic": "Oracle WebLogic: Anwendungsserver-Konsole",
    "svc.http": "HTTP (unverschlüsselt)",
    "svc.http-alt": "HTTP (alternativ): häufiger HTTP-Proxy/Dev-Server",
    "svc.https-alt": "HTTPS (alternativ): häufiger TLS-Web-Port",
    "svc.kafka": "Apache Kafka: Event-Streaming-Broker",
    "svc.elasticsearch": "Elasticsearch: Suchmaschinen-REST-API",
    "svc.elasticsearch-transport": "Elasticsearch-Transport: Cluster-Interknoten-Transport",
    "svc.memcached": "Memcached: In-Memory-Cache",
    "svc.mongodb": "MongoDB: Dokumentendatenbank",
    "svc.ollama": "Ollama: lokaler LLM-API-Server",
    "svc.db2": "IBM DB2: Datenbank-Listener",
    "svc.unknown": "unbekannt",
    "osi_help_layer": "Schicht {number}: {name} — {role}",
    "osi_window_findings_section": "Letzter Scanlauf — Findings auf dieser Schicht:",
    "osi_window_finding_line": "  • [{severity}] {module} -> {target}: {summary}",
    "sorted_by": "Sortiert nach {column} ({direction})",
    "sort_forward": "aufsteigend",
    "sort_reverse": "absteigend",
    "export_findings": "Findings exportieren",
    "self_test_failed": "Selbsttest fehlgeschlagen: {exc}",
    "error_prefix": "Fehler: {message}",
    "no_port_target": "kein Port (ICMP/Hostname-Ziel)",
    "unmapped_module": "nicht zugeordnet (eigenes Modul)",
    "module_target": "Modul: {module}   Ziel: {target}",
    "flow_target": "{host}:{port}",
    "stego_findings": "{count} Findings",
    "stego_scanning": "  (scaniert...)",
    "stego_intro": (
        "Ich bin ein mächtiger Stegosaurus,\nfür den Fall, dass du mich\n"
        "auf den ersten Blick nicht erkannt hast."
    ),
    "personality.stego": "Stegosaurus",
    "personality.trex": "Tyrannosaurus",
    "personality.diplodocus": "Diplodocus",
    "trex_intro": (
        "RAWRR! Ich bin der Tyrannosaurus,\n"
        "kleine Arme, große Schritte —\n"
        "kein Host in diesem Netz verbirgt sich vor mir."
    ),
    "diplodocus_intro": (
        "z Z z ... ich bin der Diplodocus,\n"
        "langsam und uralt, langer Hals —\n"
        "kein Scan kommt ohne Schläfchen aus."
    ),
    "capture_bytes": "{size} B",
    "window_title": "stegolinopy - Netzwerk-Scanner",
    "tagline": "Netzwerk-Scanning ohne Abhängigkeiten — mit Pixel-Kunst-Herz",
    "ports_label": "Ports:",
    "port_presets": "Port-Presets:",
    "timing_templates": "Timing-Profile:",
    "timing_templates_help": (
        "Benannte Timeout-+Parallelitäts-Presets: Auswählen wendet ein Profil an, "
        "💾 speichert die aktuellen Einstellungen, 🗑 löscht ein Benutzerprofil."
    ),
    "profile_save_title": "Timing-Profil speichern",
    "profile_save_prompt": "Name für das neue Timing-Profil:",
    "profile_save_help": "Aktuelles Timeout und Parallelität als benanntes Timing-Profil speichern",
    "profile_delete_help": "Ausgewähltes Benutzer-Timing-Profil löschen (eingebaute sind schreibgeschützt)",
    "profile_name_empty": "Ein Timing-Profil braucht einen Namen.",
    "profile_builtin_protected": "Eingebaute Timing-Profile können nicht gelöscht werden.",
    "profile_applied": "Timing-Profil '{name}': Timeout {timeout}s, Parallelität {concurrency}",
    "profile_saved": "Timing-Profil '{name}' gespeichert",
    "profile_deleted": "Timing-Profil '{name}' gelöscht",
    "language_label": "Sprache:",
    # --- data explorer stats pane ---
    "stats.module": "Modul:",
    "stats.target": "Ziel:",
    "stats.severity": "Schweregrad:",
    "stats.summary": "Zusammenfassung:",
    "stats.capture": "Aufzeichnung:",
    "stats.frames": "Rahmen:",
    "stats.bytes": "{size} Bytes",
    "stats.bytes_none": "(keine)",
    "stats.frame_records": "{count} Segment-Datensatz/Datensätze",
    "stats.c2s": "Client -> Server: {size} B",
    "stats.s2c": "Server -> Client: {size} B",
    "stats.data_fields": "Datenfelder:",
    "finding_combo_none": "(keine Findings)",
    "empty_table_placeholder": "noch keine Findings — starte einen Scan oder klicke eine Modul-Checkbox",
    # --- findings filter bar ---
    "filter_label": "Filter",
    "filter_placeholder": "Filter eintippen…",
    "filter_severity_all": "alle Stufen",
    "filter_no_matches": "keine Funde passen zum aktuellen Filter",
    "findings_shown_of_total": "{shown} von {total} Funden",
    "help.filter_findings": "Filtert beide Tabellen live über alle Zellen; das Dropdown wählt eine Stufe.",
    # --- input-field help tooltips (hover over the entry widgets) ---
    "help.range_input": (
        "Zielbereich: eine einzelne IP (10.0.0.1), ein Von-Bis-Bereich (10.0.0.1-10.0.0.50) "
        "oder ein CIDR-Netzwerk (10.0.0.0/24). IPv4 und IPv6; Hostnamen werden nicht "
        "akzeptiert; ein Bereich deckt höchstens 65.536 Adressen ab."
    ),
    "help.ports_input": (
        "Zu scannde Ports: einzelne Ports und Bereiche, kommagetrennt "
        "(z. B. 22,80,443,1-1024). Leer = jedes Modul nutzt seine Standard-Ports."
    ),
    "help.timeout_input": "Zeitlimit pro Probe in Sekunden (0,1-60).",
    "help.concurrency_input": (
        "Anzahl parallel laufender Proben (1-4096). Höher ist schneller, aber nervenaufreibender."
    ),
    "help.language": "Oberflächensprache; Beschriftungen und Meldungen werden sofort neu gerendert.",
    "help.flow_host": (
        "Das Ziel in der Animation: eine IP, ein CIDR-Netzwerk oder ein Hostname "
        "(nur Anzeige - es wird nichts gescannt)."
    ),
    "help.flow_port": "Der in der Animation gezeigte Port (0-65535). Leer = kein Port.",
    "help.flow_module": "Wähle das zu animierende Protokollmodul.",
    "help.finding_selector": "Wähle einen Befund aus, um ihn zu untersuchen: Hexdump, Schichtbäume und rohes JSON.",
    # --- input validation errors ---
    "invalid_timeout": "Das Zeitlimit muss eine Zahl zwischen {lo} und {hi} Sekunden sein.",
    "invalid_concurrency": "Die Nebenläufigkeit muss eine ganze Zahl zwischen {lo} und {hi} sein.",
    "flow_port_invalid": "Der Port muss zwischen 0 und 65535 liegen - die Animation zeigt keinen Port.",
    # --- findings-row context menu ---
    "ctx_analyze": "Analyse",
    "ctx_copy_summary": "Zusammenfassung kopieren",
    "ctx_copy_target": "Ziel kopieren (Host:Port)",
    "ctx_filter_severity": "Nach dieser Stufe filtern",
    "ctx_filter_module": "Nach diesem Modul filtern",
    "ctx_filter_host": "Nach diesem Host filtern",
    "copied_to_clipboard": "In die Zwischenablage kopiert",
    # --- findings-row help block ---
    "finding_row_header": "[{severity}] {module} -> {target}",
    "osi_model_prefix": "OSI-Modell:",
    "app_title": "stegolinopy",
    # --- flow animator step labels ---
    "flow.label.dns_query": "A-Abfrage",
    "flow.label.dns_answer": "Antwort",
    "flow.label.dns_ptr_query": "PTR-Abfrage",
    "flow.label.ssdp_search": "M-SEARCH",
    "flow.label.ssdp_response": "200 OK",
    "flow.label.mdns_query": "PTR-Abfrage",
    "flow.label.mdns_response": "PTR-Antwort",
    "flow.label.nbns_query": "NBSTAT",
    "flow.label.nbns_response": "Namentabelle",
    "flow.label.arp_who_has": "Wer hat {ip}?",
    "flow.label.arp_is_at": "Ist bei {mac}",
    "flow.label.snmp_get": "GET (v2c)",
    "flow.label.snmp_getresponse": "GETRESPONSE",
    "flow.label.icmp_echo_request": "Echo-Anfrage",
    "flow.label.icmp_echo_reply": "Echo-Antwort",
    "flow.label.http_head": "HEAD /",
    "flow.label.http_200": "200 OK",
    "flow.label.tls_clienthello": "ClientHello",
    "flow.label.tls_serverhello": "ServerHello",
    "flow.label.tls_certificate": "Zertifikat",
    "flow.label.tls_serverkeyexchange": "ServerKeyExchange",
    "flow.label.tls_clientkeyexchange": "ClientKeyExchange",
    "flow.label.tls_finished": "Fertig",
    "flow.label.app_data": "Anwendungsdaten",
    "flow.label.tcp_syn": "SYN",
    "flow.label.tcp_synack": "SYN-ACK",
    "flow.label.tcp_ack": "ACK",
    "flow.label.tcp_fin": "FIN",
    "flow.label.tcp_fin_rst": "FIN/RST",
    "flow.label.banner": "Banner",
    "flow.label.ssh_identity": "Client-Identität",
    "flow.label.ssh_kexinit": "KEXINIT",
    "flow.label.ntp_request": "NTP-Anfrage",
    "flow.label.ntp_response": "NTP-Antwort",
    "flow.label.quic_probe": "Initial-Sonde",
    "flow.label.quic_response": "QUIC-Antwort",
    "flow.label.ws_upgrade_request": "WS-Upgrade",
    "flow.label.ws_upgrade_response": "101 / Fehler",
    "flow.label.smtp_greeting": "220-Begrüßung",
    "flow.label.ehlo_request": "EHLO",
    "flow.label.smtp_extensions": "250-Erweiterungen",
    "flow.label.ftp_greeting": "220-Begrüßung",
    "flow.label.ftp_syst": "SYST",
    "flow.label.ftp_quit": "QUIT / 221",
    "flow.label.redis_ping": "PING",
    "flow.label.redis_pong": "+PONG",
    "flow.label.redis_info": "INFO server",
    "flow.label.redis_info_response": "$Bulk-Info",
    "flow.label.mqtt_connect": "CONNECT",
    "flow.label.mqtt_connack": "CONNACK",
    "flow.label.mqtt_disconnect": "DISCONNECT",
    "flow.label.modbus_request": "Read Exception Status",
    "flow.label.modbus_response": "MBAP-Antwort",
    "flow.label.vnc_greeting": "RFB-Begrüßung",
    "flow.label.vnc_client_version": "Client-Version",
    "flow.label.vnc_security_types": "Sicherheitstypen",
    "flow.label.ldap_bind_request": "BindRequest",
    "flow.label.ldap_bind_response": "BindResponse",
    # --- flow directions (display labels; internals keep the raw form) ---
    "flow.dir.client_to_server": "client -> server",
    "flow.dir.server_to_client": "server -> client",
    "flow.dir.client_to_broadcast": "client -> broadcast",
    "flow.dir.host_to_client": "host -> client",
    # --- OSI window / help pane ---
    "osi_layer_line": "L{number} {name}",
    "preset_help_line": "{name}: {text}",
    "more_targets": "... ({count} gesamt)",
    # --- web app ---
    "invalid_request": "Ungültige Anfrage — {field}: {reason}",
    "not_found": "Nicht gefunden",
    "web_static_missing": (
        "Die gebaute Web-Oberfläche fehlt (gesucht in {static_dir}). "
        "Erstellen mit: cd web && npm install && npm run build"
    ),
    "web_too_many_scans": "Es laufen bereits zu viele Scans gleichzeitig (maximal {max}).",
    "web_unknown_module": "Unbekanntes Modul: {name}.",
    "web_ws_reconnecting": "Verbindung verloren — Neuverbindung…",
    "web_scan_cancelled": "Scan abgebrochen",
    "web_proceed": "Fortfahren",
    "web_cancel": "Abbrechen",
    "web_hexdump": "Hexdump",
    "web_close": "Schließen",
    "web_theme_light": "Helles Design",
    "web_theme_dark": "Dunkles Design",
    "web_import_too_large": "Die Datei überschreitet das Limit von {limit_mb} MiB",
    "web_import_invalid": "Die Datei konnte nicht importiert werden.",
    "web_devices_networks": "Netzwerke (CIDR)",
    "web_devices_discover": "Ermitteln",
    "web_device_missing": "Unbekannte Geräteermittlung",
    "web_flow_module": "Protokollmodul",
    "web_flow_host": "Zielhost",
    "web_flow_show": "Ablauf zeigen",
    "web_flow_endpoint_broadcast": "Broadcast",
    "web_pipeline_needs_job": "Führe zuerst einen Scan aus, um die Pipeline-Phasen zu sehen.",
    "web_auth_title": "Authentifizierung erforderlich",
    "web_auth_prompt": "Dieser Server ist passwortgeschützt. Passwort eingeben, um fortzufahren.",
    "web_auth_password": "Passwort",  # nosec  # a UI label, not a credential
    "web_auth_submit": "Anmelden",
    "web_auth_invalid": "Falsches Passwort.",
    "web_auth_required": "Authentifizierung erforderlich.",
    "web_auth_throttled": "Zu viele fehlgeschlagene Anmeldungen. Erneut versuchen in {seconds} Sekunden.",
    "web_auth_not_configured": "Auf diesem Server ist kein Passwort konfiguriert.",
    "web_auth_logout": "Abmelden",
    "web_auth_checking": "Anmeldung wird geprüft…",
    "web_scan_failed": "Der Scan ist auf einen internen Fehler gestoßen — Details stehen im Server-Log.",
    "web_devices_failed": "Die Gerätermittlung ist auf einen internen Fehler gestoßen — Details stehen im Server-Log.",
    "web_selftest_failed": "Der Selbsttest ist auf einen internen Fehler gestoßen — Details stehen im Server-Log.",
}

register_language("de", TABLE)
