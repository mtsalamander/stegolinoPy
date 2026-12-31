"""French (fr) translations for stegolinopy.
Last updated: 2026-12-31 20:33

What it is for:
    The French message table registered with stegolinopy.i18n. Keys must match
    the English template keys used at call sites (tr("key")); values are
    the French wording. Placeholders follow the same {name} convention.

Flow:
    On import, register_language("fr", TABLE) merges this table into the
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
    "ready": "Prêt",
    "cancelling": "Annulation...",
    "paused": "En pause",
    "flow_complete": "Flux terminé",
    "pipeline_complete": "Pipeline terminé",
    "step_n_of_total": "Étape {index}/{total} : {lane} {label}",
    "steps_queued_module": "{count} étapes en file pour le module « {module} »",
    "cleared": "Effacé",
    "findings_count": "{count} détections",
    "nothing_to_export": "Rien à exporter",
    "exported": "{count} détections exportées vers {path}",
    "exported_pcap": "{packets} paquets exportés vers {path}",
    "imported": "{count} détections importées depuis {path}",
    "import_failed": "Impossible d'importer {path} : {error}",
    "import_empty": "Le fichier importé ne contient aucune détection",
    "no_findings_yet": "(aucune détection pour l'instant — lancez d'abord un scan)",
    "no_finding": "(aucune détection)",
    "no_data_captured": "(aucune donnée capturée)",
    "layer_field": "Couche / Champ",
    "packet_field": "Paquet / Champ",
    "name": "Nom",
    "value": "Valeur",
    "offset": "Décalage",
    "length": "Longueur",
    "finding": "Détection :",
    "module": "Module :",
    "host": "Hôte :",
    "port": "Port :",
    "protocol_log": "Journal de protocole",
    "client": "Client",
    "server": "Serveur",
    "what_is_this_good_for": "À quoi ça sert ?",
    "click_anything_help": (
        "Bienvenue dans stegolinopy. Cliquez sur n'importe quoi — cases à cocher des modules, "
        "préréglages de ports, en-têtes de tableau ou une ligne de détection — et ce volet "
        "explique ce que c'est et pourquoi c'est important."
    ),
    "cleared_help": (
        "Toutes les détections ont été effacées. Lancez un scan ou cliquez sur la case d'un module pour en "
        "savoir plus."
    ),
    "scan_finished_help": (
        "Scan terminé : {count} détection(s). Cliquez sur une ligne pour découvrir ce que son "
        "module sonde et ce que son port transporte habituellement ; double-clic pour inspecter "
        "la capture."
    ),
    "scan_cancelled_declined": "Scan annulé : vous avez refusé de scanner des adresses publiques.",
    "scan_progress": "{done}/{total} sondes scannées ({pct} %) — ETA ~{eta} s",
    "scan_done": "Scan terminé : {done}/{total} sondes en {elapsed:.1f} s",
    "progress_card": "Progression du scan",
    "self_test_running": "Auto-test en cours...",
    "running_pytest": "pytest en cours...",
    "test_runner_failed": "Le lanceur de tests a échoué : {exc}",
    "a_scan_is_running": "Un scan est déjà en cours",
    "enter_target": "Saisissez une plage à analyser (p. ex. 10.0.0.1-10.0.0.50 ou 10.0.0.0/24)",
    "no_targets_parsed": "Aucune cible analysée à partir de la saisie",
    "select_module": "Sélectionnez au moins un module",
    "restricted_target": "cible restreinte",
    "confirm_scan": "stegolinopy - confirmation du scan",
    "confirm_public_scan": (
        "Vous allez scanner des adresses qui ne sont PAS privées/réservées :\n\n"
        "  {shown}\n\n"
        "Scanner des adresses publiques peut être illégal ou indésirable sur des réseaux qui "
        "ne vous appartiennent pas. Ne continuez que si vous disposez d'une autorisation "
        "explicite.\n\n"
        "Continuer ?"
    ),
    "clear_confirm": "Supprimer les {n} détections de la vue ? L'historique des scans n'est pas affecté.",
    "blocked_by_policy": "Bloqué par la politique de restriction de scan ({policy}) :\n{reason}",
    "blocked_hint": (
        "Changez le mode de restriction (Privé uniquement / Public uniquement / Tout) ou "
        "retirez la cible non autorisée."
    ),
    "policy_private_info": (
        "Mode privé uniquement (par défaut) : seules les plages privées/réservées (RFC 1918, "
        "bouclage, lien-local, CGNAT, ::1, fe80::/10, fc00::/7) peuvent être scannées. Les IP "
        "publiques sont bloquées."
    ),
    "policy_public_info": (
        "Mode public uniquement : seules les IP globalement routables (publiques) peuvent être "
        "scannées ; les plages privées sont bloquées. Une confirmation vous sera demandée avant "
        "chaque scan."
    ),
    "policy_any_info": (
        "Mode tout : toutes les plages sont autorisées — y compris les IP publiques. Une "
        "confirmation vous sera demandée avant chaque scan touchant une IP publique."
    ),
    "policy_label": "Restriction de scan :",
    "policy_private": "Privé uniquement",
    "policy_public": "Public uniquement",
    "policy_any": "Tout",
    "policy_status": "politique : {mode}",
    # --- port presets ---
    "preset_top": (
        "Les 54 ports les plus scannés (SSH, HTTPS, bases de données, courtiers de messages) : "
        "une première passe rapide qui trouve les services qui comptent."
    ),
    "preset_wellknown": (
        "Les ports 1-1024 sont réservés par l'IANA aux services système ; les scanner révèle "
        "l'infrastructure standard (DNS, SMTP, RPC, etc.)."
    ),
    "preset_all": (
        "Ports 1-65535 : la surface TCP complète. Lent — augmentez la concurrence et le délai "
        "d'attente ; utile pour auditer des hôtes inconnus ou trouver des services "
        "personnalisés."
    ),
    "preset_custom": (
        "Saisissez votre propre liste ou plage séparée par des virgules (ex. « 22,80,8000-8100 ») "
        "pour sonder exactement ce qui vous intéresse."
    ),
    "top_ports_preset": "Préréglage top ports : {count} ports",
    "wellknown_preset": "Préréglage ports bien connus : 1-1024",
    "all_ports_preset": "Préréglage tous ports : 1-65535 (lent ; utilisez une forte concurrence)",
    "custom_ports": "Ports personnalisés : saisissez une liste ou une plage séparée par des virgules",
    # --- buttons ---
    "start_scan": "Lancer le scan",
    "stop": "Arrêter",
    "theme": "Mode sombre",
    "self_test": "Auto-test",
    "run_tests": "Lancer les tests",
    "flow": "Flux",
    "osi_model": "Modèle OSI",
    "export_json": "Exporter JSON",
    "export_pcap": "Exporter PCAP",
    "export_csv": "Exporter CSV",
    "export_html": "Exporter HTML",
    "import_json": "Importer JSON",
    "import_pcap": "Importer un PCAP",
    "history": "Historique",
    "mascot_switched": "Mascotte : {name}",
    "play": "Lecture",
    "pause": "Pause",
    "step": "Étape",
    "reset": "Réinitialiser",
    "speed": "Vitesse :",
    # --- history window ---
    "history_window_title": "Historique des scans",
    "history_col_id": "scan #",
    "history_col_started": "début",
    "history_col_duration": "durée",
    "history_col_targets": "cibles",
    "history_col_findings": "détections",
    "history_compare": "Comparer",
    "history_delete": "Supprimer",
    "history_refresh": "Actualiser",
    "history_need_two": "Sélectionnez exactement deux scans à comparer.",
    "history_need_one": "Sélectionnez exactement un scan à supprimer.",
    "history_confirm_delete": "Supprimer le scan #{id} de l'historique ?",
    "history_deleted": "Scan #{id} supprimé.",
    "history_empty": "Aucun scan enregistré pour l'instant.",
    "history_db": "Base de données d'historique : {path}",
    "history_diff_title": "Scan {old} → Scan {new} : nouveau vs. résolu",
    "history_diff_new": "Nouvelles détections ({count})",
    "history_diff_resolved": "Détections résolues ({count})",
    "history_scan_missing": "Aucun scan d'identifiant {id} dans la base d'historique.",
    "history_col_origin": "origine",
    "history_origin_scan": "scan",
    "history_origin_import": "import",
    # --- module labels/columns ---
    "modules_frame": "Modules (cliquez sur un nom pour découvrir ce qu'il sonde)",
    "connection_frame": "Connexion",
    "findings_frame": "Détections de protocole (double-clic sur une ligne pour inspecter)",
    "cve_frame": "CVE (double-clic sur une ligne pour tous les détails)",
    "tab_scan": "Scan",
    "tab_analysis": "Analyse",
    "tab_tools": "Outils",
    "tab_cve": "CVE",
    "tab_devices": "Périphériques",
    "devices.empty_hint": (
        "Appliquez une plage IP pour cartographier le réseau : les entrées du cache "
        "ARP apparaissent instantanément, le balayage actif ajoute les hôtes qui répondent."
    ),
    "devices.summary": "{total} périphérique(s) : {live} en ligne, {arp} ARP seul",
    "devices.blocked": "{count} hôte(s) ignoré(s) par la politique de restriction",
    "devices.open_ports": "port(s) ouvert(s) : {ports}",
    "devices.nothing_found": (
        "Aucun périphérique trouvé dans cette plage — elle est peut-être inactive, "
        "filtrée, ou au-delà de la limite de balayage."
    ),
    "devices.col.status": "État",
    "devices.col.ip": "Adresse IP",
    "devices.col.hostname": "Nom d'hôte",
    "devices.col.mac": "MAC",
    "devices.col.vendor": "Fabricant",
    "devices.col.ports": "Ports ouverts",
    "devices.col.latency": "Latence",
    "devices.col.iface": "Interface",
    "devices.status.live": "en ligne",
    "devices.status.arp": "ARP seul",
    "cve.hero.tagline": "Chaque détection confrontée au catalogue CVE",
    "cve.pane.select_hint": "Sélectionnez une ligne CVE pour afficher sa fiche ici.",
    "cve_id_col": "ID CVE",
    "cve_score_col": "CVSS",
    "cve_status_col": "Statut NVD",
    "ports_label": "Ports :",
    "timeout_label": "Délai d'attente (s) :",
    "concurrency_label": "Concurrence :",
    "range_label": "Plage :",
    "invalid_range_spec": (
        "Plage invalide {spec!r} : saisissez une plage début-fin (10.0.0.1-10.0.0.50), "
        "un CIDR (10.0.0.0/24) ou une IP unique."
    ),
    "range_too_large": (
        "La plage {spec!r} est trop grande : une plage ne peut pas couvrir plus de "
        "{cap} adresses."
    ),
    "port_presets": "Préréglages de ports :",
    "timing_templates": "Modèles de timing :",
    "timing_templates_help": (
        "Modèles de timing nommés (délai + concurrence) : sélectionnez-en un pour l'appliquer, "
        "💾 enregistre la configuration actuelle comme nouveau modèle, 🗑 supprime un modèle "
        "utilisateur."
    ),
    "profile_save_title": "Enregistrer un modèle de timing",
    "profile_save_prompt": "Nom du nouveau modèle de timing :",
    "profile_save_help": "Enregistre le délai d'attente et la concurrence actuels comme modèle de timing nommé",
    "profile_delete_help": (
        "Supprime le modèle de timing utilisateur sélectionné (les modèles intégrés sont en lecture seule)"
    ),
    "profile_name_empty": "Un modèle de timing nécessite un nom.",
    "profile_builtin_protected": "Les modèles de timing intégrés ne peuvent pas être supprimés.",
    "profile_applied": "Modèle de timing « {name} » : délai {timeout} s, concurrence {concurrency}",
    "profile_saved": "Modèle de timing « {name} » enregistré",
    "profile_deleted": "Modèle de timing « {name} » supprimé",
    "pytest_not_found": "pytest n'est pas installé ou absent du PATH",
    "json": "JSON",
    "all_files": "Tous les fichiers",
    "pcap_files": "Capture PCAP",
    "csv_files": "Tableau CSV",
    "html_files": "Page HTML",
    "details_frame": "Détails (double-clic sur une ligne)",
    "protocol_analysis": "Analyse de protocole (double-clic sur une ligne avec capture)",
    "severity": "Sévérité",
    "osi_layer_col": "Couche OSI",
    "target": "Cible",
    "capture": "Capture",
    "frames": "Trames",
    "timing_col": "Timing",
    "summary": "Résumé",
    # --- CLI ---
    "cli_description": "Scanner réseau à architecture modulaire",
    "cli_range_help": (
        "Plage à analyser : début-fin (10.0.0.1-10.0.0.50), CIDR (10.0.0.0/24) "
        "ou IP unique (max. 65 536 adresses)"
    ),
    "cli_ports_help": "Ports à scanner (ex. 80 443 1-1024)",
    "cli_timeout_help": "Délai d'attente en secondes",
    "cli_concurrency_help": "Connexions simultanées maximales",
    "cli_format_help": "Format de sortie : text, json, csv, html",
    "cli_self_test_help": "Scanner un serveur de bouclage local",
    "cli_osi_model_help": "Affiche le mapping ISO/OSI 7 couches des protocoles de stegolinopy puis quitte",
    "cli_analyze_pcap_help": "Analyser un fichier de capture libpcap classique au lieu de scanner",
    "cli_wake_help": (
        "Envoyer des magic packets Wake-on-LAN à ces adresses MAC puis quitter — "
        "l'opt-in explicite pour réveiller ; littéraux MAC uniquement "
        "(3c:22:fb:00:11:22), pas de scan"
    ),
    "cli_verbose_help": "Journalisation détaillée",
    "cli_scan_range_help": (
        "Quelles plages d'IP peuvent être scannées : private (par défaut, RFC 1918 + réservées), "
        "public (uniquement les IP globalement routables), any (aucune restriction)"
    ),
    "cli_allow_range_help": (
        "Liste CIDR séparée par des virgules explicitement autorisée au scan (remplace --scan-range pour ces "
        "plages)"
    ),
    "cli_deny_range_help": (
        "Liste CIDR séparée par des virgules explicitement interdite au scan (deny l'emporte sur allow et "
        "--scan-range)"
    ),
    "cli_lang_help": "Langue de sortie : en, de, fr (par défaut : locale système)",
    "cli_history_list_help": "Liste les scans récents de la base d'historique puis quitte",
    "cli_history_limit_help": "Nombre de scans récents affichés par --history-list (par défaut : 20)",
    "cli_history_diff_help": "Compare deux scans enregistrés par identifiant (ANCIEN NOUVEAU) puis quitte",
    "self_test_ok": "Auto-test OK : {count} détections contre le serveur local",
    "interrupted": "Interrompu",
    "no_targets_parsed_err": "Aucune cible analysée",
    "invalid_port_range": "plage de ports invalide : {spec!r}",
    "invalid_port": "port invalide : {port}",
    "invalid_mac": "adresse MAC invalide : {mac}",
    "wake_send_failed": (
        "Le magic packet Wake-on-LAN pour {mac} n'a pas pu être envoyé — "
        "détails dans le journal"
    ),
    "unknown_restriction_mode": "mode de restriction inconnu : {mode!r}",
    "denied_by_deny_list": "refusé par la liste de refus explicite ({net})",
    "not_private_range": "n'est pas une plage privée/réservée (mode='private')",
    "is_private_range": "est une plage privée/réservée (mode='public')",
    "scanned_summary": "{targets} cibles scannées, {findings} détections",
    # --- OSI model ---
    "osi_title": "stegolinopy - Modèle OSI",
    "osi_header": (
        "Modèle ISO/OSI en 7 couches — cliquez sur une couche pour voir quels protocoles et composants "
        "stegolinopy s'y trouvent."
    ),
    "osi_what_lives_here": "Ce qui s'y trouve",
    "osi_tip": (
        "Astuce : TCP se situe à la couche 4 (transport), IP/ICMP à la couche 3 (réseau), Ethernet/ARP/MAC à "
        "la couche 2 (liaison), câbles/radio à la couche 1."
    ),
    "osi_no_components": "(aucun composant stegolinopy mappé à cette couche)",
    "osi_table_title": "Modèle ISO/OSI -> mapping stegolinopy",
    # --- OSI layers (name + role) ---
    "osi.layer.7.name": "Application",
    "osi.layer.7.role": "Applications et protocoles réseau (HTTP, DNS, SSH, SNMP, contenu du handshake TLS)",
    "osi.layer.6.name": "Présentation",
    "osi.layer.6.role": (
        "Représentation des données : chiffrement, compression, syntaxe (enregistrements TLS, ASN.1/BER)"
    ),
    "osi.layer.5.name": "Session",
    "osi.layer.5.role": "Contrôle de session entre applications (reprise de session TLS, service de session NetBIOS)",
    "osi.layer.4.name": "Transport",
    "osi.layer.4.role": "Livraison de bout en bout : TCP (fiable, ordonné) et UDP (meilleur effort)",
    "osi.layer.3.name": "Réseau",
    "osi.layer.3.role": "Adressage et routage : IP, ICMP, sous-réseaux CIDR, NAT",
    "osi.layer.2.name": "Liaison de données",
    "osi.layer.2.role": "Livraison de trames sur un lien : Ethernet, adresses MAC, ARP, VLAN",
    "osi.layer.1.name": "Physique",
    "osi.layer.1.role": "Bits sur le fil : câbles, radio, hubs, niveaux de signal",
    # --- OSI layer map entries ---
    "osi.map.http.name": "HTTP / HTTPS",
    "osi.map.http.note": "Protocoles web : requête/réponse sur TCP (443/80)",
    "osi.map.dns.name": "DNS",
    "osi.map.dns.note": "Résolution de noms : requêtes/réponses ; typiquement UDP/TCP port 53",
    "osi.map.ssh.name": "SSH",
    "osi.map.ssh.note": "Protocole de terminal distant ; son KEXINIT négocie les algorithmes en couche 7",
    "osi.map.snmp.name": "SNMP",
    "osi.map.snmp.note": (
        "Protocole de gestion d'équipements réseau (UDP/161) ; interroge des objets MIB comme sysDescr"
    ),
    "osi.map.ntp.name": "NTP",
    "osi.map.ntp.note": "Synchronisation horaire (UDP/123)",
    "osi.map.smtpprobe.name": "SMTP",
    "osi.map.smtpprobe.note": "Protocole de transmission du courrier (TCP/25) : salutation + extensions EHLO",
    "osi.map.ftpprobe.name": "FTP",
    "osi.map.ftpprobe.note": "Protocole de contrôle de transfert de fichiers (TCP/21) : canal de commande",
    "osi.map.redisprobe.name": "Redis",
    "osi.map.redisprobe.note": "Protocole d'entreposage de données en mémoire (TCP/6379) : commandes RESP",
    "osi.map.mqttprobe.name": "MQTT",
    "osi.map.mqttprobe.note": "Messagerie IoT publication/souscription (TCP/1883) : CONNECT/CONNACK",
    "osi.map.modbusprobe.name": "Modbus TCP",
    "osi.map.modbusprobe.note": "Protocole de terrain ICS/SCADA (TCP/502) : cadrage MBAP, codes de fonction",
    "osi.map.vncprobe.name": "VNC (RFB)",
    "osi.map.vncprobe.note": "Protocole de framebuffer distant (TCP/5900) : version + négociation de sécurité",
    "osi.map.ldapprobe.name": "LDAP",
    "osi.map.ldapprobe.note": "Protocole d'accès aux annuaires (TCP/389) : BindRequest/Response encodés en BER",
    "osi.map.tls.name": "TLS",
    "osi.map.tls.note": (
        "Protocole cryptographique pour HTTP/HTTPS ; handshake en couche 7, enregistrements en couches 6/4"
    ),
    "osi.map.modules.name": "Modules stegolinopy",
    "osi.map.modules.note": "chaque module de scan intégré parle un protocole applicatif",
    "osi.map.tls_records.name": "Enregistrements TLS (chiffrement)",
    "osi.map.tls_records.note": "Les suites cryptographiques chiffrent/authentifient les données applicatives",
    "osi.map.asn1.name": "ASN.1 / BER (SNMP)",
    "osi.map.asn1.note": "L'encodage réseau des OID/valeurs SNMP est un format de présentation ASN.1",
    "osi.map.cert.name": "Certificats X.509",
    "osi.map.cert.note": "Clés publiques/signatures encodées en DER des serveurs TLS",
    "osi.map.tls_session.name": "Reprise de session TLS",
    "osi.map.tls_session.note": "Les IDs/tickets de session permettent de reprendre sans handshake complet",
    "osi.map.netbios.name": "Service de session NetBIOS",
    "osi.map.netbios.note": "Service de session basé sur les noms Windows (TCP/139)",
    "osi.map.tcp.name": "TCP",
    "osi.map.tcp.note": "Flux d'octets fiable et ordonné : numéros de séquence, ACK, fenêtrage, retransmission",
    "osi.map.udp.name": "UDP",
    "osi.map.udp.note": "Datagrammes sans connexion : DNS, SNMP, NTP et QUIC s'appuient dessus",
    "osi.map.portscan.name": "module portscan",
    "osi.map.portscan.note": "Ouvre des connexions TCP (SYN/SYN-ACK/ACK/RST) pour tester l'état des ports",
    "osi.map.services.name": "Catalogue de services",
    "osi.map.services.note": "Le mapping port -> service (services.py) décrit les points finaux L4",
    "osi.map.ip.name": "IP (IPv4/IPv6)",
    "osi.map.ip.note": "Adressage et routage ; les paquets sautent d'un réseau à l'autre",
    "osi.map.icmp.name": "ICMP",
    "osi.map.icmp.note": "Diagnostics : echo request/reply (ping), TTL dépassé, destination inaccessible",
    "osi.map.cidr.name": "CIDR / sous-réseaux",
    "osi.map.cidr.note": "Des préfixes réseau comme 192.168.0.0/24 définissent des groupes routables",
    "osi.map.icmpmod.name": "module icmp",
    "osi.map.icmpmod.note": "Des sockets ICMP echo bruts mesurent l'accessibilité et le RTT",
    "osi.map.policy.name": "Politique de restriction",
    "osi.map.policy.note": "Le filtrage privé/public opère sur les adresses L3",
    "osi.map.ethernet.name": "Ethernet",
    "osi.map.ethernet.note": "Livraison de trames sur un lien local ; adresses MAC, MTU, tags VLAN",
    "osi.map.arp.name": "ARP",
    "osi.map.arp.note": "Résout les adresses IP en adresses MAC sur le lien local",
    "osi.map.arpscan.name": "module arpscan",
    "osi.map.arpscan.note": "Lit le cache ARP du système pour mapper IP -> MAC (avec recherche OUI du fabricant)",
    "osi.map.mac.name": "Adresses MAC",
    "osi.map.mac.note": "Adresses matérielles gravées ; le préfixe OUI identifie le fabricant",
    "osi.map.wol.name": "Wake-on-LAN",
    "osi.map.wol.note": "Magic packet : sync 6×0xFF + MAC×16, diffusion pour réveiller une carte réseau (UDP/9)",
    "osi.map.phy.name": "Câbles / radio / hubs",
    "osi.map.phy.note": "Le support physique : bits, niveaux de signal, voyants de lien",
    # --- module help ---
    "help.portscan": (
        "Quels ports TCP sont ouverts ? Cartographie la surface d'attaque d'un hôte ; les ports fermés sont "
        "tout aussi informatifs que les ouverts (l'hôte est actif)."
    ),
    "help.banner": (
        "Quel service/version a répondu sur un port ouvert ? Identifie le logiciel derrière un port (ex. « "
        "SSH-2.0-OpenSSH ») en vue du fingerprinting."
    ),
    "help.httpprobe": (
        "Que répond le serveur web ? Le statut HTTP, l'en-tête serveur et les redirections révèlent la pile "
        "et les mauvaises configurations. Les en-têtes de sécurité (HSTS, CSP, X-Content-Type-Options, "
        "X-Frame-Options, Referrer-Policy) sont évalués comme des détections."
    ),
    "help.tlsprobe": (
        "TLS est-il correctement configuré ? La chaîne de certificats, l'émetteur, l'expiration, la "
        "robustesse de la clé et les vérifications de nom d'hôte révèlent les problèmes de confiance et de "
        "solidité."
    ),
    "help.icmp": (
        "L'hôte est-il joignable du tout ? Le temps aller-retour de l'écho mesure la latence et la perte de "
        "paquets indépendamment de tout service TCP."
    ),
    "help.snmp": (
        "Quel matériel se cache derrière cette IP ? Interroge le SNMP MIB-2 (sysDescr, sysName, sysObjectID) "
        "sur routeurs/switchs/points d'accès/imprimantes pour identifier l'équipement."
    ),
    "help.arpscan": (
        "Quelle adresse MAC possède cette IP ? Lit le cache ARP du système pour mapper les IP du lien local "
        "aux adresses matérielles (avec recherche OUI du fabricant)."
    ),
    "help.cve": (
        "Le logiciel derrière un port ouvert est-il connu comme vulnérable ? Identifie le produit et la "
        "version à partir du nom du port et de la bannière du service (les services HTTP sur n'importe quel "
        "port sont détectés via leur en-tête Server), puis interroge la base CVE du NVD et rattache chaque "
        "résultat à la cible. Double-clic sur une détection CVE pour voir tous les détails et la raison du "
        "signalement."
    ),
    "help.rdns": (
        "Quels noms appartiennent à cette IP ? Interroge le DNS pour le registre pointer (PTR) derrière "
        "chaque IP cible, puis le registre d'adresses derrière le nom de résultat, mappant les IP vers les "
        "noms dans les deux sens. Nécessite un résolveur DNS joignable ; ne touche jamais aux cibles."
    ),
    "help.osfingerprint": (
        "Quel système d'exploitation la cible utilise-t-elle ? L'estime à partir du TTL IP et des bannières "
        "des ports bien connus (SSH/FTP/SMTP/POP3/IMAP/Telnet/HTTP) et devine la famille d'OS avec un niveau "
        "de confiance. Une heuristique, pas une garantie."
    ),
    "help.discovery": (
        "Quels services de découverte locale la cible propose-t-elle ? Sonde SSDP/UPnP (UDP/1900), mDNS "
        "(UDP/5353) et le service de noms NetBIOS (UDP/137) et rapporte ce qui répond. Le silence est normal "
        "sur les hôtes qui n'en exécutent aucun ; les sondes sans réponse ne bloquent jamais."
    ),
    "help.sshprobe": (
        "Un serveur SSH écoute-t-il, et quels algorithmes propose-t-il ? Envoie une identité client, capture "
        "la bannière serveur et décode le KEXINIT : échange de clés, chiffrement, MAC et algorithmes de "
        "compression proposés — le point de départ de la négociation."
    ),
    "help.ntpprobe": (
        "Cet hôte est-il un serveur NTP, et quelle est sa précision ? Envoie une requête client mode 3 à "
        "UDP/123 et rapporte le stratum, l'intervalle de sondage, la précision et l'horloge de référence."
    ),
    "help.quicprobe": (
        "L'hôte parle-t-il QUIC/HTTP-3 ? Envoie une sonde Initial à en-tête long à UDP/443 et décode toute "
        "réponse Version Negotiation ou Initial. Les vrais serveurs QUIC abandonnent souvent une sonde qui ne "
        "complète jamais de handshake ; le silence est normal."
    ),
    "help.wsprobe": (
        "Ce serveur HTTP accepte-t-il les mises à niveau WebSocket ? Envoie une requête de mise à niveau RFC "
        "6455 et rapporte la réponse du serveur (101 Switching Protocols ou un statut d'erreur)."
    ),
    "help.dnsprobe": (
        "Cet hôte est-il un résolveur DNS, et que répond-il ? Envoie une requête standard d'enregistrement A "
        "à UDP/53 et rapporte le RCODE, les réponses et le comportement de récursion — utile pour repérer les "
        "résolveurs ouverts et le filtrage DNS."
    ),
    "help.smtpprobe": (
        "Cet hôte est-il un serveur de messagerie SMTP ? Lit la salutation 220, envoie EHLO et rapporte les "
        "extensions annoncées (STARTTLS, AUTH, SIZE, ...) — en lecture seule par conception, aucun message "
        "n'est jamais mis en file."
    ),
    "help.ftpprobe": (
        "Cet hôte est-il un serveur FTP ? Lit la salutation 220, demande SYST pour le type de système, puis "
        "dit QUIT — prouve le canal de commande et identifie le logiciel serveur sans connexion ni transfert "
        "de fichiers."
    ),
    "help.redisprobe": (
        "Cet hôte est-il un entrepôt de données Redis ? Envoie PING (attend +PONG), puis INFO server, et "
        "décode version, mode, uptime et nombre de clients — en lecture seule, aucune clé n'est écrite."
    ),
    "help.mqttprobe": (
        "Cet hôte est-il un courtier MQTT ? Envoie un CONNECT à session propre (MQTT 3.1.1) et décode le code "
        "de retour CONNACK — accepté, identifiants incorrects, non autorisé. Ne publie et ne souscrit à rien."
    ),
    "help.modbusprobe": (
        "Cet hôte est-il un serveur Modbus TCP (bus de terrain ICS/SCADA) ? Envoie une requête Read Exception "
        "Status (fonction 0x07) dans une trame MBAP et rapporte l'octet d'état ou le code d'exception — en "
        "lecture seule, n'écrit rien."
    ),
    "help.vncprobe": (
        "Cet hôte est-il un serveur VNC ? Lit la salutation de version RFB, la renvoie et répertorie les "
        "types de sécurité proposés (None, VNC Auth, ARD, ...) — ne s'authentifie jamais."
    ),
    "help.ldapprobe": (
        "Cet hôte est-il un serveur d'annuaire LDAP ? Envoie un BindRequest anonyme (version 3, nom vide) et "
        "décode le code de résultat — succès, identifiants invalides, accès insuffisant. Ne lit rien."
    ),
    "help.mascot_cycle": (
        "Qui galope pendant ton scan ? Fait défiler les personnalités de la "
        "mascotte : le stégosaure classique (trot régulier), le fringant "
        "tyrannosaure (fougue rapide, RAWRR !) ou le somnolent diplodocus "
        "(lent, long de cou, z Z z). Chaque personnalité apporte son propre "
        "sprite, son tempo et son humeur ; le choix vaut pour cette session."
    ),
    "help.wol": (
        "Cet hôte peut-il être réveillé ? Envoie le magic packet Wake-on-LAN "
        "(6×0xFF + MAC×16, trois fois) à l'adresse de diffusion. Cible : une adresse "
        "MAC (3c:22:fb:00:11:22) — tout le reste est ignoré. Réveiller une machine "
        "est un opt-in explicite (CLI : --wake), jamais partie d'un scan normal. "
        "Fire-and-forget — aucune réponse attendue."
    ),
    "help.custom": "module personnalisé (pas d'explication intégrée)",
    # --- control tooltips ---
    "help.start_scan": "Lance le scan (Cmd/Ctrl+Entrée)",
    "help.stop": "Annule le scan en cours (Esc)",
    "help.theme": "Alterner entre la palette claire et sombre",
    "help.self_test": "Scanne de bout en bout un serveur de bouclage local intégré",
    "help.run_tests": "Lance la suite de tests pytest et diffuse sa sortie dans une fenêtre dédiée",
    "help.osi_model": "Fenêtre pédagogique ISO/OSI 7 couches",
    "help.export_json": "Exporte toutes les détections vers un fichier JSON",
    "help.export_pcap": "Exporte les octets capturés vers un fichier .pcap (ouvrable dans Wireshark)",
    "help.export_csv": "Exporte toutes les détections comme tableau CSV (prêt pour tableur)",
    "help.export_html": "Exporte toutes les détections comme page HTML autonome",
    "help.import_json": "Réinjecte dans les tableaux les détections d'un rapport JSON sauvegardé",
    "help.import_pcap": "Réinjecte dans les tableaux les conversations d'une capture libpcap classique",
    "help.history_compare": "Compare les deux scans sélectionnés : détections nouvelles vs. résolues",
    "help.history_delete": "Supprime le scan sélectionné de l'historique",
    "help.history_refresh": "Recharge la liste des scans depuis la base de données",
    "preset_help_all": "Explique les quatre préréglages de ports",
    # --- finding summaries ---
    "summary.port_open": "le port {port} est ouvert ({service})",
    "summary.host_alive": "l'hôte est actif (RTT : {rtt:.2f} ms)",
    "summary.banner": "bannière : {text}",
    "summary.tls_cert": "certificat TLS de {subject} émis par {issuer}",
    "summary.cert_expired": "le certificat TLS de {subject} a expiré le {not_after}",
    "summary.cert_not_yet_valid": "le certificat TLS de {subject} n'est pas encore valide avant {not_before}",
    "summary.cert_self_signed": "le certificat TLS de {subject} est auto-signé",
    "summary.cert_hostname_mismatch": "le certificat TLS de {subject} ne couvre pas {host}",
    "summary.cert_weak_signature": (
        "le certificat TLS de {subject} utilise un algorithme de signature faible {algorithm}"
    ),
    "summary.cert_weak_key": "le certificat TLS de {subject} utilise une clé RSA faible de {bits} bits",
    "summary.cert_expiring_soon": "le certificat TLS de {subject} expire le {not_after} (dans {days} jours)",
    "summary.header_hsts_missing": "la réponse HTTP n'a pas de Strict-Transport-Security (HSTS)",
    "summary.header_hsts_weak": "le max-age HSTS n'est que de {max_age} s (recommandé : au moins 31536000)",
    "summary.header_csp_missing": "la réponse HTTP n'a pas de Content-Security-Policy",
    "summary.header_xcto_missing": "la réponse HTTP n'a pas de X-Content-Type-Options: nosniff",
    "summary.header_xfo_missing": (
        "la réponse HTTP n'a pas de protection contre le clickjacking (XFO / CSP frame-ancestors)"
    ),
    "summary.header_referrer_missing": "la réponse HTTP n'a pas de Referrer-Policy",
    "summary.mac": "MAC {mac}",
    "summary.mac_vendor": "MAC {mac} ({vendor})",
    "summary.snmp_device": "équipement : {device}",
    "summary.snmp_name": "nom : {name}",
    "summary.snmp_uptime": "uptime : {uptime:.1f} s",
    "summary.snmp_services": "services : {services}",
    "summary.rdns_hostname": "nom d'hôte : {hostname}",
    "summary.rdns_addresses": "adresses : {addresses}",
    "summary.os_guess": "famille d'OS : {family} (confiance : {confidence}) ; {evidence}",
    "summary.os_ttl_evidence": "le TTL observé {observed} implique un TTL initial {initial} ({family})",
    "summary.os_banner_evidence": "bannière du port {port} : {banner}",
    "summary.discovery_ssdp": "équipement SSDP/UPnP : {server} (ST : {st})",
    "summary.discovery_mdns": "nom(s) mDNS : {names}",
    "summary.discovery_netbios": "NetBIOS : {count} nom(s) : {names}",
    "summary.sshprobe_banner": "bannière SSH : {banner}",
    "summary.sshprobe_kex": "premier algorithme KEXINIT : {kex}",
    "summary.ntp_server": "serveur NTP : stratum {stratum}, mode {mode}, réf {ref}",
    "summary.quic_response": "paquet QUIC {ptype}, version {version}",
    "summary.wsprobe_status": "sonde WebSocket : {status}",
    "summary.dnsprobe_answer": "DNS {rcode} pour {query}",
    "summary.smtpprobe": "serveur SMTP : {extensions} extension(s) EHLO ; salutation : {greeting}",
    "summary.ftpprobe": "serveur FTP : système {syst} ; salutation : {greeting}",
    "summary.redis_server": "serveur Redis : version {version}, mode {mode}",
    "summary.mqtt_connack": "courtier MQTT : code CONNACK {code} ({meaning})",
    "summary.modbus_status": "Modbus TCP : unité {unit}, état d'exception 0x{status:02x}",
    "summary.modbus_exception": "Modbus TCP : l'unité {unit} a répondu au code d'exception 0x{code:02x}",
    "summary.vnc_version": "serveur VNC : RFB {version}, {types} type(s) de sécurité",
    "summary.ldapprobe": "bind LDAP : code de résultat {code} ({name})",
    "summary.wol": "Magic packet Wake-on-LAN envoyé à {mac} via {addr}",
    "summary.cve": "{id} [{severity}, CVSS {score}] : {description}",
    "summary.cve_query": "Recherche NVD pour {product} {version} : {count} CVE correspondante(s)",
    "summary.cve_no_product": "aucun mapping produit connu pour le service « {service} » ; recherche CVE ignorée",
    "summary.cve_lookup_failed": "la recherche NVD a échoué : {error}",
    "summary.pcap": "conversation {proto} : {packets} paquets, {bytes} octets utiles",
    # --- CVE lookup module ---
    "cve.severity_unknown": "inconnu",
    # --- CVE detail messagebox ---
    "cve.dialog.title": "Détails CVE",
    "cve.dialog.no_data": "Aucune donnée CVE enregistrée pour cette détection",
    "cve.dialog.no_data_hint": (
        "La recherche CVE n'a renvoyé aucun enregistrement NVD pour ce service, seules les informations "
        "enregistrées par le scanner lui-même sont affichées ci-dessus."
    ),
    "cve.dialog.id": "ID CVE",
    "cve.dialog.severity": "Sévérité",
    "cve.dialog.score": "Score CVSS de base",
    "cve.dialog.published": "Publié",
    "cve.dialog.modified": "Dernière modification",
    "cve.dialog.status": "Statut NVD",
    "cve.dialog.source": "Source",
    "cve.dialog.description": "Description",
    "cve.dialog.target": "Cible",
    "cve.dialog.port": "Port / service",
    "cve.dialog.product": "Produit",
    "cve.dialog.version": "Version",
    "cve.dialog.cpe": "Chaîne de correspondance CPE",
    "cve.dialog.justification": "Pourquoi cette CVE est signalée",
    "cve.dialog.justification.text": (
        "stegolinopy s'est connecté à {target} port {port} ({service}) et a identifié {product} {version} à "
        "partir de la bannière du service. La base NVD a été interrogée pour le CPE {cpe} ; cette entrée "
        "correspond au produit interrogé. stegolinopy ne vérifie pas l'exploitabilité — confirmez la version "
        "avec les références NVD avant d'agir."
    ),
    "cve.dialog.justification.text.noversion": (
        "stegolinopy s'est connecté à {target} port {port} ({service}) et a identifié {product} à partir de "
        "la bannière du service. La base NVD a été interrogée pour ce produit ; cette entrée correspond. La "
        "version n'a pas pu être déterminée à partir de la bannière, donc toutes les versions de {product} "
        "sont signalées. Confirmez la version réelle avec les références NVD avant d'agir."
    ),
    # --- CVE dashboard ---
    "cve_source_col": "Source",
    "cve_source_live": "scan en cours",
    "cve_source_history": "historique des scans",
    "cve.no_hits": "Aucun CVE enregistré pour l'instant.",
    # --- flow animator ---
    "flow.title": "stegolinopy - flux de données de protocole",
    "flow.tcp_syn": "segment TCP : drapeau SYN, seq=0",
    "flow.tcp_synack": "segment TCP : SYN+ACK, seq=0, ack=1",
    "flow.tcp_ack": "segment TCP : ACK, seq=1, ack=1 ; connexion établie",
    "flow.tcp_fin": "connexion fermée ; état du port déterminé",
    "flow.icmp_req": "ICMP type 8, code 0 ; checksum, identifiant, séquence",
    "flow.icmp_reply": "ICMP type 0, code 0 ; checksum, identifiant, séquence",
    "flow.snmp_get": "requête SNMP GET : communauté « public », OID sysDescr (UDP/161)",
    "flow.snmp_resp": "réponse SNMP : varbind OID -> valeur (sysDescr, sysName, sysObjectID)",
    "flow.arp_req": "requête ARP sur le lien local : trame de diffusion demandant le propriétaire d'une IP",
    "flow.arp_reply": "réponse ARP : l'hôte répond avec son adresse MAC (l'OUI révèle le fabricant)",
    "flow.dns_ptr_query": "requête DNS : enregistrement PTR pour {host}",
    "flow.dns_ptr_answer": "réponse DNS : l'enregistrement pointer révèle le nom d'hôte",
    "flow.discovery_ssdp": "SSDP M-SEARCH : ST ssdp:all (UDP/1900)",
    "flow.discovery_ssdp_resp": "réponse SSDP : en-têtes SERVER, ST et USN",
    "flow.discovery_mdns": "requête mDNS PTR pour le nom inverse (UDP/5353)",
    "flow.discovery_mdns_resp": "réponse mDNS : enregistrement PTR avec le nom .local",
    "flow.discovery_nbns": "requête d'état de nœud NBNS : QTYPE 0x0021 (UDP/137)",
    "flow.discovery_nbns_resp": "réponse NBNS : table des noms enregistrés + adresse MAC",
    "flow.dns_query": "requête DNS : enregistrement A pour {host}",
    "flow.dns_answer": "réponse DNS : {host} résout vers une adresse IP",
    "flow.banner_read": "octets de bannière du service lus depuis le port ouvert",
    "flow.sshprobe_identity": "chaîne d'identification client SSH : SSH-2.0-stegolinopy_probe",
    "flow.sshprobe_banner": "bannière du serveur SSH : la version du logiciel du pair",
    "flow.sshprobe_kexinit": "SSH KEXINIT : échange de clés, chiffrement, MAC et compression proposés",
    "flow.ntp_request": "requête client NTP : mode 3, version 4, horodatage de transmission (UDP/123)",
    "flow.ntp_response": "réponse serveur NTP : stratum, poll, précision, horloge de référence, horodatages",
    "flow.quic_probe": "sonde QUIC Initial à en-tête long avec IDs de connexion aléatoires (UDP/443)",
    "flow.quic_response": "le serveur répond par Version Negotiation, Initial, ou reste silencieux",
    "flow.ws_upgrade": "requête HTTP GET avec Upgrade: websocket, Sec-WebSocket-Key, version 13",
    "flow.ws_response": "le serveur accepte (101 Switching Protocols) ou refuse (ex. 400/426)",
    "flow.dnsprobe_query": "requête DNS : enregistrement A pour le nom de sonde (UDP/53, récursion souhaitée)",
    "flow.dnsprobe_answer": "réponse DNS : RCODE, enregistrements de réponse et d'autorité",
    "flow.smtpprobe_greeting": "salutation SMTP : 220 service prêt (TCP/25)",
    "flow.smtpprobe_ehlo": "identité client EHLO : propose de démarrer TLS/authentification",
    "flow.smtpprobe_extensions": "réponse 250 : extensions annoncées (STARTTLS, AUTH, SIZE, ...)",
    "flow.ftpprobe_greeting": "salutation FTP : 220 service prêt (TCP/21)",
    "flow.ftpprobe_syst": "SYST : demande au serveur son type de système",
    "flow.ftpprobe_quit": "QUIT : 221 au revoir, le canal de commande se ferme",
    "flow.redisprobe_ping": "PING : l'entrepôt de données est-il actif ? (TCP/6379)",
    "flow.redisprobe_pong": "+PONG : réponse RESP simple-string",
    "flow.redisprobe_info": "INFO server : demande version, mode, uptime",
    "flow.redisprobe_info_response": "réponse bulk $<len> : champs serveur key:value",
    "flow.mqttprobe_connect": "CONNECT : nom de protocole MQTT, niveau 4, session propre (TCP/1883)",
    "flow.mqttprobe_connack": "CONNACK : drapeau session présente + code de retour",
    "flow.mqttprobe_disconnect": "DISCONNECT : le client raccroche poliment",
    "flow.modbusprobe_request": "trame MBAP : Read Exception Status, fonction 0x07 (TCP/502)",
    "flow.modbusprobe_response": "réponse MBAP : octet d'état d'exception ou code d'exception",
    "flow.vncprobe_greeting": "salutation de version RFB : « RFB 003.008 » (TCP/5900)",
    "flow.vncprobe_client_version": "le client renvoie la salutation de version du serveur",
    "flow.vncprobe_security_types": "liste des types de sécurité : None, VNC Auth, ARD, ...",
    "flow.ldapprobe_bind_request": "BindRequest BER : bind anonyme, LDAP version 3 (TCP/389)",
    "flow.ldapprobe_bind_response": "BindResponse : code de résultat, matchedDN, message de diagnostic",
    "flow.label.wol_magic": "Magic packet WOL",
    "flow.wol_magic": "Sync 6×0xFF + MAC×16 = 102 octets, diffusion ×3 vers 255.255.255.255:9",
    "flow.http_head": "requête HTTP/1.1 : HEAD / avec en-tête Host",
    "flow.http_200": "réponse HTTP : ligne de statut et en-têtes",
    "flow.tls_clienthello": "TLS : version client, suites cryptographiques, SNI",
    "flow.tls_serverhello": "TLS : version et suite cryptographique sélectionnées",
    "flow.tls_cert": "TLS : chaîne de certificats du serveur",
    "flow.tls_keyex_server": "TLS : paramètres de partage de clé",
    "flow.tls_keyex_client": "TLS : partage de clé client",
    "flow.tls_finished_client": "TLS : finished client ; handshake chiffré",
    "flow.tls_finished_server": "TLS : finished serveur ; canal sécurisé établi",
    "flow.app_data": "données applicatives chiffrées (ex. requête HTTP)",
    "flow.tcp_fin_close": "connexion fermée",
    "flow.lane_no_step": "voie [{lane}] (aucune étape en file)",
    # --- test runner ---
    "testrunner.title": "stegolinopy - lanceur de tests",
    "testrunner.done_ok": "pytest terminé : tous les tests ont réussi (exit 0).",
    "testrunner.done_fail": "pytest terminé avec le code de sortie {code}.",
    "testrunner.stopped": "Arrêté par l'utilisateur.",
    "testrunner.close": "Fermer",
    # --- pipeline animator ---
    "pipeline.title": "stegolinopy - pipeline d'analyse",
    "pipeline.targets_queued": "{count} cibles en file ; appuyez sur Lecture pour animer le pipeline",
    "pipeline.stage.targets": "Cibles",
    "pipeline.stage.engine": "Moteur",
    "pipeline.stage.modules": "Modules",
    "pipeline.stage.capture": "Capture",
    "pipeline.stage.parser": "Analyseur",
    "pipeline.stage.findings": "Détections",
    "pipeline.stage.gui": "GUI",
    "pipeline.tokens.targets": "{count} cibles : {hosts}",
    "pipeline.tokens.engine": "plan {count} détections sous concurrence bornée",
    "pipeline.tokens.modules": "modules : {mods}",
    "pipeline.tokens.capture": "{bytes} B capturés, {frames} enregistrements trame-segment",
    "pipeline.tokens.parser": "analyse : {kinds} -> arborescences de couches",
    "pipeline.tokens.findings": "{count} détections : sévérités {sev}",
    "pipeline.tokens.gui": "rendre les lignes, hexdump, arborescences de couches, cadrage des paquets",
    "pipeline.status": "{done}/{total} : {label}",
    "none": "(aucun)",
    # --- services catalog (descriptions/purposes) ---
    "svc.ftp-data": "FTP data : connexions de données de transfert de fichiers",
    "svc.ftp": "FTP contrôle : canal de commande/contrôle de transfert de fichiers",
    "svc.ssh": "Secure Shell : terminal distant et tunnelisation",
    "svc.telnet": "Telnet : connexion distant en clair (non sécurisé)",
    "svc.smtp": "SMTP : remise/routage du courrier entre serveurs",
    "svc.domain": "DNS : résolution de noms de domaine (requêtes/réponses)",
    "svc.dhcp-server": "Serveur DHCP : configuration dynamique des hôtes (serveur)",
    "svc.dhcp-client": "Client DHCP : configuration dynamique des hôtes (client)",
    "svc.tftp": "TFTP : transfert de fichier trivial (pas d'authentification)",
    "svc.pop3": "POP3 : récupération de boîte aux lettres (clair)",
    "svc.rpcbind": "SunRPC : portmapper d'appel de procédure distante",
    "svc.ntp": "NTP : synchronisation horaire",
    "svc.msrpc": "RPC Microsoft : mapper de points finaux RPC Windows",
    "svc.netbios-ns": "Service de noms NetBIOS : résolution de noms Windows",
    "svc.netbios-dgm": "Datagramme NetBIOS : datagrammes NetBIOS Windows",
    "svc.netbios-ssn": "Session NetBIOS : service de session NetBIOS Windows",
    "svc.imap": "IMAP : accès aux boîtes aux lettres (reste sur le serveur)",
    "svc.snmp": "SNMP : supervision/gestion d'équipements réseau",
    "svc.snmptrap": "Trap SNMP : notifications SNMP asynchrones",
    "svc.ldap": "LDAP : services d'annuaire (Active Directory)",
    "svc.https": "HTTPS / TLS : trafic web chiffré",
    "svc.microsoft-ds": "SMB : partage de fichiers/imprimantes Windows",
    "svc.submissions": "SMTPS : soumission de courrier sur TLS",
    "svc.modbus": "Modbus TCP : passerelle de bus de terrain ICS/SCADA",
    "svc.syslog": "syslog : transfert de journaux système (UDP)",
    "svc.submission": "Soumission SMTP : soumission de messages (RFC 8314)",
    "svc.ldaps": "LDAPS : LDAP sur TLS",
    "svc.rsync": "rsync : synchronisation de fichiers",
    "svc.ftps": "FTPS : FTP sur TLS",
    "svc.imaps": "IMAPS : IMAP sur TLS",
    "svc.pop3s": "POP3S : POP3 sur TLS",
    "svc.socks": "Proxy SOCKS : tunnelisation proxy générique",
    "svc.ms-sql-s": "Microsoft SQL Server : écouteur de base de données",
    "svc.oracle": "Oracle TNS : écouteur de base de données",
    "svc.pptp": "PPTP : tunnelisation VPN",
    "svc.mqtt": "MQTT : courtier IoT publication/souscription",
    "svc.nfs": "NFS : système de fichiers réseau",
    "svc.zookeeper": "Apache ZooKeeper : coordination distribuée",
    "svc.docker": "API Docker : API du démon Docker sans authentification",
    "svc.docker-tls": "API Docker TLS : API du démon Docker sur TLS",
    "svc.grafana": "Grafana : tableaux de bord de métriques (par défaut en développement)",
    "svc.mysql": "MySQL : écouteur de base de données",
    "svc.ms-wbt-server": "RDP : protocole de bureau à distance",
    "svc.postgresql": "PostgreSQL : écouteur de base de données",
    "svc.amqp": "RabbitMQ : courtier de messages (AMQP)",
    "svc.vnc": "VNC : bureau à distance graphique",
    "svc.redis": "Redis : entrepôt de données en mémoire",
    "svc.weblogic": "Oracle WebLogic : console de serveur d'applications",
    "svc.http": "HTTP (non chiffré)",
    "svc.http-alt": "HTTP (alternative) : proxy HTTP/serveur de dev courant",
    "svc.https-alt": "HTTPS (alternative) : port web TLS courant",
    "svc.kafka": "Apache Kafka : courtier de streaming d'événements",
    "svc.elasticsearch": "Elasticsearch : API REST de moteur de recherche",
    "svc.elasticsearch-transport": "Transport Elasticsearch : transport inter-nœuds du cluster",
    "svc.memcached": "Memcached : cache en mémoire",
    "svc.mongodb": "MongoDB : base de données documental",
    "svc.ollama": "Ollama : serveur d'API LLM local",
    "svc.db2": "IBM DB2 : écouteur de base de données",
    "svc.unknown": "inconnu",
    # --- data explorer stats pane ---
    "osi_help_layer": "Couche {number} : {name} — {role}",
    "osi_window_findings_section": "Dernier scan — détections à cette couche :",
    "osi_window_finding_line": "  • [{severity}] {module} -> {target} : {summary}",
    "sorted_by": "Trié par {column} ({direction})",
    "sort_forward": "croissant",
    "sort_reverse": "décroissant",
    "export_findings": "Exporter les détections",
    "self_test_failed": "L'auto-test a échoué : {exc}",
    "error_prefix": "Erreur : {message}",
    "no_port_target": "pas de port (cible ICMP/nom d'hôte seul)",
    "unmapped_module": "non mappé (module personnalisé)",
    "module_target": "module : {module}   cible : {target}",
    "flow_target": "{host}:{port}",
    "stego_findings": "{count} détections",
    "stego_scanning": "  (scan en cours...)",
    "stego_intro": "Je suis un puissant stégosaure,\nau cas où vous ne m'auriez\npas reconnu au premier regard.",
    "personality.stego": "Stégosaure",
    "personality.trex": "Tyrannosaure",
    "personality.diplodocus": "Diplodocus",
    "trex_intro": (
        "RAWRR ! Je suis le tyrannosaure,\n"
        "petits bras, grandes enjambées —\n"
        "aucun hôte de ce réseau ne m'échappe."
    ),
    "diplodocus_intro": (
        "z Z z ... je suis le diplodocus,\n"
        "lent et ancien, long de cou —\n"
        "chaque scan mérite une sieste."
    ),
    "capture_bytes": "{size} B",
    "window_title": "stegolinopy - scanner réseau",
    "tagline": "Analyse réseau sans dépendance, à l'âme pixelisée",
    "language_label": "Langue :",
    "stats.module": "Module :",
    "stats.target": "Cible :",
    "stats.severity": "Sévérité :",
    "stats.summary": "Résumé :",
    "stats.capture": "Capture :",
    "stats.frames": "Trames :",
    "stats.bytes": "{size} octets",
    "stats.bytes_none": "(aucun)",
    "stats.frame_records": "{count} enregistrement(s) de segment",
    "stats.c2s": "Client -> Serveur : {size} B",
    "stats.s2c": "Serveur -> Client : {size} B",
    "stats.data_fields": "Champs de données :",
    "finding_combo_none": "(aucune détection)",
    "empty_table_placeholder": "aucune détection pour l'instant — lancez un scan ou cliquez sur la case d'un module",
    # --- findings filter bar ---
    "filter_label": "Filtre",
    "filter_placeholder": "saisissez pour filtrer les détections…",
    "filter_severity_all": "toutes les sévérités",
    "filter_no_matches": "aucune détection ne correspond au filtre actuel",
    "findings_shown_of_total": "{shown} détections sur {total}",
    "help.filter_findings": (
        "Filtre en direct des deux tableaux sur toutes les cellules ; le menu déroulant restreint à une "
        "sévérité."
    ),
    # --- input-field help tooltips (hover over the entry widgets) ---
    "help.range_input": (
        "Plage cible : une IP unique (10.0.0.1), une plage début-fin (10.0.0.1-10.0.0.50) "
        "ou un réseau CIDR (10.0.0.0/24). IPv4 et IPv6 ; les noms d'hôte ne sont pas "
        "acceptés ; une plage couvre au plus 65 536 adresses."
    ),
    "help.ports_input": (
        "Ports à analyser : ports uniques et plages incluses, séparés par des virgules "
        "(p. ex. 22,80,443,1-1024). Vide = chaque module utilise ses ports par défaut."
    ),
    "help.timeout_input": "Délai d'attente par sonde, en secondes (0,1-60).",
    "help.concurrency_input": "Nombre de sondes parallèles (1-4096). Plus élevé = plus rapide mais plus bruyant.",
    "help.language": "Langue de l'interface ; les libellés et messages se réaffichent immédiatement.",
    "help.flow_host": (
        "La cible affichée dans l'animation : une IP, un réseau CIDR ou un nom d'hôte "
        "(affichage uniquement - rien n'est analysé)."
    ),
    "help.flow_port": "Le port affiché dans l'animation (0-65535). Vide = aucun port.",
    "help.flow_module": "Choisissez le module de protocole à animer.",
    "help.finding_selector": "Choisissez une détection à examiner : hexdump, arbres de couches et JSON brut.",
    # --- input validation errors ---
    "invalid_timeout": "Le délai d'attente doit être un nombre compris entre {lo} et {hi} secondes.",
    "invalid_concurrency": "La concurrence doit être un entier compris entre {lo} et {hi}.",
    "flow_port_invalid": "Le port doit être compris entre 0 et 65535 - l'animation n'affichera aucun port.",
    # --- findings-row context menu ---
    "ctx_analyze": "Analyser la détection",
    "ctx_copy_summary": "Copier le résumé",
    "ctx_copy_target": "Copier la cible (hôte:port)",
    "ctx_filter_severity": "Filtrer par cette sévérité",
    "ctx_filter_module": "Filtrer par ce module",
    "ctx_filter_host": "Filtrer par cet hôte",
    "copied_to_clipboard": "Copié dans le presse-papiers",
    # --- findings-row header / misc ---
    "finding_row_header": "[{severity}] {module} -> {target}",
    "osi_model_prefix": "Modèle OSI :",
    "app_title": "stegolinopy",
    # --- flow animator step labels ---
    "flow.label.dns_query": "Requête A",
    "flow.label.dns_answer": "Réponse",
    "flow.label.dns_ptr_query": "Requête PTR",
    "flow.label.ssdp_search": "M-SEARCH",
    "flow.label.ssdp_response": "200 OK",
    "flow.label.mdns_query": "Requête PTR",
    "flow.label.mdns_response": "Réponse PTR",
    "flow.label.nbns_query": "NBSTAT",
    "flow.label.nbns_response": "table des noms",
    "flow.label.arp_who_has": "Qui a {ip} ?",
    "flow.label.arp_is_at": "Est à {mac}",
    "flow.label.snmp_get": "GET (v2c)",
    "flow.label.snmp_getresponse": "GETRESPONSE",
    "flow.label.icmp_echo_request": "Echo Request",
    "flow.label.icmp_echo_reply": "Echo Reply",
    "flow.label.http_head": "HEAD /",
    "flow.label.http_200": "200 OK",
    "flow.label.tls_clienthello": "ClientHello",
    "flow.label.tls_serverhello": "ServerHello",
    "flow.label.tls_certificate": "Certificate",
    "flow.label.tls_serverkeyexchange": "ServerKeyExchange",
    "flow.label.tls_clientkeyexchange": "ClientKeyExchange",
    "flow.label.tls_finished": "Finished",
    "flow.label.app_data": "Données app",
    "flow.label.tcp_syn": "SYN",
    "flow.label.tcp_synack": "SYN-ACK",
    "flow.label.tcp_ack": "ACK",
    "flow.label.tcp_fin": "FIN",
    "flow.label.tcp_fin_rst": "FIN/RST",
    "flow.label.banner": "Bannière",
    "flow.label.ssh_identity": "Identité client",
    "flow.label.ssh_kexinit": "KEXINIT",
    "flow.label.ntp_request": "Requête NTP",
    "flow.label.ntp_response": "Réponse NTP",
    "flow.label.quic_probe": "Sonde Initial",
    "flow.label.quic_response": "Réponse QUIC",
    "flow.label.ws_upgrade_request": "Mise à niveau WS",
    "flow.label.ws_upgrade_response": "101 / erreur",
    "flow.label.smtp_greeting": "Salutation 220",
    "flow.label.ehlo_request": "EHLO",
    "flow.label.smtp_extensions": "Extensions 250",
    "flow.label.ftp_greeting": "Salutation 220",
    "flow.label.ftp_syst": "SYST",
    "flow.label.ftp_quit": "QUIT / 221",
    "flow.label.redis_ping": "PING",
    "flow.label.redis_pong": "+PONG",
    "flow.label.redis_info": "INFO server",
    "flow.label.redis_info_response": "$bulk info",
    "flow.label.mqtt_connect": "CONNECT",
    "flow.label.mqtt_connack": "CONNACK",
    "flow.label.mqtt_disconnect": "DISCONNECT",
    "flow.label.modbus_request": "Read Exception Status",
    "flow.label.modbus_response": "Réponse MBAP",
    "flow.label.vnc_greeting": "Salutation RFB",
    "flow.label.vnc_client_version": "version client",
    "flow.label.vnc_security_types": "types de sécurité",
    "flow.label.ldap_bind_request": "BindRequest",
    "flow.label.ldap_bind_response": "BindResponse",
    # --- flow directions (display labels; internals keep the raw form) ---
    "flow.dir.client_to_server": "client -> serveur",
    "flow.dir.server_to_client": "serveur -> client",
    "flow.dir.client_to_broadcast": "client -> diffusion",
    "flow.dir.host_to_client": "hôte -> client",
    # --- OSI window / help pane ---
    "osi_layer_line": "C{number} {name}",
    "preset_help_line": "{name} : {text}",
    "more_targets": "... ({count} au total)",
    # --- web app ---
    "invalid_request": "Requête invalide — {field} : {reason}",
    "not_found": "Introuvable",
    "web_static_missing": (
        "L'interface web compilée est manquante (recherchée dans {static_dir}). "
        "Compilez-la avec : cd web && npm install && npm run build"
    ),
    "web_too_many_scans": "Trop de scans sont en cours (maximum {max}).",
    "web_unknown_module": "Module inconnu : {name}.",
    "web_ws_reconnecting": "Connexion perdue — reconnexion…",
    "web_scan_cancelled": "Scan annulé",
    "web_proceed": "Continuer",
    "web_cancel": "Annuler",
    "web_hexdump": "Hexdump",
    "web_close": "Fermer",
    "web_theme_light": "Thème clair",
    "web_theme_dark": "Thème sombre",
    "web_import_too_large": "Le fichier dépasse la limite de {limit_mb} MiB",
    "web_import_invalid": "Impossible d'importer le fichier.",
    "web_devices_networks": "Réseaux (CIDR)",
    "web_devices_discover": "Détecter",
    "web_device_missing": "Découverte de périphériques inconnue",
    "web_flow_module": "Module de protocole",
    "web_flow_host": "Hôte cible",
    "web_flow_show": "Afficher le flux",
    "web_flow_endpoint_broadcast": "Diffusion",
    "web_pipeline_needs_job": "Lancez d'abord un scan pour voir les étapes du pipeline.",
    "web_auth_title": "Authentification requise",
    "web_auth_prompt": "Ce serveur est protégé par mot de passe. Saisissez le mot de passe pour continuer.",
    "web_auth_password": "Mot de passe",  # nosec  # a UI label, not a credential
    "web_auth_submit": "Se connecter",
    "web_auth_invalid": "Mot de passe incorrect.",
    "web_auth_required": "Authentification requise.",
    "web_auth_throttled": "Trop de connexions échouées. Réessayez dans {seconds} secondes.",
    "web_auth_not_configured": "Aucun mot de passe n'est configuré sur ce serveur.",
    "web_auth_logout": "Se déconnecter",
    "web_auth_checking": "Vérification de la connexion…",
    "web_scan_failed": "Le scan a rencontré une erreur interne — le journal du serveur contient les détails.",
    "web_devices_failed": (
        "La découverte de périphériques a rencontré une erreur interne — "
        "le journal du serveur contient les détails."
    ),
    "web_selftest_failed": "L'auto-test a rencontré une erreur interne — le journal du serveur contient les détails.",
}

register_language("fr", TABLE)
