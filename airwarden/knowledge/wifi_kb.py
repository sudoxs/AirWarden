"""Built-in Wi-Fi security knowledge base — structured technique library.

Derived from common wireless security assessment methodologies. Each node
represents a technique, workflow step, or analysis method that the AI can
reference and recommend during investigations.
"""

from __future__ import annotations

from airwarden.knowledge.models import CommandTemplate, KnowledgeNode


def build_knowledge_base() -> list[KnowledgeNode]:
    return [
        # === RECONNAISSANCE ===
        KnowledgeNode(
            node_id="passive_recon",
            title="Passive Wireless Reconnaissance",
            category="reconnaissance",
            description=(
                "Monitor the wireless environment without transmitting. Capture beacons, "
                "probe requests/responses, and data frames to inventory access points, "
                "identify clients, and determine security configurations."
            ),
            objective="Build a complete picture of the wireless environment",
            required_tools=["airwarden", "airodump-ng", "iw"],
            command_templates=[
                CommandTemplate("airwarden", "airwarden survey --csv {csv_file} --iw {iw_file}",
                                ["csv_file", "iw_file"], "Survey from scan files"),
                CommandTemplate("airwarden", "airwarden live --interface {interface} --hop",
                                ["interface"], "Live passive monitoring", requires_root=True,
                                requires_monitor_mode=True),
                CommandTemplate("airodump-ng", "airodump-ng {interface} -w {output} --band abg --manufacturer --wps",
                                ["interface", "output"], "Full-band AP/client inventory",
                                requires_root=True, requires_monitor_mode=True),
                CommandTemplate("iw", "iw dev {interface} scan", ["interface"],
                                "Detailed BSS scan with RSN/WPS/PMF info", requires_root=True),
            ],
            expected_output="AP inventory with BSSID, SSID, channel, encryption, WPS, PMF, clients",
            success_conditions=["At least one AP discovered", "Security configurations identified"],
            failure_conditions=["No APs found (check interface/channel)", "Interface not in monitor mode"],
            evidence_requirements=["AP list with encryption details", "Client associations"],
            next_steps=["traffic_capture", "open_network", "wpa_handshake", "enterprise_assessment"],
            related_nodes=["monitor_mode", "channel_selection", "traffic_capture"],
            risk_level="passive",
            tags=["passive", "reconnaissance", "inventory", "scanning"],
        ),
        KnowledgeNode(
            node_id="monitor_mode",
            title="Monitor Mode Configuration",
            category="reconnaissance",
            description=(
                "Enable monitor mode on a wireless interface to capture all frames "
                "on the channel, not just those addressed to the interface's MAC."
            ),
            objective="Prepare wireless interface for passive monitoring",
            required_tools=["airmon-ng", "iw", "ip"],
            command_templates=[
                CommandTemplate("airmon-ng", "airmon-ng start {interface}", ["interface"],
                                "Enable monitor mode", requires_root=True),
                CommandTemplate("iw", "iw dev {interface} set type monitor", ["interface"],
                                "Set monitor mode via iw", requires_root=True),
                CommandTemplate("ip", "ip link set {interface} up", ["interface"],
                                "Bring interface up", requires_root=True),
            ],
            expected_output="Interface in monitor mode (e.g. wlan0mon)",
            success_conditions=["iwconfig shows Mode:Monitor", "Interface is up"],
            failure_conditions=["Driver does not support monitor mode", "Interface busy"],
            next_steps=["passive_recon", "channel_selection"],
            related_nodes=["passive_recon", "channel_selection"],
            risk_level="passive",
            tags=["setup", "interface", "monitor"],
        ),
        KnowledgeNode(
            node_id="channel_selection",
            title="Channel Selection and Hopping",
            category="reconnaissance",
            description=(
                "Lock to a specific channel for targeted monitoring, or sweep channels "
                "to survey the full band. Channel hopping trades time-on-channel for "
                "broader coverage."
            ),
            objective="Optimize channel selection for the investigation target",
            required_tools=["iw", "airwarden"],
            command_templates=[
                CommandTemplate("iw", "iw dev {interface} set channel {channel}", ["interface", "channel"],
                                "Lock to specific channel", requires_root=True),
                CommandTemplate("airwarden", "airwarden live --interface {interface} --channel {channel}",
                                ["interface", "channel"], "Monitor specific channel",
                                requires_root=True, requires_monitor_mode=True),
            ],
            success_conditions=["Capturing frames on the target channel"],
            next_steps=["traffic_capture", "wpa_handshake"],
            related_nodes=["monitor_mode", "passive_recon"],
            risk_level="passive",
            tags=["channel", "monitoring", "passive"],
        ),

        # === TRAFFIC CAPTURE ===
        KnowledgeNode(
            node_id="traffic_capture",
            title="Traffic Capture and Analysis",
            category="capture",
            description=(
                "Capture wireless frames to a pcap file for offline analysis. "
                "On open networks, cleartext HTTP traffic may expose credentials, "
                "cookies, and sensitive data."
            ),
            objective="Collect evidence from wireless traffic",
            required_tools=["airodump-ng", "tcpdump", "airwarden", "wireshark"],
            command_templates=[
                CommandTemplate("airodump-ng", "airodump-ng {interface} -c {channel} --bssid {bssid} -w {output}",
                                ["interface", "channel", "bssid", "output"],
                                "Capture traffic for specific AP", requires_root=True,
                                requires_monitor_mode=True),
                CommandTemplate("airwarden", "airwarden analyze {pcap} --output-prefix {prefix}",
                                ["pcap", "prefix"], "Analyze captured traffic"),
            ],
            expected_output="PCAP file with captured frames; analysis report",
            success_conditions=["PCAP contains data frames", "Evidence extracted"],
            evidence_requirements=["PCAP file", "Frame count", "Duration"],
            next_steps=["pcap_analysis", "open_network"],
            related_nodes=["passive_recon", "open_network", "pcap_analysis"],
            risk_level="passive",
            tags=["capture", "pcap", "traffic", "passive"],
        ),

        # === OPEN NETWORKS ===
        KnowledgeNode(
            node_id="open_network",
            title="Open Network Assessment",
            category="open_network",
            description=(
                "Open (unencrypted) networks expose all client traffic. Passive capture "
                "reveals HTTP credentials, cookies, and session tokens without any "
                "active attack. OWE (Enhanced Open) encrypts but does not authenticate."
            ),
            objective="Assess exposure from open/OWE wireless networks",
            required_tools=["airwarden", "wireshark", "tshark"],
            command_templates=[
                CommandTemplate("airwarden", "airwarden analyze {pcap}",
                                ["pcap"], "Analyze open network exposure"),
                CommandTemplate("tshark", "tshark -r {pcap} -Y 'http.request.method == \"POST\"' -T fields -e http.host -e http.request.uri",
                                ["pcap"], "Find HTTP POST requests in capture"),
            ],
            expected_output="List of cleartext exposures: credentials, cookies, sessions",
            success_conditions=["HTTP traffic captured", "Exposures classified"],
            evidence_requirements=["PCAP from open network", "HTTP frames present"],
            related_nodes=["traffic_capture", "owe_assessment"],
            risk_level="passive",
            tags=["open", "cleartext", "http", "cookies", "credentials"],
        ),

        # === WEP ===
        KnowledgeNode(
            node_id="wep_cracking",
            title="WEP Key Recovery",
            category="wep",
            description=(
                "WEP is cryptographically broken. The key can be recovered offline "
                "from captured IVs (initialization vectors). Enough data frames "
                "(typically 20,000-50,000 for 64-bit, more for 128-bit) allow "
                "statistical recovery."
            ),
            objective="Demonstrate WEP key recoverability from captured IVs",
            required_tools=["aircrack-ng"],
            command_templates=[
                CommandTemplate("aircrack-ng", "aircrack-ng {pcap}", ["pcap"],
                                "Attempt WEP key recovery from IVs"),
            ],
            prerequisites=["Sufficient data frames captured (20k+ IVs)"],
            expected_output="WEP key recovered",
            success_conditions=["Key found message from aircrack-ng"],
            failure_conditions=["Not enough IVs", "Not actually WEP"],
            evidence_requirements=["PCAP with WEP data frames"],
            authorization_requirements="Authorized scope; WEP AP in target list",
            related_nodes=["traffic_capture", "iv_collection"],
            risk_level="low",
            tags=["wep", "cracking", "offline", "deprecated"],
        ),

        # === WPA/WPA2 PSK ===
        KnowledgeNode(
            node_id="wpa_handshake",
            title="WPA/WPA2 Handshake Capture",
            category="wpa_psk",
            description=(
                "The WPA/WPA2 4-way handshake occurs when a client authenticates. "
                "Capturing messages M1+M2 or M3+M4 provides enough material for "
                "offline PSK cracking. Passive capture waits for a natural "
                "re-authentication; active capture uses a targeted deauth."
            ),
            objective="Capture WPA/WPA2 4-way handshake for offline analysis",
            required_tools=["airodump-ng", "airwarden"],
            command_templates=[
                CommandTemplate("airodump-ng",
                                "airodump-ng {interface} -c {channel} --bssid {bssid} -w {output}",
                                ["interface", "channel", "bssid", "output"],
                                "Capture handshake passively", requires_root=True,
                                requires_monitor_mode=True),
            ],
            expected_output="PCAP containing EAPOL 4-way handshake frames",
            success_conditions=["Complete handshake (M1+M2 or M3+M4) captured"],
            failure_conditions=["No client authenticated during capture", "Only partial handshake"],
            evidence_requirements=["EAPOL frames with matching BSSID/client pair"],
            next_steps=["psk_cracking"],
            related_nodes=["pmkid_capture", "deauth_attack", "psk_cracking"],
            risk_level="passive",
            tags=["wpa", "wpa2", "handshake", "eapol", "psk"],
        ),
        KnowledgeNode(
            node_id="pmkid_capture",
            title="PMKID Capture (Clientless)",
            category="wpa_psk",
            description=(
                "PMKID is embedded in the RSN IE of the first EAPOL message (M1) "
                "sent by some APs. It can be captured without any client being "
                "present, making it less disruptive than a deauth-based capture."
            ),
            objective="Capture PMKID for offline PSK testing",
            required_tools=["hcxdumptool", "bettercap", "airwarden"],
            command_templates=[
                CommandTemplate("hcxdumptool",
                                "hcxdumptool -i {interface} --filterlist_ap={bssid} --filtermode=2 -o {output}",
                                ["interface", "bssid", "output"],
                                "Capture PMKID", requires_root=True, requires_monitor_mode=True),
            ],
            prerequisites=["AP supports PMKID (not all do)", "Monitor-mode interface"],
            expected_output="Capture file with PMKID KDE in EAPOL M1",
            success_conditions=["PMKID KDE found in EAPOL frame"],
            failure_conditions=["AP does not include PMKID", "PMF prevents association"],
            evidence_requirements=["EAPOL M1 with PMKID KDE"],
            next_steps=["pmkid_cracking"],
            authorization_requirements="BSSID in scope, pmkid_capture in active_actions",
            related_nodes=["wpa_handshake", "psk_cracking"],
            risk_level="low",
            tags=["pmkid", "clientless", "wpa2", "capture"],
        ),
        KnowledgeNode(
            node_id="psk_cracking",
            title="PSK Offline Cracking",
            category="wpa_psk",
            description=(
                "With a captured handshake or PMKID, the PSK can be tested offline "
                "using dictionary attacks or brute-force. Success depends on the "
                "passphrase strength."
            ),
            objective="Test PSK strength from captured handshake/PMKID",
            required_tools=["hashcat", "aircrack-ng"],
            command_templates=[
                CommandTemplate("hashcat", "hashcat -m 22000 {hash_file} {wordlist}",
                                ["hash_file", "wordlist"], "Dictionary attack on PMKID/handshake"),
                CommandTemplate("aircrack-ng", "aircrack-ng {pcap} -w {wordlist}",
                                ["pcap", "wordlist"], "Dictionary attack on handshake"),
            ],
            prerequisites=["Captured handshake or PMKID", "Wordlist"],
            expected_output="PSK found (if weak) or exhausted wordlist",
            success_conditions=["PSK recovered", "Weak password confirmed"],
            failure_conditions=["Strong PSK — not in wordlist"],
            evidence_requirements=["Hash file or PCAP", "Cracking result"],
            authorization_requirements="Authorized scope; cracking approved",
            related_nodes=["wpa_handshake", "pmkid_capture"],
            risk_level="low",
            tags=["cracking", "hashcat", "dictionary", "psk", "offline"],
        ),

        # === DEAUTH ===
        KnowledgeNode(
            node_id="deauth_attack",
            title="Targeted Deauthentication",
            category="active",
            description=(
                "A single-client targeted deauth forces one client to re-authenticate, "
                "allowing capture of the 4-way handshake. This is an active, disruptive "
                "action requiring explicit authorization. PMF-protected clients reject "
                "forged deauth frames."
            ),
            objective="Force client re-authentication for handshake capture",
            required_tools=["aireplay-ng", "bettercap"],
            command_templates=[
                CommandTemplate("aireplay-ng",
                                "aireplay-ng -0 1 -a {bssid} -c {client} {interface}",
                                ["bssid", "client", "interface"],
                                "Single targeted deauth", requires_root=True,
                                requires_monitor_mode=True),
            ],
            prerequisites=["Client associated to target AP", "PMF not enabled or not required",
                           "Monitor-mode interface on target channel"],
            expected_output="Client re-authenticates; handshake captured",
            success_conditions=["Handshake captured after deauth"],
            failure_conditions=["PMF blocks deauth", "Client does not re-authenticate",
                                "Wrong channel"],
            authorization_requirements=(
                "BSSID in scope, deauth_targeted in active_actions, "
                "AIRWARDEN_AUTHORIZED=1, human confirmation required"
            ),
            related_nodes=["wpa_handshake", "pmf_analysis"],
            risk_level="high",
            tags=["deauth", "active", "disruptive", "handshake"],
        ),

        # === WPA3 ===
        KnowledgeNode(
            node_id="wpa3_assessment",
            title="WPA3-SAE Assessment",
            category="wpa3",
            description=(
                "WPA3-SAE (Simultaneous Authentication of Equals) resists offline "
                "dictionary attacks through the Dragonfly key exchange. Assessment "
                "focuses on transition mode, implementation flaws, and online "
                "guessing resistance."
            ),
            objective="Assess WPA3 implementation and transition mode security",
            required_tools=["airwarden", "wacker"],
            expected_output="Transition mode status, SAE implementation analysis",
            success_conditions=["WPA3 configuration verified"],
            next_steps=["downgrade_attack", "sae_analysis"],
            related_nodes=["downgrade_attack", "sae_analysis"],
            risk_level="passive",
            tags=["wpa3", "sae", "dragonfly"],
        ),
        KnowledgeNode(
            node_id="downgrade_attack",
            title="WPA3/WPA2 Transition Downgrade",
            category="wpa3",
            description=(
                "In WPA3/WPA2 transition mode, the AP advertises both SAE and PSK. "
                "A WPA2-capable client can be deauthenticated and forced to reconnect "
                "using WPA2, exposing a crackable handshake."
            ),
            objective="Demonstrate WPA3-to-WPA2 downgrade feasibility",
            prerequisites=["AP in transition mode (SAE + PSK)", "WPA2-capable client present"],
            required_tools=["aireplay-ng", "airodump-ng"],
            authorization_requirements="Authorized scope; deauth_targeted approved",
            related_nodes=["wpa3_assessment", "deauth_attack", "wpa_handshake"],
            risk_level="high",
            tags=["wpa3", "downgrade", "transition", "active"],
        ),

        # === WPS ===
        KnowledgeNode(
            node_id="wps_attack",
            title="WPS PIN Assessment",
            category="wps",
            description=(
                "Wi-Fi Protected Setup uses an 8-digit PIN that can be brute-forced "
                "online (Reaver) or recovered via Pixie-Dust (offline from M3 data). "
                "Many APs implement lockout; check the locked state before testing."
            ),
            objective="Assess WPS PIN vulnerability",
            required_tools=["reaver", "wash", "bully"],
            command_templates=[
                CommandTemplate("wash", "wash -i {interface}", ["interface"],
                                "Discover WPS-enabled APs", requires_root=True,
                                requires_monitor_mode=True),
                CommandTemplate("reaver", "reaver -i {interface} -b {bssid} -K",
                                ["interface", "bssid"],
                                "Pixie-Dust offline WPS attack", requires_root=True,
                                requires_monitor_mode=True),
            ],
            prerequisites=["WPS enabled and not locked"],
            expected_output="WPS PIN recovered or confirmed locked",
            authorization_requirements="Authorized scope; WPS testing approved",
            related_nodes=["passive_recon"],
            risk_level="medium",
            tags=["wps", "pin", "pixie-dust", "reaver"],
        ),

        # === ENTERPRISE / 802.1X ===
        KnowledgeNode(
            node_id="enterprise_assessment",
            title="802.1X/Enterprise Assessment",
            category="enterprise",
            description=(
                "Enterprise networks use 802.1X with a RADIUS server. Assessment "
                "targets: weak EAP methods (MD5/LEAP/GTC), cleartext identity leaks, "
                "missing server-certificate validation, and rogue AP susceptibility."
            ),
            objective="Assess 802.1X/Enterprise network security",
            required_tools=["airwarden", "wireshark", "eaphammer", "hostapd-mana"],
            expected_output="EAP methods identified, identities captured, cert validation tested",
            success_conditions=["EAP methods enumerated", "Identity leak assessment complete"],
            next_steps=["eap_analysis", "rogue_ap", "identity_harvesting"],
            related_nodes=["eap_analysis", "rogue_ap", "identity_harvesting"],
            risk_level="passive",
            tags=["enterprise", "802.1x", "radius", "eap"],
        ),
        KnowledgeNode(
            node_id="eap_analysis",
            title="EAP Method Analysis",
            category="enterprise",
            description=(
                "Identify which EAP methods the RADIUS server offers. Weak methods "
                "(MD5, GTC, LEAP) are vulnerable to offline cracking. PEAP/TTLS "
                "with weak inner auth or missing server-cert validation is exploitable."
            ),
            objective="Enumerate and assess EAP authentication methods",
            required_tools=["airwarden", "tshark"],
            command_templates=[
                CommandTemplate("tshark", "tshark -r {pcap} -Y eap -T fields -e eap.type -e eap.identity",
                                ["pcap"], "Extract EAP types and identities"),
            ],
            expected_output="List of EAP methods and identities",
            related_nodes=["enterprise_assessment", "eap_cracking"],
            risk_level="passive",
            tags=["eap", "peap", "ttls", "md5", "leap"],
        ),
        KnowledgeNode(
            node_id="eap_cracking",
            title="EAP Credential Cracking",
            category="enterprise",
            description=(
                "Weak EAP methods expose crackable material. EAP-MD5 challenge/response "
                "and MSCHAPv2 (inside PEAP/TTLS) can be cracked offline. LEAP is "
                "similarly weak."
            ),
            objective="Crack captured EAP credentials",
            required_tools=["hashcat", "asleap", "john"],
            prerequisites=["Captured EAP challenge/response or MSCHAPv2 hash"],
            authorization_requirements="Authorized scope; credential testing approved",
            related_nodes=["eap_analysis", "identity_harvesting"],
            risk_level="low",
            tags=["eap", "cracking", "mschapv2", "md5"],
        ),
        KnowledgeNode(
            node_id="rogue_ap",
            title="Rogue AP / Evil Twin Assessment",
            category="enterprise",
            description=(
                "A rogue AP with the target SSID can lure clients that do not "
                "validate the RADIUS server certificate. This harvests credentials "
                "or enables MitM. Assessment checks client certificate validation."
            ),
            objective="Assess susceptibility to rogue AP attacks",
            required_tools=["hostapd-mana", "eaphammer", "airbase-ng"],
            authorization_requirements=(
                "Authorized scope; rogue AP testing explicitly approved; "
                "controlled environment recommended"
            ),
            related_nodes=["enterprise_assessment", "identity_harvesting"],
            risk_level="critical",
            tags=["rogue_ap", "evil_twin", "mitm", "enterprise"],
        ),
        KnowledgeNode(
            node_id="identity_harvesting",
            title="EAP Identity Collection",
            category="enterprise",
            description=(
                "EAP-Identity responses are sent in cleartext before the TLS tunnel "
                "is established. These reveal usernames, domains, and sometimes IMSI "
                "values. No active attack is needed — just passive capture."
            ),
            objective="Collect EAP identities from passive capture",
            required_tools=["airwarden", "tshark"],
            expected_output="List of EAP identities and domains",
            related_nodes=["eap_analysis", "enterprise_assessment"],
            risk_level="passive",
            tags=["identity", "eap", "passive", "recon"],
        ),

        # === PMF ===
        KnowledgeNode(
            node_id="pmf_analysis",
            title="PMF (802.11w) Analysis",
            category="protection",
            description=(
                "Protected Management Frames (PMF/802.11w) prevent forged deauth and "
                "disassoc frames. Assess whether PMF is capable, required, or absent. "
                "Without PMF, disconnect attacks are possible."
            ),
            objective="Assess PMF configuration and implications",
            required_tools=["airwarden", "iw"],
            expected_output="PMF status per AP: capable, required, or absent",
            related_nodes=["deauth_attack", "passive_recon"],
            risk_level="passive",
            tags=["pmf", "802.11w", "protection", "deauth"],
        ),

        # === OWE ===
        KnowledgeNode(
            node_id="owe_assessment",
            title="OWE (Enhanced Open) Assessment",
            category="open_network",
            description=(
                "Opportunistic Wireless Encryption encrypts traffic on open networks "
                "but does not authenticate the AP. An evil-twin AP can MitM clients. "
                "Assessment checks for OWE support and transition mode."
            ),
            objective="Assess Enhanced Open (OWE) deployment security",
            related_nodes=["open_network", "rogue_ap"],
            risk_level="passive",
            tags=["owe", "enhanced_open", "open"],
        ),

        # === PCAP ANALYSIS ===
        KnowledgeNode(
            node_id="pcap_analysis",
            title="PCAP Deep Analysis",
            category="analysis",
            description=(
                "Deep analysis of a pcap file: extract all evidence artifacts, "
                "classify findings, detect handshakes/PMKIDs, identify cleartext "
                "data exposure, and generate a comprehensive report."
            ),
            objective="Extract all available evidence from a capture file",
            required_tools=["airwarden", "wireshark", "tshark"],
            command_templates=[
                CommandTemplate("airwarden", "airwarden analyze {pcap} -o {prefix}",
                                ["pcap", "prefix"], "Full passive analysis"),
                CommandTemplate("airwarden", "airwarden survey --pcap {pcap} --csv {csv} -o {output}",
                                ["pcap", "csv", "output"], "Combined survey analysis"),
            ],
            expected_output="JSON/HTML report with findings, exposures, and recommendations",
            related_nodes=["traffic_capture", "passive_recon"],
            risk_level="passive",
            tags=["analysis", "pcap", "reporting", "evidence"],
        ),

        # === SAE ===
        KnowledgeNode(
            node_id="sae_analysis",
            title="SAE (Dragonfly) Analysis",
            category="wpa3",
            description=(
                "WPA3-SAE uses the Dragonfly key exchange which resists offline "
                "attacks. Known vulnerabilities (Dragonblood) affect specific "
                "implementations. Online guessing tools like wacker can test "
                "password strength but are rate-limited."
            ),
            objective="Analyze SAE implementation for known weaknesses",
            required_tools=["wacker"],
            command_templates=[
                CommandTemplate("wacker", "wacker --wordlist {wordlist} --ssid {ssid} --bssid {bssid} --interface {interface}",
                                ["wordlist", "ssid", "bssid", "interface"],
                                "Online SAE password testing", requires_root=True),
            ],
            prerequisites=["WPA3-SAE target", "Authorized scope"],
            authorization_requirements="Authorized; online testing approved",
            related_nodes=["wpa3_assessment"],
            risk_level="medium",
            tags=["sae", "dragonfly", "dragonblood", "wpa3", "online"],
        ),
    ]
