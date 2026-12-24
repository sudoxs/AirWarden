"""Every Wi-Fi technique the guide knows about, in one catalogue.

The guide never silently drops a technique: for each target it walks this list
and reports whether the technique is used in the main path, offered as an
alternative, or does not apply here (with the reason). That is what makes the
coverage table trustworthy — a technique can only be missing if it is not in
this list.

The IDs follow the walkthrough the catalogue was distilled from (A = open,
B = WEP, C = WPA/WPA2-PSK, D = WPA3, E = 802.1X/enterprise, F = OWE,
P = after connecting, G = defensive). Keep them stable: the guide refers to them.
"""

from __future__ import annotations

from dataclasses import dataclass

RECON = "recon"
OPEN = "open"
WEP = "wep"
WPA2 = "wpa2"
WPA3 = "wpa3"
ENTERPRISE = "enterprise"
OWE = "owe"
POST = "post"
WIDS = "wids"


@dataclass(frozen=True)
class Technique:
    """One technique in the catalogue."""

    id: str
    name: str
    branch: str
    when: str  # when this technique applies — also used as the "not applicable" reason
    tools: tuple[str, ...]
    summary: str


def _t(
    tid: str,
    name: str,
    branch: str,
    when: str,
    tools: str,
    summary: str,
) -> Technique:
    return Technique(tid, name, branch, when, tuple(tools.split()), summary)


TECHNIQUES: tuple[Technique, ...] = (
    # -- recon ------------------------------------------------------------
    _t("R1", "Wide scan, all bands", RECON, "before anything else",
       "airodump-ng",
       "airodump-ng --band abg lists every 2.4/5/6 GHz AP and client; 5 GHz is "
       "invisible without --band a."),
    _t("R2", "Targeted channel capture", RECON, "before anything else",
       "airodump-ng",
       "Park on one channel and one BSSID; a hopping radio misses the handshake."),
    _t("R3", "Probe-request sniff", RECON, "a client probes an absent SSID",
       "tshark airodump-ng",
       "Clients leak the names of networks they remember; an absent name is the "
       "opening for a rogue AP or a hostile portal."),
    _t("R4", "tshark frame analysis", RECON, "after any capture",
       "tshark",
       "Read EAP methods, identities, HTTP cookies and handshake details out of a pcap."),
    # -- open -------------------------------------------------------------
    _t("A0", "Hidden SSID discovery", OPEN, "the AP hides its SSID",
       "mdk4",
       "Send probe requests from a wordlist until the hidden AP answers with its name."),
    _t("A1", "Connect to the open network", OPEN, "open (no password) AP",
       "wpa_supplicant dhclient",
       "Join the network with key_mgmt=NONE and take a DHCP lease."),
    _t("A2", "Captive portal probe", OPEN, "open AP with a portal",
       "curl",
       "Ask the gateway and a known site: a redirect to /login means a captive portal."),
    _t("A3", "Portal POST sniff + MAC clone", OPEN, "a captive portal is present",
       "airodump-ng tshark macchanger",
       "Record the portal login; clone the MAC of a client that already passed it."),
    _t("A4", "Router default credentials", OPEN, "open AP with an admin panel",
       "curl",
       "Try admin/admin, admin/password, root/admin on the gateway's web panel."),
    _t("A5", "Admin panel / target page", OPEN, "connected to the AP",
       "curl",
       "Fetch the gateway page, follow redirects and pull the flag or the session page."),
    # -- WEP --------------------------------------------------------------
    _t("B1", "Capture IVs", WEP, "WEP network",
       "airodump-ng",
       "Record WEP frames until the #Data column (IV count) is large enough."),
    _t("B2", "besside-ng automatic WEP", WEP, "WEP network",
       "besside-ng",
       "One command runs fake-auth, ARP replay and cracking; takes the raw interface name."),
    _t("B3", "Fake auth + ARP replay", WEP, "WEP network",
       "aireplay-ng",
       "Authenticate to the AP and replay ARP to force fresh IVs."),
    _t("B4", "aircrack WEP key", WEP, "WEP network with enough IVs",
       "aircrack-ng",
       "Statistical (FMS/PTW) recovery of the 40/104-bit WEP key from the IVs."),
    _t("B5", "Connect with the WEP key", WEP, "WEP key recovered",
       "wpa_supplicant dhclient",
       "Join the network with wep_key0=<key> and take a DHCP lease."),
    # -- WPA/WPA2-PSK -----------------------------------------------------
    _t("C1", "Channel capture", WPA2, "WPA/WPA2-PSK with a client (or to check)",
       "airodump-ng",
       "Lock on the channel and BSSID and save the frames that contain the handshake."),
    _t("C2", "Targeted deauth", WPA2, "WPA2-PSK (or WPA3 transition) with a client",
       "aireplay-ng",
       "Kick one client so it reconnects and the 4-way handshake is captured."),
    _t("C3", "Verify the capture (22000)", WPA2, "any handshake/PMKID capture",
       "hcxpcapngtool",
       "Convert the capture to hashcat's 22000 format; one WPA*02* line = usable handshake."),
    _t("C4", "aircrack dictionary", WPA2, "WPA2-PSK handshake",
       "aircrack-ng",
       "Offline dictionary attack on the handshake; prints KEY FOUND! [ ... ]."),
    _t("C5", "hashcat 22000 + rules", WPA2, "WPA2-PSK handshake or PMKID",
       "hashcat",
       "GPU/CPU dictionary attack with rules and masks; mode 22000."),
    _t("C6", "PMKID (client-less)", WPA2, "WPA2-PSK, no client needed",
       "hcxdumptool hcxpcapngtool",
       "Ask the AP for a PMKID directly — no client has to be present."),
    _t("C7", "Rogue AP for an absent SSID", WPA2, "a client probes an SSID that no AP serves",
       "hostapd-mana",
       "Impersonate the remembered network and record the client's handshake."),
    _t("C8", "WPS Pixie Dust", WPA2, "WPS enabled and not locked",
       "wash reaver",
       "Recover the WPS PIN from one exchange; seconds on vulnerable APs."),
    _t("C9", "WPS PIN brute", WPA2, "WPS enabled, Pixie Dust failed",
       "reaver bully",
       "Try the ~20k PIN space online; slow, may lock the AP."),
    _t("C10", "Connect with the PSK", WPA2, "PSK recovered",
       "wpa_supplicant dhclient",
       "Write a wpa_supplicant profile with psk=\"...\" and take a DHCP lease."),
    _t("C11", "Decrypt capture + cookies/creds", WPA2, "PSK known and a capture of the network",
       "airdecap-ng tshark",
       "Decrypt the recorded traffic with the PSK, then pull PHPSESSID and POST bodies."),
    _t("C12", "Client isolation test", WPA2, "connected to the network",
       "curl",
       "Check whether one client can reach another; isolation off opens other hosts."),
    # -- WPA3 -------------------------------------------------------------
    _t("D1", "Detect WPA3 mode", WPA3, "WPA3 network (PSK+SAE vs SAE-only)",
       "iw",
       "iw dev scan shows whether the AP allows PSK (transition) or only SAE."),
    _t("D2", "Transition downgrade via rogue AP", WPA3, "WPA3 transition mode (PSK + SAE)",
       "hostapd-mana aireplay-ng",
       "Offer a WPA2-PSK twin: the client uses its real PSK and the capture is crackable."),
    _t("D3", "Connect with SAE", WPA3, "WPA3 password known",
       "wpa_supplicant dhclient",
       "Join with key_mgmt=SAE and PMF (ieee80211w=2)."),
    _t("D4", "Online SAE guessing (wacker)", WPA3, "WPA3-SAE only, wordlist available",
       "wacker.py",
       "Guess the password online against the SAE exchange; slow, one handshake per guess."),
    _t("D5", "dragondrain (DoS only)", WPA3, "WPA3-SAE only",
       "dragondrain",
       "Overloads SAE handshakes; a denial of service, not a crack."),
    # -- 802.1X / enterprise ---------------------------------------------
    _t("E1", "Detect EAP method", ENTERPRISE, "802.1X network",
       "tshark",
       "Read the EAP type from a capture: MD5(4) / GTC(6) / TLS(13) / TTLS(21) / "
       "PEAP(25) / SIM-AKA."),
    _t("E2", "EAP-MD5 capture and crack", ENTERPRISE, "EAP-MD5",
       "hcxpcapngtool eapmd5pass hashcat",
       "Extract the MD5 challenge/response and crack it (hashcat mode 4800)."),
    _t("E3", "PEAP/TTLS rogue AP", ENTERPRISE, "PEAP or TTLS (MSCHAPv2)",
       "eaphammer hostapd-mana",
       "Fake 802.1X AP that records the client's MSCHAPv2 challenge/response."),
    _t("E4", "GTC downgrade", ENTERPRISE, "PEAP/TTLS that accepts GTC",
       "eaphammer",
       "Negotiate GTC so the client sends its password in clear inside the tunnel."),
    _t("E5", "EAP-TLS with a stolen CA", ENTERPRISE, "EAP-TLS and you hold the CA key",
       "hostapd-wpe openssl",
       "Sign a client certificate with the organisation's CA and join the network."),
    _t("E6", "EAP-TLS relay (wpa_sycophant)", ENTERPRISE, "EAP-TLS, client rejects a fake cert",
       "berate_ap wpa_sycophant",
       "Relay the client's EAP exchange to the real AP without breaking TLS."),
    _t("E7", "air-hammer online spray", ENTERPRISE, "802.1X and a known username",
       "air-hammer",
       "Test passwords online against RADIUS for one username."),
    _t("E8", "Hostile portal (NetNTLMv2)", ENTERPRISE, "a client probes an absent SSID",
       "eaphammer responder",
       "Serve the remembered SSID and capture the Windows NetNTLMv2 hash."),
    _t("E9", "Captive-portal phishing", ENTERPRISE, "a client probes an absent SSID",
       "eaphammer",
       "Serve a fake login page; the victim types the password themselves."),
    _t("E10", "Clone the real login page", ENTERPRISE, "after E9, a real login page exists",
       "wget",
       "Mirror the organisation's real login page so the phishing page looks genuine."),
    _t("E11", "Evilginx transparent proxy", ENTERPRISE, "HTTPS login page / MFA",
       "evilginx",
       "Proxy the real site so even the session cookie and MFA flow are captured."),
    _t("E12", "EAP-SIM/AKA IMSI extraction", ENTERPRISE, "Passpoint / SIM-based 802.1X",
       "tshark",
       "The IMSI is sent in clear in EAP-Response/Identity and can be read from the capture."),
    _t("E13", "EAP_buster method test", ENTERPRISE, "802.1X and a known username",
       "EAP_buster",
       "Ask the AP which EAP methods it accepts for a given user."),
    _t("E14", "Connect with enterprise credentials", ENTERPRISE, "username/password recovered",
       "wpa_supplicant dhclient",
       "Write an 802.1X profile (eap=PEAP/TTLS/...) and join the network."),
    # -- OWE --------------------------------------------------------------
    _t("F1", "Connect to OWE", OWE, "OWE network (encrypted, no password)",
       "wpa_supplicant dhclient",
       "Join with key_mgmt=OWE; the traffic is encrypted but there is no secret to crack."),
    # -- after connecting -------------------------------------------------
    _t("P1", "Host discovery", POST, "connected to the network",
       "arp-scan",
       "List every host on the local network with MAC and vendor."),
    _t("P2", "Router panel + default creds", POST, "connected to the network",
       "curl",
       "Open the gateway panel and try the usual default credentials."),
    _t("P3", "Session hijacking with a cookie", POST, "a session cookie was captured",
       "curl",
       "Replay PHPSESSID (or another cookie) to take over the session without a password."),
    _t("P4", "Bettercap ARP spoof + sniff", POST,
       "you can put yourself in the path (open AP / rogue AP)",
       "bettercap",
       "ARP spoof a victim and read their HTTP requests, cookies and POST bodies."),
    _t("P5", "SSL strip", POST, "MitM is active and the site is HTTP/redirect",
       "bettercap sslstrip",
       "Downgrade HTTPS links to HTTP so the traffic becomes readable."),
    _t("P6", "DNS spoof", POST, "MitM is active",
       "bettercap",
       "Answer DNS for a chosen domain with your own IP and serve your page."),
    _t("P7", "mitmproxy HTTPS inspection", POST, "MitM is active and the victim trusts your CA",
       "mitmproxy",
       "Transparent proxy that shows HTTPS requests once the victim accepts its certificate."),
    _t("P8", "BeEF browser hook", POST, "MitM is active and traffic is HTTP",
       "beef-xss",
       "Inject hook.js into pages the victim loads and control their browser."),
    _t("P9", "Decrypt Wi-Fi capture with the PSK", POST, "PSK known and a capture exists",
       "airdecap-ng",
       "Turn the recorded 802.11 frames into a readable pcap with the recovered PSK."),
    # -- defensive --------------------------------------------------------
    _t("G1", "nzyme WIDS check (defensive)", WIDS, "awareness only — not an attack",
       "nzyme",
       "See whether the target's WIDS alerts on deauth/rogue APs before you start."),
)

BY_ID: dict[str, Technique] = {t.id: t for t in TECHNIQUES}


def get(tid: str) -> Technique:
    """Return the technique with this id (raises ``KeyError`` if unknown)."""
    return BY_ID[tid]
