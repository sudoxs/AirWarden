# AirWarden

> Passive-first Wi-Fi vulnerability auditor for **authorized** engagements — it
> reads a pcap (or sniffs live), inventories every access point, and reports what
> is vulnerable now, what could become vulnerable, and what has leaked.

## Overview

AirWarden is a defensive WiFi audit tool for **authorized** penetration-testing
engagements. It:

- parses pcap/pcapng captures (passive, default mode),
- classifies the observed scan type (general / targeted / passive-only / unknown),
- inventories access points (encryption, WPS, PMF, clients),
- detects captured key material (4-way handshakes, PMKIDs) and deauth/disassoc floods,
- flags Enterprise EAP methods and cleartext identity leaks, WPA3/WPA2 transition
  (downgrade) mode, and evil-twin bait (SSIDs clients probe for that no AP beacons),
- on **open** (or decrypted) captures, flags cleartext layer-7 data exposure —
  HTTP credential POSTs, session cookies, and Basic-auth — by host and field name,
  never dumping the secret values,
- classifies every finding as an exposure (what leaked, from where, how abusable),
- labels each finding **confirmed** (vulnerable now) or **potential** (vulnerable only
  if a condition/attack is met) and states that condition — e.g. WPA/WPA2 with no
  captured handshake, WPA3-SAE, OWE, or an Enterprise network reachable via a rogue AP,
- scores per-AP risk and writes JSON, CSV, and HTML reports,
- **triages evidence files** (`inspect` / `relate`): says whether a capture was
  locked to one channel or sweeping, whether a `.csv` and a `.cap` come from the
  same run, what is duplicated across files, fills a cheat sheet with the values
  it observed (`--template`), and ranks the best target with ready commands,
- **plans the next capture** (`focus`): reads the wide-scan CSV and says which
  channels and targets to point the radio at, with the exact `airodump-ng`
  command per channel (band flag + per-channel file stem),
- **builds a step-by-step attack plan** (`guide`): for one target, prints the
  commands for each terminal (T1–T4) with BSSID / channel / client already
  substituted, explains what each command is for, what success looks like and
  what to do on failure, lists fallbacks (`ALTERNATIVES`) and reports coverage
  over all 57 techniques — advisory text only, nothing is executed,
- for each target, **describes** the single authorized follow-up action that would
  reveal the most (clientless PMKID request, or a single-client targeted deauth on
  a named BSSID/channel to capture a handshake) — advice only, nothing is sent,
- can perform a small set of **gated** active actions against in-scope BSSIDs only,
- **monitors growing capture files** (pcap, pcapng, csv, jsonl, log) in real time,
  polling every few seconds, deduplicating findings, and reporting repeat counts,
- ships a **knowledge base of 22 Wi-Fi security techniques** across 11 categories,
  searchable by keyword, category, tag, encryption type, or finding code,
- carries a **57-entry technique catalogue** (`airwarden/techniques.py`, branches
  R/A/B/C/D/E/F/P/G) that drives the `guide` coverage table and the `focus`
  branch labels.

Every active action goes through an `AuthorizationGate` that checks a signed-off
scope file. Default mode is passive/audit.

> **Build status:** the analysis, scoring, classification, advisory, and
> reporting modules are implemented and covered by tests — `analyze` runs a full
> passive audit today. The active path (`auth_gate`, `bettercap_client`) is wired
> but needs a reachable Bettercap instance and a signed scope file at run time.

## Platform support

| Command             | Linux | macOS | Windows | Requirements                                        |
| ------------------- | :---: | :---: | :-----: | --------------------------------------------------- |
| `analyze` (passive) |   ✅   |   ✅   |    ✅    | Python 3.11+ only — reads an existing `.pcap` file  |
| `live` (passive)    |   ✅   |   ⚠️   |    ❌    | Monitor-mode adapter and root — sniffs in real time |
| `active` (gated)    |   ✅   |   ⚠️   |    ❌    | Monitor-mode adapter, root, and a running Bettercap |
| `monitor` (passive) |   ✅   |   ✅   |    ✅    | Python 3.11+ only — reads existing capture files    |
| `inspect` / `relate` |   ✅   |   ✅   |    ✅    | Python 3.11+ only — reads files you already have     |
| `focus` / `guide`   |   ✅   |   ✅   |    ✅    | Python 3.11+ only — reads a CSV / capture and prints a plan |
| `knowledge`         |   ✅   |   ✅   |    ✅    | Python 3.11+ only — offline technique reference     |

`analyze` is fully cross-platform: it only reads a capture you already have, so
you can triage on any machine. `live` and `active` drive a monitor-mode radio and
are intended for Linux; they will not work on stock Windows.

## Threat model & authorization prerequisites

Before any use beyond reading your own captures, you must have:

1. **Written authorization** from the owner of every network in scope, naming
   the engagement, the authorizing person, the time window, the BSSIDs, and the
   active actions permitted.
2. A **scope file** (`scope.json`, never committed) derived from
   [`scope.example.json`](scope.example.json):

   | Key              | Meaning                                                   |
   | ---------------- | --------------------------------------------------------- |
   | `engagement_id`  | Your engagement / ticket reference                        |
   | `authorized_by`  | Who signed the authorization                              |
   | `valid_from`     | ISO-8601 start of the authorized window                   |
   | `valid_until`    | ISO-8601 end of the authorized window                     |
   | `targets`        | Explicit list of in-scope BSSIDs                          |
   | `active_actions` | Permitted actions, e.g. `pmkid_capture`; a single-client `deauth_targeted` only if the authorization letter names it |

3. The environment flag `AIRWARDEN_AUTHORIZED=1` set deliberately for the
   session. Without it, `active` refuses to run (exit code `2`).

Captures and reports contain identifying data. MAC addresses are redacted by
default (first three octets kept, rest zeroed). Store `*.pcap`, `report.*`,
`scope.json`, and `audit.log` according to your engagement's data-handling rules;
they are git-ignored.

## Install

Requires Python 3.11+.

**As a tool (recommended)** — an isolated, global `airwarden` command via
[pipx](https://pipx.pypa.io):

```bash
pipx install .
```

Then run it from anywhere:

```bash
airwarden --version
```

**In a virtual environment** — if you prefer a plain venv:

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
```

```bash
pip install .
```

**For development** — editable install with test and lint tools:

```bash
pip install -e ".[dev]"
```

## Quickstart

No capture handy? Generate a tiny sample and analyze it — works on any OS:

```bash
python make_sample.py
```

```bash
airwarden analyze sample.pcap --output-prefix report
```

Open `report.html` in a browser for the exposure & data-leak summary, the per-AP
table with risk scores, the confirmed vs. potential (conditional) vulnerabilities,
the probe-request / evil-twin opportunities, and the "Active follow-up
recommendations" table. `report.json` holds the same data for tooling. That is the
entire passive workflow — no radio, no root, nothing sent.

## Usage

### `analyze` — passive (default)

```bash
airwarden analyze capture.pcap --output-prefix report
```

Writes `report.json` and `report.html` and prints a table
(`BSSID | SSID | CH | ENC | WPS | PMF | Risk | HS | PMKID | Top finding`),
sorted by risk. Use `--no-redact-macs` only when the engagement permits full MACs
in deliverables.

It then prints an **Active follow-up** section (and an "Active follow-up
recommendations" table in the HTML/JSON): for each target it *describes* the one
gated, single-target action that would reveal the most new information — e.g. a
clientless PMKID request, or a single-client targeted deauth on a named BSSID and
channel to capture a 4-way handshake — plus what that action would yield and the
authorization it requires. This is advice only; the `analyze` command never
transmits anything. Targets whose key material is already captured, open networks,
and WPA3/Enterprise networks are marked as needing no active step.

The console also prints the confirmed-vs-potential issue counts, any evil-twin
bait (SSIDs clients probe for that no AP beacons), and how many exposures were
classified. The HTML report breaks each of these out in full, including an
"Exposure & data-leak summary" and a "Potential (conditional) vulnerabilities"
table that states the condition under which each one becomes exploitable.

Equivalent without installing the script: `python -m airwarden.cli analyze capture.pcap`,
or the minimal wrapper `python main.py capture.pcap`.

### `live` — passive real-time capture (Linux)

Sniff a monitor-mode interface and run the full detection pipeline as frames
arrive, refreshing the table live:

```bash
sudo airwarden live --interface wlan0mon
```

The view shows the scan type, the per-AP table, and the "Active follow-up" table,
all updating in real time. It is **passive** — it only receives frames and never
transmits. Useful options:

- `--channel 6` — lock to one channel (needs Linux + `iw`).
- `--hop` — sweep 2.4 GHz channels 1–13 so one radio can see the whole band.
- `--duration 60` — stop after N seconds (default: run until `Ctrl-C`).
- `--output-prefix report` — write `report.json` / `report.html` on exit.
- `--write-pcap capture.pcap` — also save the captured frames for later `analyze`.

A live session and the pcap it writes produce identical findings — `live` and
`analyze` share one detection engine.

### `active` — gated, authorized engagements only

```bash
AIRWARDEN_AUTHORIZED=1 airwarden active --interface wlan0mon
```

Starts Bettercap recon and lists APs. No active action is taken unless
explicitly requested for a single BSSID:

```bash
AIRWARDEN_AUTHORIZED=1 airwarden active --interface wlan0mon --pmkid 00:11:22:33:44:55
```

The BSSID must be listed in `targets` and the action in `active_actions`.

### `survey` — passive enumeration (scan + pcap)

Ingest an airodump-ng CSV and/or an `iw dev scan` dump, optionally enrich it with
evidence from a pcap, and print an advisory per-AP report:

```bash
airwarden survey --csv scan-01.csv --iw iw-scan.txt --pcap capture.pcap -o survey.json
```

Any subset of `--csv` / `--iw` / `--pcap` works. The report shows, per AP: the
inventory, clients and probes, the extracted artifacts (each with a frame number
and an exact Wireshark display filter), handshake/PMKID presence, and an
**advisory applicability matrix** — which authorized test categories (OPN / WEP /
WPA2-PSK / WPA3-SAE / MGT / OWE / WPS) are relevant, with priority, reason,
preconditions, and the evidence still missing. It is advisory only: it runs no
attack. `--backend` selects the pcap extractor (`auto`, `scapy`, or `tshark`);
tshark adds TLS cert subjects, EAP-MD5, MSCHAPv2/NetNTLMv2 and IMSI extraction.

This pipeline is built from five modules: `scan_ingestor` (airodump/iw parsing),
`pcap_extractor` (evidence + frame numbers + filters), `handshake_detector`
(handshake/PMKID presence, no cracking), `attack_mapper` (the advisory matrix),
and `audit_report` (CLI + JSON). Runnable example inputs and a sample JSON output
are in [`examples/`](examples/).

#### Live follow mode (`survey --follow`)

`--follow` keeps `survey` running and polls its inputs for new data, reporting
findings as they appear and **deduplicating** repeats so the console stays
readable during a long capture:

```bash
# Terminal 1 — airodump writes a growing CSV
sudo airodump-ng wlan0mon -w ~/wifi/live --band abg --manufacturer --wps

# Terminal 2 — AirWarden follows that CSV
airwarden survey --csv ~/wifi/live-01.csv --follow

# Or with repeats visible, marked [×N]
airwarden survey --csv ~/wifi/live-01.csv --follow --show-duplicates
```

Each new finding prints once, prefixed with a timestamp:

```
[12:34:56] [wifi-mobile] open network wifi-mobile — client traffic is unencrypted
[i] +3 new findings, 7 duplicates suppressed
```

Follow mode is still **passive and advisory only** — it reads files other tools
write and never performs an active action. The one-shot behavior is unchanged;
`--follow` is opt-in. See [`docs/follow-mode.md`](docs/follow-mode.md) for the
dedup key, the `[×N]` marker, the flags (`--interval`, `--show-duplicates` /
`--hide-duplicates`, `--duplicate-threshold`), and the JSON schema.

### `monitor` — live file monitoring (passive)

Watch one or more capture files for new data, parse incrementally, and report
findings as they appear — with deduplication and repeat counting:

```bash
airwarden monitor capture.pcap --interval 2
```

```bash
# Multiple files, show repeat counts
airwarden monitor scan-01.csv capture.pcapng --show-duplicates
```

The tool polls each file every `--interval` seconds (default: 2), parses any
new bytes (pcap, pcapng, csv, jsonl, log formats are auto-detected), runs the
wireless analysis pipeline, and prints each new finding once. Duplicates are
tracked by a stable key; with `--show-duplicates` they reappear marked `[xN]`.

Options:

- `--interval 2` / `-n 2` — polling interval in seconds.
- `--show-duplicates` / `--hide-duplicates` — show or hide repeated findings
  (default: hide). When shown, each repeat carries an `[xN]` count.
- `--duplicate-threshold 3` — with `--show-duplicates`, only surface a repeat
  once its count reaches N.
- `--no-resume` — ignore saved checkpoints and start parsing from byte 0.
  By default, the tool resumes from where it left off (checkpoints are stored
  in `~/.airwarden/monitor/checkpoints.json`).
- `--redact-macs` / `--no-redact-macs` — MAC redaction (default: on).

Supported file formats: **pcap**, **pcapng** (binary packet captures), **csv**
(airodump-ng style), **jsonl** (one JSON object per line), **log** (line-based).
Format is auto-detected from magic bytes or extension.

### `inspect` — evidence triage (passive)

Point it at whatever a capture run produced — `.cap`/`.pcap`/`.pcapng`, an
airodump-ng `.csv`, or an `iw dev scan` dump — in any combination, and it answers
the questions that normally cost a manual pass:

```bash
airwarden inspect scan-01.cap scan-01.csv
airwarden inspect scan-01.cap -t cheatsheet.md --filled-out filled.md
airwarden inspect scan-01.cap scan-01.csv --watch --interval 2
```

**Channel scope.** Was the radio parked on one channel or sweeping? Each file gets
a verdict derived from the frames themselves (per-channel share, channel-change
rate, median dwell, and channels heard in the same instant — one radio cannot hear
channel 6 and channel 36 simultaneously, so that means more than one capture):

```text
Channel scope — scan-01.cap: single_channel ch=6 (100%)
  • 6 channel-tagged frames across 1 channel(s); channel 6 holds 100.0%
  • verdict: single_channel (confidence 60%)
  ! Capture is only 1.3s long; a channel verdict from this window is weak.
  → Locked capture: only channel 6 is covered. Re-capture with
    `airodump-ng --band abg` (or `-c 1,6,11`) to see neighbouring channels.
```

Verdicts: `single_channel`, `mostly_single_channel`, `multi_channel_fixed`,
`channel_hopping`, `wide_scan`, `multi_radio`, `no_wifi`, `unknown`.

**Do these files belong together?** Every pair is scored on shared BSSIDs, shared
SSIDs, channel overlap, clients, encryption conflicts and capture/file timestamps:

```text
┃ A           ┃ B           ┃ Verdict ┃ Confidence ┃ Why                                             ┃
│ scan-01.cap │ scan-01.csv │ related │ medium     │ Shared inventory (1 BSSIDs, 1 SSIDs)            │
```

Verdicts are `related` / `likely_related` / `uncertain` / `unrelated`. A file with
no comparable inventory is reported `uncertain`, never `unrelated`. A pair whose
names match (`scan-01.cap` + `scan-01.csv`) but whose contents do not raises
*"Filenames suggest the same airodump run, but the contents do not match"* — the
usual symptom of a renamed or replaced capture.

**Duplicates across files** are listed per kind (`bssid`, `ssid`, `client`), each
with the files it was seen in.

**Target + commands.** The APs are ranked (open / WEP / WPS / material captured /
clients) and the best target gets a command plan whose BSSID, channel, client and
file names are already substituted, each tagged `passive` / `active` /
`intrusive`:

```text
$ sudo airodump-ng -c 6 --bssid f0:9f:c2:6a:88:26 -w Corp-Net wlan0mon
$ hcxpcapngtool -o Corp-Net.hc22000 /cases/scan-01.cap
$ hashcat -m 22000 Corp-Net.hc22000 /usr/share/wordlists/rockyou.txt
$ airdecap-ng -e 'Corp Net' -p '<PSK>' /cases/scan-01.cap
```

Nothing is executed — the plan is printed as text. A value that was not observed
(here the PSK) stays a visible `<PSK>` rather than being guessed.

**Cheat-sheet filling.** `--template` substitutes `<BSSID>`, `<CH>`, `<CHANNEL>`,
`<CLIENT_MAC>`, `<SSID_TARGET>`, `<BSSID_FILE>`, `<iface>`, `<file>`, `<BSSID_LEGIT>`,
`<other_client>`, `{{...}}` and friends in a pasted walkthrough, writes the result
to `--filled-out`, and prints what is still missing:

```text
Cheat-sheet: 119 placeholder(s) filled, 20 left for you → filled.md
  still manual: <CHALLENGE>, <IP>, <MAC>, <PASS>, <RESPONSE>, <YOUR_MAC>, ...
```

`<MAC>` is deliberately left alone: in most walkthroughs it means the tester's own
adapter on one line and a target client on the next, so guessing it would be wrong.

Options: `--iface`/`-i` (default `wlan0mon`), `--ssid`, `--bssid` (force the
target), `--template`/`-t`, `--filled-out`, `--out`/`-o` (whole case as JSON),
`--no-commands`, `--watch`/`-w` with `--interval`, `--wordlist`, `--my-mac`.

**`--watch`** polls files that airodump-ng is still writing and prints only
observations it has not printed before, attributed to the file they came from:

```text
[live.cap] channel scope: new -> single_channel
[live.cap] HIGH     HANDSHAKE_CAPTURED f0:9f:c2:6a:88:26 :: 4-way handshake observed
[live.cap] channel scope: single_channel -> multi_channel_fixed
[live.cap] HIGH     OPEN_NETWORK f0:9f:c2:71:22:11 :: AP advertises an open network
```

### `relate` — is this `.csv` from the same run as that `.cap`?

```bash
airwarden relate scan-01.cap scan-01.csv
```

```text
unrelated  (medium confidence)
Zero overlap: 1 AP(s) in scan-01.cap vs 1 in scan-01.csv, and no SSID or client is shared.
[warning] Filenames suggest the same airodump run, but the contents do not match.
         One of them was probably replaced or renamed.
```

A single shared BSSID is `related`; a shared SSID or client is only
`likely_related`; a file with nothing to compare is `uncertain`.

### `focus` — where to point the radio after the wide scan

The first scan is always wide (`airodump-ng --band abg`). Its CSV says which
channels deserve a dedicated capture; `focus` reads that CSV, scores every channel
by what an authorized engagement can actually do there (open > WEP > WPS > WPA2
with clients > SAE-only > enterprise), ranks the APs on each channel with the
reason, and prints the exact command that locks the radio onto the best channel:

```bash
airwarden focus scan-01.csv
airwarden focus scan-01.csv --top 2
airwarden focus scan-01.csv --iface wlan0mon --workdir ~/wifi --json
```

```text
Focus plan — scan-01.csv   5 AP(s), 2 client(s)

 #  Channel     Score  APs  Clients  Best target                        Capture command
 1  6 (2.4GHz)   8.0    2    1       Cafe-Free (aa:bb:cc:dd:ee:01)      sudo airodump-ng --band bg -c 6
                                    [OPN]                              -w ~/wifi/scan-01-c6 wlan0mon
 2  1 (2.4GHz)   4.25   1    0       legacy-net (f0:9f:c2:00:00:01)     sudo airodump-ng --band bg -c 1
                                    [WEP]                              -w ~/wifi/scan-01-c1 wlan0mon

Channel 6 — targets
  aa:bb:cc:dd:ee:01  Cafe-Free  OPN       open network — no password at all (fastest path)
  f0:9f:c2:6a:88:26  Corp Net   WPA2-PSK  WPA2-PSK — handshake or PMKID then offline crack;
                                         1 client(s) seen — a handshake is obtainable by deauth

• clients probe SSID(s) no AP serves: OldNet — serve one with a fake AP for the
  hostile-portal / captive-portal phishing path (airwarden guide ... --probed-ssid '<name>')
```

Every capture command carries the right band flag (`--band bg` for 2.4 GHz, `--band a`
for 5 GHz), the channel, and a per-channel output stem, so the next step produces
`scan-01-c6.cap` + `scan-01-c6.csv` and nothing overwrites anything else.

airodump-ng writes more than one CSV per run: `scan-01.csv` (the scan itself),
`scan-01.log.csv` (a headerless sighting log **without a channel column**) and
`scan-01.kismet.csv` (Kismet format). Pass `scan-01.csv` to `focus`. If you hand it
`scan-01.log.csv` and the scan CSV sits beside it, `focus` reads that file and notes
the swap; on its own the log CSV still lists its APs with `channel=?` but cannot
rank channels, and a CSV that is neither format exits with one clean error line
(exit code `1`) instead of a traceback. `inspect` accepts all three.

### `guide` — the attack plan for one target, terminal by terminal

Give it what the per-channel capture produced (`.cap`/`.pcap` and/or `.csv`) and,
when the files hold more than one AP, the target chosen from `focus`:

```bash
airwarden guide scan-01-c6.cap scan-01-c6.csv
airwarden guide scan-01-c6.cap scan-01-c6.csv --bssid F0:9F:C2:6A:88:26 -o guide.txt
airwarden guide scan-01-c6.cap --eap peap --probed-ssid OldCorp
```

`guide` builds a plan for **one** target and labels every command with the terminal
it runs in:

| Terminal | What runs there |
| --- | --- |
| **T1** | capture — the monitor interface (`airodump-ng`, `hcxdumptool`, `reaver`) |
| **T2** | injection — the same monitor interface (`aireplay-ng`, `mdk4`, `wacker`) |
| **T3** | a second adapter in managed mode (`wpa_supplicant`, `hostapd-mana`, `eaphammer`, `dhclient`) |
| **T4** | offline — no adapter (`hcxpcapngtool`, `hashcat`, `aircrack-ng`, `tshark`) |

```text
Corp Net (f0:9f:c2:6a:88:26) — channel 6 — WPA2-PSK

WHAT WE KNOW
  • encryption: wpa2
  • WPS: enabled
  • PMF: not required
  • clients seen: 2 (aa:bb:cc:dd:ee:99, ba:49:a9:53:a1:8c)

PHASE P1 — Collect the key material
  [1.1] (T1) Record this BSSID on this channel   [passive]
      airodump-ng writes every frame for f0:9f:c2:6a:88:26 on channel 6 into Corp-Net-01.cap.
      $ sudo airodump-ng -c 6 --bssid f0:9f:c2:6a:88:26 -w ~/wifi/Corp-Net wlan0mon
      expect: top bar shows CH 6; the AP row appears; clients are listed below
      if not: no AP row → wrong channel; check the CSV with `airwarden focus`
  [1.2] (T2) Kick one client so it reconnects   [active]
      ...
```

What every step carries:

- **which terminal** (T1–T4) and **how risky** it is (`passive`, `active`,
  `intrusive`),
- **what it does and why** — plain language, written for someone who has not done
  this before,
- the **exact commands** with the target's BSSID, channel, SSID, client MAC,
  interface and work directory already substituted,
- **what you should see** (`expect`) and **what to do when you don't** (`if not`),
- where the next step consumes the result (the password printed by step 2.2's
  `hashcat --show` goes into `psk="<PSK>"` of the step 3.1 connection profile, the
  gateway from `ip route` into `<GATEWAY>`, the cookie read by step 4.6's `tshark`
  into `<COOKIE>` of step 4.7).

Then come `ALTERNATIVES` — fallback paths for when the main path fails (WPS Pixie
Dust, PMKID, the broadcast deauth, the rogue AP for a remembered network, the
phishing paths, …) — and a **TECHNIQUE COVERAGE** table that names all 57
techniques from `airwarden/techniques.py` and says, for each one, whether it is
`used` in the main path, offered as an `alternative`, or `n/a` with the condition
that would enable it.

The catalogue spans every branch the walkthroughs cover: recon (R1–R4), open
networks and hidden SSIDs (A0–A5), WEP (B1–B5), WPA2-PSK incl. PMKID, WPS, rogue AP
and post-connection work (C1–C12), WPA3 transition/SAE (D1–D5), 802.1X — MD5, GTC
downgrade, TLS relay, air-hammer, EAP_buster, IMSI extraction (E1–E14), OWE (F1),
MitM/SSL strip/DNS spoof/mitmproxy/BeEF/session reuse (P1–P9), and the defensive
nzyme WIDS check (G1). The phishing techniques — hostile portal (E8), captive
portal (E9), cloning the real login page (E10) and Evilginx (E11) — are included
and are offered whenever a client probes an SSID that no AP serves
(`--probed-ssid`, or discovered automatically from the CSV/pcap) or on the
enterprise branch.

Options: `--bssid`/`--ssid` force the target (default: the highest-risk AP in the
files); `--iface`/`--iface2` name the two radios; `-w/--wordlist`, `--workdir`;
`--eap md5|gtc|tls|ttls|peap|sim` (repeatable, otherwise read from the capture's EAP
frames); `--probed-ssid`; `-o/--out guide.txt` writes the plain-text plan;
`--json` prints it machine-readably. `guide` is advisory: it never runs a command,
and every `<PLACEHOLDER>` it prints must be filled from the previous step's output.

### `knowledge` — Wi-Fi technique reference

Browse and search the built-in knowledge base of 22 Wi-Fi security techniques:

```bash
# List all techniques
airwarden knowledge

# Search by keyword
airwarden knowledge handshake

# List categories
airwarden knowledge categories

# Filter by category
airwarden knowledge --category wpa_psk

# Techniques relevant to an encryption type
airwarden knowledge --encryption wpa2

# Full detail for a specific technique
airwarden knowledge --detail wpa_handshake
```

Each technique includes: description, objective, required tools, command
templates (with platform and privilege notes), success/failure conditions,
authorization requirements, and links to related techniques. The knowledge
base is fully offline — no network or API calls.

### Configuration

Every setting can be supplied as an environment variable prefixed `AIRWARDEN_`
(CLI options take precedence):

| Variable                   | Default                 |
| -------------------------- | ----------------------- |
| `AIRWARDEN_OUTPUT_PREFIX`  | `report`                |
| `AIRWARDEN_REDACT_MACS`    | `true`                  |
| `AIRWARDEN_BETTERCAP_URL`  | `http://127.0.0.1:8081` |
| `AIRWARDEN_BETTERCAP_USER` | `user`                  |
| `AIRWARDEN_BETTERCAP_PASS` | `pass`                  |
| `AIRWARDEN_INTERFACE`      | `wlan0mon`              |
| `AIRWARDEN_SCOPE_PATH`     | `scope.json`            |

### Exit codes

| Code | Meaning                                           |
| ---- | ------------------------------------------------- |
| 0    | Success                                           |
| 1    | Capture file could not be read                    |
| 2    | Not authorized (flag missing or target off-scope) |
| 3    | A required module is unavailable at run time       |

## What this tool does NOT do

- **It never executes the plan.** `guide` (and the command plans printed by
  `inspect` and `focus`) is text on your screen. AirWarden does not run
  `aireplay-ng`, `hcxdumptool`, `hashcat`, `reaver`, `hostapd-mana` or any other
  command it prints. If a printed plan contains a deauth, a WPS attempt, a
  cracking command or a phishing AP, running it is your own act under your own
  authorization — that guidance text is not gated by the `AuthorizationGate`,
  which only guards the tool's own `active` action.
- **No broadcast deauth sent by the tool.** There is no broadcast, "all clients",
  multi-target, or range deauthentication performed by AirWarden; the only
  disruptive primitive it can send is the gated single-BSSID, single-client
  action. (`guide` may print a broadcast-deauth *command* as an operator fallback
  when no client MAC is known — it is text, not something the tool transmits.)
- **No cracking.** It records whether handshake/PMKID material was observed and
  may print the `hashcat` command to try, but it does not attempt to recover keys
  itself.
- **No detection evasion.** No MAC spoofing helpers, no IDS/WIDS evasion, no
  stealth modes.
- **No mass targeting.** Active actions take one explicit, in-scope BSSID at a
  time; there is no "attack everything in range" mode.

## Legal disclaimer

This software is provided for authorized security testing and defensive
auditing only. Intercepting or interfering with wireless networks you do not own
or have explicit written permission to test is illegal in most jurisdictions
(for example under computer-misuse, wiretap, and radio-communications law).
You are solely responsible for obtaining authorization and complying with all
applicable laws and your engagement's rules. The authors accept no liability
for misuse. Authorized engagement only. Active actions require written
authorization.

## License

AirWarden is **proprietary — personal and authorized use only**. It is **not**
open source. You may use it for lawful, authorized security testing and for
private study and research. You may **not** copy, redistribute, modify-and-share,
or use it commercially **without prior written permission** from the copyright
holder. See [LICENSE](LICENSE) for the full terms.

Copyright © 2026 sudoxs. All rights reserved.
