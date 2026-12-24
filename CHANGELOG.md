# Changelog

All notable changes to `airwarden` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **airodump-ng `*.log.csv` (sighting log) is now read** instead of crashing the
  parser. It has no header row and no channel column, so every AP comes back with
  `channel=None`; `inspect` lists it as CSV evidence, and `focus` will redirect
  to the sibling `<run>-01.csv` when one exists, or say plainly that no channel
  can be ranked without it.

### Fixed
- **`focus` crashed with a traceback on non-scan CSVs** (for example the
  `scan_wide-01.log.csv` that `ls -t scan_wide-*.csv | head -1` tends to pick).
  A `.log.csv` is now redirected to the sibling scan CSV or explained, a
  `.kismet.csv` gets a note, and an unreadable CSV exits cleanly with a one-line
  message and exit code `1` instead of a stack trace.
- **`guide`: phase numbering and missing post-connection phase.** The WEP branch
  emitted two `PHASE P4` blocks ("Connect with the WEP key" and "Use the
  connection"); the connect steps now live in one `P3` and the post phase is the
  single `P4`. The WPA2 branch had no post-connection phase at all even though its
  coverage table marked P1/P2/P3/P9 as `used`; it now ends with `P4` (gateway,
  host discovery, admin panel, isolation, decrypt, session reuse), so the
  instructions about where a value is consumed by the next step (PSK → `psk=`,
  gateway → `<GATEWAY>`, cookie → `<COOKIE>`) hold for the WPA2 path too.
- **EAPOL-Key parsing read the wrong offsets**, which is why a capture could contain
  a complete 4-way handshake and still report none. `bytes(frame[EAPOL].payload)`
  starts at `key_descriptor_type`, not at the EAPOL header, so `key_info`,
  `replay_counter`, `nonce` and the PMKID KDE were all shifted and message
  classification always fell through to `None`. Parsing now lives in one module
  (`airwarden/eapol.py`) with the correct layout, and handshake completeness uses
  replay-counter pairing (M1+M2 or M3+M4) instead of "any two of four frames".
- **Key-info bit masks were one bit off** (`Key ACK`/`Key MIC`/`Secure`/`Install`),
  so pairwise M3 (`0x13ca`) was misread.
- **WPA2/WPA3 APs could be reported as `open` or `WEP`**: the Privacy bit was never
  consulted, and information elements behind a malformed one were lost because
  Scapy resynchronises on the declared structure rather than the declared length.
  Elements are now walked as strict TLVs from the frame bytes; PMF detection also
  accepts `MFPR` as well as `MFPC`.
- **Hidden SSIDs stayed `<hidden>`** after a later probe response revealed the real
  name (both the pcap and the live paths).
- **Anonymous MSCHAPv2 hits**: the tshark query matched every EAP frame, so a plain
  EAP-Identity exchange was reported as an MSCHAPv2 challenge/response.
- **CSV export could emit spreadsheet formulas** when an SSID started with `=`,
  `+`, `-` or `@`.
- `analyze_frames` materialises its input, so a generator is no longer consumed by
  the first pass and empty for the rest.

### Added
- **`airwarden focus CSV`** — reads the broad first-scan airodump-ng CSV and says
  where to point the radio: channels are scored by what can actually be done there
  (open > WEP > WPS > WPA2 with clients > SAE-only > enterprise), the APs on each
  channel are ranked with the reason, and the exact `airodump-ng --band bg|a -c N -w
  <stem>-cN <iface>` command is printed with the band flag and a per-channel file
  stem. Unserved SSIDs that clients probe are surfaced as the hostile-portal /
  captive-portal phishing lead. `--top`, `--iface`, `--workdir`, `--json`.
- **`airwarden guide FILES...`** — builds the step-by-step, terminal-by-terminal
  attack plan for one target from the per-channel `.cap`/`.csv`: a plain-language
  `WHAT WE KNOW` block, the four terminals (`T1` capture, `T2` injection, `T3`
  second adapter in managed mode, `T4` offline), phases of steps with BSSID /
  channel / SSID / client MAC / interface / workdir already substituted, what each
  command is for, the expected output and what to do when it does not appear, then
  `ALTERNATIVES` for the fallback paths and a `TECHNIQUE COVERAGE` table over all
  57 techniques. Branch-specific paths: open/hidden SSID (A0–A5), WEP (B1–B5),
  WPA2-PSK with PMKID, WPS Pixie Dust / PIN, rogue AP, decrypt + cookies (C1–C12),
  WPA3 transition downgrade and online-only SAE (D1–D5), 802.1X — MD5, GTC
  downgrade, PEAP/TTLS rogue AP, TLS relay, air-hammer, EAP_buster, IMSI reading
  (E1–E14), OWE (F1), post-connection MitM — Bettercap ARP spoof, SSL strip, DNS
  spoof, mitmproxy, BeEF, session reuse (P1–P9), nzyme WIDS (G1), and the phishing
  paths — hostile portal (E8), captive portal (E9), cloned login page (E10),
  Evilginx (E11) — offered when a client probes an SSID no AP serves
  (`--probed-ssid`, or auto-detected) or on the enterprise branch. `--bssid`,
  `--ssid`, `--iface`, `--iface2`, `--wordlist`, `--workdir`, `--eap` (repeatable;
  otherwise read from the capture), `--probed-ssid`, `-o/--out`, `--json`. Advisory
  only — the plan is printed, never executed; remaining unknowns are `<PLACEHOLDER>`.
- **Technique catalogue** (`airwarden/techniques.py`): 57 numbered techniques
  (R1–R4, A0–A5, B1–B5, C1–C12, D1–D5, E1–E14, F1, P1–P9, G1) with branch, trigger
  condition, tools and one-line summary; `guide`'s coverage table and `focus` branch
  labels are driven from it.
- **CSV / `iw` per-AP SSID and channel now reach the case inventory**: file facts
  gained `ap_ssid` / `ap_channel` maps, so `inspect`/`guide` know the SSID and
  channel of an AP even when the evidence is only a `.csv` or an `iw dev scan` dump.
- **`airwarden inspect`** — evidence triage for any mix of `.cap`/`.pcap`/`.pcapng`,
  airodump-ng `.csv` and `iw dev scan` dumps. Per file it reports the **channel
  scope** (`single_channel` … `multi_radio`, from channel share, change rate,
  median dwell, and simultaneous multi-channel reception), the **relation** verdict
  between files (`related` / `likely_related` / `uncertain` / `unrelated`, with a
  warning when matching filenames hide non-matching contents), **cross-file
  duplicates** (bssid / ssid / client), a ranked target, and a ready command plan
  with BSSID/channel/client/filenames already substituted and each step tagged
  `passive` / `active` / `intrusive`. `--template` fills a pasted cheat sheet
  (`<BSSID>`, `<CH>`, `<CLIENT_MAC>`, `<iface>`, `<file>`, `<BSSID_FILE>`, `{{...}}`)
  and reports what it could not know instead of guessing; `--watch` follows files a
  capture is still writing and prints only new observations; `--out` writes the
  whole case as JSON. New modules `capture_profile`, `file_facts`, `playbook`,
  `case`; documented in the README.
- **`airwarden relate A B`** — one-line verdict on whether two evidence files come
  from the same run, with the individual signals and their scores.
- **Live follow mode** for `airwarden survey` (`--follow` / `-f`): keep running
  and poll the inputs for new data, reporting findings as they appear with smart
  **deduplication**. Each finding has a stable key
  `(finding_type, bssid, client_mac, evidence_hash)` (frame number excluded), so
  repeats collapse onto the first occurrence while the count climbs. New flags:
  `--interval`, `--show-duplicates` / `--hide-duplicates` (default hide), and
  `--duplicate-threshold`. The console shows a timestamp per line, a `[×N]`
  repetition marker with `--show-duplicates`, a per-poll `+N new / M suppressed`
  summary when hiding, and a session summary on `Ctrl-C`. The CSV tailer reads
  only newly appended complete lines, buffers a partial last line, and restarts
  on truncation/rotation without losing seen APs (`scan_ingestor.IncrementalScan`).
  The JSON report gains `count` / `first_seen` / `last_seen` / `duplicate` /
  `duplicate_of` / `sample_frame` on every finding plus a top-level `session`
  block; the one-shot `survey` JSON carries the same `findings` + `session`
  blocks (`follow_mode: false`). New module `airwarden/follow.py`; documented in
  [`docs/follow-mode.md`](docs/follow-mode.md). Still passive and advisory only —
  no active action is performed.
- **Passive enumeration pipeline** and the `airwarden survey` command, built from
  five modules: `scan_ingestor` (parse airodump-ng CSV and `iw dev scan` into a
  normalized AP/client model), `pcap_extractor` (tshark/scapy evidence extraction —
  HTTP creds/cookies/Basic-auth, EAP identities/types, TLS cert subjects, EAP-MD5,
  MSCHAPv2/NetNTLMv2, IMSI, probes, deauth/disassoc, handshake/PMKID — each with a
  frame number and an exact Wireshark display filter, no secret values dumped),
  `handshake_detector` (handshake/PMKID presence per BSSID/client pair, no
  cracking), `attack_mapper` (an advisory applicability matrix per AP: category,
  priority, reason, preconditions, missing evidence — advisory only, no execution),
  and `audit_report` (combined per-AP CLI + JSON report). Example inputs and a
  sample output live in `examples/`.
- **Confirmed vs. potential states** (`airwarden/state.py`): every finding is labelled
  `confirmed` (the network is vulnerable now) or `potential` (vulnerable only if a
  condition/attack is met), with the triggering condition spelled out. New conditional
  findings make the "potential" case explicit per category: `PSK_OFFLINE_IF_CAPTURED`
  (WPA/WPA2 with no captured handshake), `SAE_ONLINE_ONLY` (WPA3), `OWE_EVIL_TWIN`
  (Enhanced Open — now detected), and `ENTERPRISE_ROGUE_AP` (802.1X). The report shows a
  "Potential (conditional) vulnerabilities" table and confirmed/potential counts; JSON
  carries `state` and `condition` on each finding.
- **Exposure / data-leak classification** (`airwarden/exposure.py`): every finding is
  tagged with what leaked (identity, key-material, credential, session cookie,
  plaintext data, or a weakness), where it came from, and how abusable it is. The
  report and CLI show an exposure summary, and JSON carries per-AP `exposures`.
- **Layer-7 cleartext exposure** (`airwarden/http_exposure.py`): on open (or
  decrypted) captures, cleartext HTTP is flagged — credential POSTs
  (`HTTP_CREDENTIAL`), session cookies (`HTTP_COOKIE`), and Basic-auth
  (`HTTP_BASIC_AUTH`) — reported by host and field/cookie name. Secret values are
  never dumped. Encrypted (WPA2/WPA3) traffic is ciphertext, so this only fires on
  open networks or a capture already decrypted with a known PSK.
- **More passive detections**, all from the same 802.11 capture:
  - WPA3/WPA2 **transition mode** (SAE + PSK advertised) → `WPA3_DOWNGRADE_POSSIBLE`,
    and the advisor now recommends a single-client downgrade deauth for it.
  - **Enterprise EAP** insight: methods offered (`ENTERPRISE_EAP`), weak methods such
    as MD5/LEAP/GTC (`WEAK_EAP`), and cleartext identity leaks (`EAP_IDENTITY_LEAK`).
  - **Disassociation** frames (subtype 10) now count toward the disconnect-flood
    finding alongside deauth (subtype 12).
  - **Probe-request / evil-twin** intel: the SSIDs clients search for, and which of
    them no AP in range beacons (evil-twin bait), in the report and the CLI.
  - Encryption labelling now picks the strongest AKM, so a transition BSSID is
    reported as WPA3 rather than being mistaken for WPA2.
- **Live capture mode** (`airwarden live`): passively sniff a monitor-mode
  interface and run the full detection pipeline in real time, with a table that
  refreshes as frames arrive. Supports fixed-channel or `--hop` channel sweeping,
  a `--duration` limit, and writing the report and/or the raw pcap on exit. A new
  streaming `LiveAnalyzer` (`airwarden/live_analyzer.py`) shares one detection
  engine with the file path, so a live session and the pcap it writes yield
  identical findings. It only receives frames and never transmits.
- **Active follow-up advisory** (`airwarden/advisor.py`): for each access point,
  `analyze` now describes the single authorized follow-up action that would reveal
  the most information — a clientless PMKID request, or a single-client targeted
  deauth on a named BSSID/channel — with the reason and the authorization it
  requires. Rendered as a terminal table, an HTML "Active follow-up
  recommendations" section, and per-AP JSON (`active_recommendation`). Advice only;
  `analyze` transmits nothing.
- `--version` flag.
- Platform-support matrix and a Quickstart in the README, plus `pipx` install
  instructions.

### Changed
- README refreshed: removed the stale "everything is a stub" build-status note and
  documented the implemented passive pipeline.

## [0.1.0]

### Added
- Initial `airwarden` package: passive pcap analysis, scan-type classification,
  per-AP inventory and risk scoring, JSON/CSV/HTML reports, an authorization gate,
  and a gated single-target Bettercap client.
