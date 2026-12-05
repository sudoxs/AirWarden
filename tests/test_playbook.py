"""Tests for the command playbook and cheat-sheet placeholder filling."""

from __future__ import annotations

from airwarden.playbook import (
    ACTIVE,
    INTRUSIVE,
    PASSIVE,
    Target,
    build_commands,
    build_values,
    canonical_of,
    fill_template,
)

BSSID = "f0:9f:c2:6a:88:26"
CLIENT = "ba:49:a9:53:a1:8c"
CLIENT2 = "ba:49:a9:53:a1:8d"


def _commands(target: Target, **kwargs):
    return build_commands(target, iface="wlan0mon", **kwargs)


def _find(commands, tool: str):
    return [c for c in commands if c.tool == tool]


def test_capture_is_locked_to_the_target_channel() -> None:
    cmds = _commands(Target(BSSID, "Corp Net", 6, "wpa2"))
    airodump = _find(cmds, "airodump-ng")[0]
    assert "-c 6 " in airodump.command
    assert f"--bssid {BSSID}" in airodump.command
    assert airodump.requires_monitor is True
    # The adapter channel is set before anything that needs it.
    iw = _find(cmds, "iw")[0]
    assert iw.command == "sudo iw dev wlan0mon set channel 6"
    assert all(c.risk == PASSIVE for c in (airodump, iw))


def test_capture_that_only_covered_one_channel_is_widened_first() -> None:
    cmds = _commands(Target(BSSID, "Corp Net", 6, "wpa2"), capture_locked=True)
    assert cmds[0].tool == "airodump-ng"
    assert "--band abg" in cmds[0].command
    assert "wide" in cmds[0].command


def test_handshake_target_gets_offline_pipeline() -> None:
    target = Target(BSSID, "Corp Net", 6, "wpa2", clients=[CLIENT], handshake=True)
    cmds = _commands(target, pcap="/cases/scan-01.cap")

    convert = _find(cmds, "hcxpcapngtool")[0]
    assert "/cases/scan-01.cap" in convert.command
    assert ".hc22000" in convert.command

    crack = _find(cmds, "hashcat")[0]
    assert "-m 22000" in crack.command
    assert crack.risk == PASSIVE  # offline: no traffic to the AP

    decrypt = _find(cmds, "airdecap-ng")[0]
    assert "-e 'Corp Net'" in decrypt.command  # SSID with a space is quoted
    assert "'<PSK>'" in decrypt.command  # unknown secret stays a placeholder

    # A captured handshake must not trigger a deauth or PMKID hunt.
    assert not _find(cmds, "hcxdumptool")


def test_target_without_material_gets_pmkid_then_targeted_deauth() -> None:
    target = Target(BSSID, "corp-net", 6, "wpa2", clients=[CLIENT])
    cmds = _commands(target)
    pmkid = _find(cmds, "hcxdumptool")[0]
    assert f"--filterlist_ap={BSSID}" in pmkid.command
    deauth = _find(cmds, "aireplay-ng")[0]
    assert deauth.risk == INTRUSIVE
    assert f"-c {CLIENT}" in deauth.command
    assert "--deauth 5" in deauth.command  # targeted, not a flood


def test_pmf_target_downgrades_the_pmkid_hunt_and_says_why() -> None:
    plain = _find(_commands(Target(BSSID, "corp-net", 6, "wpa2")), "hcxdumptool")[0]
    pmf = _find(
        _commands(Target(BSSID, "corp-net", 6, "wpa2", pmf=True)), "hcxdumptool"
    )[0]
    assert plain.risk == INTRUSIVE
    assert pmf.risk == ACTIVE
    assert "PMF is advertised" in pmf.note
    # A deauth is still intrusive either way, so it must not be silently softened.
    pmf_deauth = _find(
        _commands(Target(BSSID, "corp-net", 6, "wpa2", clients=[CLIENT], pmf=True)),
        "aireplay-ng",
    )[0]
    assert pmf_deauth.risk == INTRUSIVE


def test_client_less_target_waits_instead_of_flooding() -> None:
    cmds = _commands(Target(BSSID, "corp-net", 6, "wpa2"))
    step = _find(cmds, "aireplay-ng")[0]
    assert step.risk == PASSIVE
    assert "--deauth" not in step.command


def test_wep_and_wps_targets_get_their_own_commands() -> None:
    wep = _commands(Target(BSSID, "old-net", 1, "wep"))
    assert "--arpreplay" in _find(wep, "aireplay-ng")[0].command
    assert "-b " + BSSID in _find(wep, "aircrack-ng")[0].command

    wps = _commands(Target(BSSID, "corp-net", 6, "wpa2", wps=True))
    assert "-c 6" in _find(wps, "wash")[0].command
    assert _find(wps, "reaver")[0].risk == INTRUSIVE


def test_open_network_uses_the_capture_for_cleartext() -> None:
    cmds = _commands(Target(BSSID, "Cafe", 11, "open"), pcap="cafe.cap")
    tshark = _find(cmds, "tshark")[0]
    assert "http.request" in tshark.command
    assert "cafe.cap" in tshark.command


def test_wpa3_only_target_explains_there_is_no_offline_path() -> None:
    cmds = _commands(Target(BSSID, "corp-net", 6, "wpa3"))
    assert any("no offline path" in c.tool for c in cmds)
    assert not _find(cmds, "hashcat")


def test_commands_never_leave_a_machine_placeholder_behind() -> None:
    target = Target(BSSID, "Corp Net", 6, "wpa2", clients=[CLIENT], handshake=True)
    text = "\n".join(c.command for c in _commands(target, pcap="scan.cap"))
    for leftover in ("<BSSID>", "<CH>", "<CHANNEL>", "<file>", "<iface>"):
        assert leftover not in text


def test_values_only_contain_what_was_observed() -> None:
    target = Target(BSSID, "corp-net", 6, "wpa2", clients=[CLIENT, CLIENT2], handshake=True)
    values = build_values(target, iface="wlan0mon", pcap="scan-01.cap", csv_path="scan-01.csv")
    assert values["bssid"] == BSSID
    assert values["channel"] == "6"
    assert values["client"] == CLIENT
    assert values["client2"] == CLIENT2
    assert values["pcap"] == "scan-01.cap"
    assert "bssid_file" not in values  # never guessed


def test_cheatsheet_placeholders_are_filled_from_facts() -> None:
    target = Target(BSSID, "corp-net", 6, "wpa2", clients=[CLIENT])
    values = build_values(target, iface="wlan0mon", pcap="scan-01.cap")

    sheet = (
        "airodump-ng -c <CH> --bssid <BSSID> -w dump <iface>\n"
        "aireplay-ng --deauth 5 -a <BSSID> -c <CLIENT_MAC> <iface>\n"
        "hcxdumptool -i <iface> -o pmkid.pcapng\n"
        "airdecap-ng -e <SSID_TARGET> -p '<PSK>' <file>\n"
        "hashcat -m 22000 <file>.hc22000 <MAC>\n"
    )
    result = fill_template(sheet, values)

    assert "-c 6 --bssid f0:9f:c2:6a:88:26" in result.text
    assert f"-c {CLIENT} wlan0mon" in result.text
    assert "-e corp-net" in result.text
    assert "<PSK>" in result.text  # no PSK was observed, so it stays empty
    assert result.missing == ["<MAC>", "<PSK>"]
    assert result.filled["<BSSID>"] == BSSID


def test_braced_placeholders_use_the_same_aliases() -> None:
    result = fill_template("airodump-ng {{bssid_legit}}", {"bssid": BSSID})
    assert result.text == f"airodump-ng {BSSID}"
    assert result.complete


def test_bytesid_file_and_other_client_aliases() -> None:
    values = build_values(
        Target(BSSID, "corp-net", 6, "wpa2", clients=[CLIENT, CLIENT2]),
        bssid_file="bssids.txt",
    )
    result = fill_template("hcxdumptool --filterlist_ap=<BSSID_FILE>,<other_client>", values)
    assert result.text == f"hcxdumptool --filterlist_ap=bssids.txt,{CLIENT2}"
    assert canonical_of("<CHANNEL>") == "channel"
    assert canonical_of("{{BSSID_LEGIT}}") == "bssid"
