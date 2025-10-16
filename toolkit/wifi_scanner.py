#!/usr/bin/env python3
"""
toolkit/wifi_scanner.py

Passive Wi-Fi network scanner (listens for Beacon / Probe Response frames)
Requires a Wi-Fi adapter in monitor mode and root privileges (Linux recommended).

Usage:
  sudo python toolkit/wifi_scanner.py --iface wlan0mon --timeout 30

Ethical: listen only on networks you own or are authorized to test.
"""

from scapy.all import *
import argparse
import time
from collections import defaultdict
from datetime import datetime
try:
    from tabulate import tabulate
    USE_TABULATE = True
except Exception:
    USE_TABULATE = False

# Map BSSID -> info
networks = {}

def parse_encryption(pkt):
    """
    Try to infer encryption: Open, WEP, WPA/WPA2/WPA3.
    We inspect RSN/WPA IE (information elements) and capability flags.
    """
    # default
    enc = "Open"
    if not pkt.haslayer(Dot11Elt):
        return enc
    # check for privacy bit in capabilities (this is rough)
    cap = pkt.sprintf("{Dot11Beacon:%Dot11Beacon.cap%}{Dot11ProbeResp:%Dot11ProbeResp.cap%}")
    if "privacy" in cap.lower():
        enc = "WEP?"  # may be WEP or higher; we'll refine below

    # iterate IEs
    elt = pkt.getlayer(Dot11Elt)
    ie = elt
    while ie:
        if ie.ID == 48:  # RSN (WPA2)
            return "WPA2/RSN"
        if ie.ID == 221 and b"WPA" in (ie.info or b""):
            return "WPA"
        # Some WPA3 networks use 802.11w / SAE; we may not detect precisely
        ie = ie.payload.getlayer(Dot11Elt)
        if not ie:
            break
    return enc

def handle_packet(pkt):
    """
    Called for every sniffed packet.
    We focus on Beacon (type=0, subtype=8) and Probe Response (subtype=5).
    """
    if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
        bssid = pkt[Dot11].addr3
        if not bssid:
            return
        ssid = "<hidden>"
        try:
            ssid = pkt[Dot11Elt].info.decode(errors="ignore")
            if ssid == "":
                ssid = "<hidden>"
        except Exception:
            ssid = "<hidden>"

        # signal/dBm (if Radiotap present)
        signal = None
        if pkt.haslayer(RadioTap) and hasattr(pkt[RadioTap], "dBm_AntSignal"):
            try:
                signal = pkt[RadioTap].dBm_AntSignal
            except Exception:
                signal = None

        # channel: from DS Parameter set (ID 3) or Radiotap channel
        channel = None
        try:
            elt = pkt.getlayer(Dot11Elt)
            # scan through IEs to find DS Parameter Set (ID=3)
            ie = elt
            while ie:
                if ie.ID == 3:
                    if len(ie.info) >= 1:
                        channel = ie.info[0]
                        break
                ie = ie.payload.getlayer(Dot11Elt)
                if not ie:
                    break
        except Exception:
            channel = None

        enc = parse_encryption(pkt)

        # collect supported rates (optional)
        rates = []
        try:
            ie = pkt.getlayer(Dot11Elt)
            while ie:
                if ie.ID == 1 or ie.ID == 50:  # Supported Rates / Extended Rates
                    try:
                        for r in ie.info:
                            # rate is value/2 in Mb/s
                            rates.append(str((r & 0xff) / 2))
                    except Exception:
                        pass
                ie = ie.payload.getlayer(Dot11Elt)
                if not ie:
                    break
        except Exception:
            pass

        now_ts = datetime.utcnow().isoformat() + "Z"
        # update networks dict
        entry = networks.get(bssid, {})
        entry.update({
            "bssid": bssid,
            "ssid": ssid,
            "last_seen": now_ts,
            "signal": signal,
            "channel": channel,
            "encryption": enc,
            "rates": rates
        })
        networks[bssid] = entry

def scan(iface: str, timeout: int = 30):
    """
    Run sniff for 'timeout' seconds on interface 'iface'.
    """
    print(f"[+] Starting passive Wi-Fi scan on {iface} for {timeout}s (root required).")
    start = time.time()
    try:
        sniff(iface=iface, prn=handle_packet, timeout=timeout, store=0)
    except PermissionError:
        print("[!] Permission error: run as root (sudo) and make sure interface is in monitor mode.")
        return
    except Exception as e:
        print(f"[!] Error while sniffing: {e}")
        return
    duration = time.time() - start
    print(f"[+] Scan complete ({duration:.1f}s). Found {len(networks)} networks.\n")
    return networks

def pretty_print(networks_dict):
    rows = []
    for b, info in networks_dict.items():
        rows.append([
            info.get("ssid"),
            b,
            info.get("channel"),
            info.get("signal"),
            info.get("encryption"),
            ",".join(sorted(set(info.get("rates") or []))) if info.get("rates") else ""
        ])
    headers = ["SSID", "BSSID", "Channel", "Signal(dBm)", "Encryption", "Rates(Mbps)"]
    if USE_TABULATE:
        print(tabulate(rows, headers=headers, tablefmt="github"))
    else:
        # fallback simple print
        print("\t".join(headers))
        for r in rows:
            print("\t".join(str(x) if x is not None else "-" for x in r))

def main():
    parser = argparse.ArgumentParser(description="Passive Wi-Fi scanner (Beacon/Probe responses). Lab-only.")
    parser.add_argument("--iface", required=True, help="Monitor-mode interface (e.g., wlan0mon)")
    parser.add_argument("--timeout", type=int, default=30, help="Scan duration in seconds (default 30)")
    parser.add_argument("--out", help="Optional JSON output file")
    args = parser.parse_args()

    nets = scan(args.iface, timeout=args.timeout)
    if not nets:
        print("[!] No networks collected.")
        return
    pretty_print(nets)
    if args.out:
        import json
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(list(nets.values()), f, indent=2)
        print(f"[+] Saved results to {args.out}")

if __name__ == "__main__":
    main()
