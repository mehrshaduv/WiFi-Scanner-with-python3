#!/usr/bin/env python3
import os
import time
import csv
import threading
import requests
from scapy.all import sniff, wrpcap, Dot11, Dot11Elt, RadioTap
from rich.console import Console
from rich.table import Table
from rich import box

# --- Config ---
INTERFACE = "wlan0mon"
CAP_FILE = "wifi_capture.cap"
CSV_FILE = "wifi_networks.csv"
OUI_TXT = "oui.txt"
OUI_URL = "https://standards-oui.ieee.org/oui/oui.txt"
REFRESH_INTERVAL = 1.0
CHANNEL_HOP_DELAY = 0.5
CHANNELS = list(range(1, 14))

packets = []
networks = {}
stop_hopping = False
console = Console()

# --- OUI ---
def download_oui_file(path=OUI_TXT):
    try:
        console.print("[yellow][*] Downloading OUI database...[/yellow]")
        resp = requests.get(OUI_URL, timeout=10)
        resp.raise_for_status()
        with open(path, "w", encoding="utf-8", errors="ignore") as f:
            f.write(resp.text)
        console.print(f"[green][+] OUI database saved to '{path}'.[/green]")
        return True
    except Exception as e:
        console.print(f"[red][!] OUI DB download failed: {e}[/red]")
        return False

def load_oui_map(path=OUI_TXT):
    oui = {}
    if not os.path.exists(path):
        if not download_oui_file(path):
            return oui
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "(hex)" in line:
                    parts = line.split()
                    hex_oui = parts[0].strip()
                    vendor = " ".join(parts[2:]).strip()
                    norm = hex_oui.replace("-", ":").upper()
                    oui[norm] = vendor
    except Exception as e:
        console.print(f"[red][!] OUI file read error: {e}[/red]")
    return oui

OUI_MAP = load_oui_map()

def vendor_lookup(mac):
    if not mac:
        return "Unknown"
    prefix = mac.upper()[0:8]
    return OUI_MAP.get(prefix, "Unknown")

# --- Helpers ---
def get_signal(pkt):
    try:
        if pkt.haslayer(RadioTap) and hasattr(pkt[RadioTap], "dBm_AntSignal"):
            return pkt[RadioTap].dBm_AntSignal
    except:
        pass
    if hasattr(pkt, "dBm_AntSignal"):
        return pkt.dBm_AntSignal
    return "N/A"

def get_channel(pkt):
    try:
        elt = pkt.getlayer(Dot11Elt)
        while elt:
            if getattr(elt, "ID", None) == 3 and elt.info:
                return ord(elt.info) if isinstance(elt.info, bytes) else int(elt.info)
            elt = elt.payload.getlayer(Dot11Elt)
    except:
        pass
    return "N/A"

# --- Packet handler ---
def packet_handler(pkt):
    global packets, networks
    packets.append(pkt)
    if pkt.haslayer(Dot11) and pkt.type == 0 and pkt.subtype == 8:
        bssid = pkt.addr2
        ssid = pkt.info.decode(errors="ignore") if pkt.info else "<Hidden>"
        signal = get_signal(pkt)
        channel = get_channel(pkt)
        vendor = vendor_lookup(bssid)
        if bssid not in networks:
            networks[bssid] = {
                "SSID": ssid,
                "BSSID": bssid,
                "Channel": channel,
                "Signal": signal,
                "Packets": 1,
                "Vendor": vendor
            }
        else:
            networks[bssid]["Packets"] += 1
            if isinstance(signal, int):
                old_sig = networks[bssid]["Signal"]
                if old_sig == "N/A" or (isinstance(old_sig, int) and signal > old_sig):
                    networks[bssid]["Signal"] = signal

# --- Channel Hopper ---
def channel_hopper():
    global stop_hopping
    ch_index = 0
    while not stop_hopping:
        channel = CHANNELS[ch_index]
        os.system(f"iwconfig {INTERFACE} channel {channel} >/dev/null 2>&1")
        time.sleep(CHANNEL_HOP_DELAY)
        ch_index = (ch_index + 1) % len(CHANNELS)

# --- Display ---
def display_table():
    os.system("clear")
    table = Table(title="Mehrshad_UV | WiFi Scanner with python", box=box.DOUBLE_EDGE, show_lines=True)
    table.add_column("SSID", style="cyan", no_wrap=True)
    table.add_column("BSSID", style="magenta")
    table.add_column("Channel", style="yellow")
    table.add_column("Signal (dBm)", justify="right")
    table.add_column("Packets", justify="right", style="white")
    table.add_column("Vendor", style="blue")

    def sort_key(item):
        v = item[1]
        sig = v.get("Signal", "N/A")
        return (-sig if isinstance(sig, int) else 0, -v["Packets"])

    for _, net in sorted(networks.items(), key=sort_key):
        sig_val = net["Signal"]
        if isinstance(sig_val, int):
            if sig_val > -50:
                sig_str = f"[green]{sig_val}[/green]"
            elif sig_val > -70:
                sig_str = f"[yellow]{sig_val}[/yellow]"
            else:
                sig_str = f"[red]{sig_val}[/red]"
        else:
            sig_str = str(sig_val)

        table.add_row(
            net["SSID"],
            net["BSSID"],
            str(net["Channel"]),
            sig_str,
            str(net["Packets"]),
            f"[blue]{net['Vendor']}[/blue]"
        )
    console.print(table)
    console.print("[bold green]Press Ctrl+C to stop and save data.[/bold green]")

# --- Save CSV ---
def save_csv():
    with open(CSV_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["SSID", "BSSID", "Channel", "Signal", "Packets", "Vendor"])
        writer.writeheader()
        for net in networks.values():
            writer.writerow(net)

# --- Main ---
def main():
    global stop_hopping
    console.print(f"[bold green][+] Starting live scan on '{INTERFACE}' with channel hopping...[/bold green]")
    console.print("[yellow][*] Ensure your interface is in monitor mode.[/yellow]")

    hopper_thread = threading.Thread(target=channel_hopper)
    hopper_thread.daemon = True
    hopper_thread.start()

    start_time = time.time()
    try:
        while True:
            sniff(iface=INTERFACE, prn=packet_handler, store=False, timeout=1)
            # if time.time() - start_time >= REFRESH_INTERVAL:
            #     display_table()
            #     start_time = time.time()
            display_table()
            time.sleep(REFRESH_INTERVAL)

    except KeyboardInterrupt:
        stop_hopping = True
        hopper_thread.join(timeout=1)
        console.print("\n[red][!] Stopping scan... Saving files.[/red]")
        wrpcap(CAP_FILE, packets)
        save_csv()
        console.print(f"[green][+] Packets saved to: {CAP_FILE}[/green]")
        console.print(f"[green][+] Networks list saved to: {CSV_FILE}[/green]")

if __name__ == "__main__":
    main()
