"""
sniffer.py
==========
Sniffer reseau base sur Scapy - F1 du projet SIEM.
Capture les paquets IP/TCP/UDP/ICMP en temps reel et affiche :
adresses IP src/dst, ports, protocole, taille des paquets, flags TCP.

Usage:
    sudo python3 sniffer.py -i tailscale0
    sudo python3 sniffer.py            (capture sur toutes les interfaces)
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
import sys

interface = sys.argv[2] if len(sys.argv) > 2 and sys.argv[1] == "-i" else None


def analyser_paquet(paquet):
    if not paquet.haslayer(IP):
        return

    ip = paquet[IP]
    protocole = ""
    info_extra = ""

    if paquet.haslayer(TCP):
        tcp = paquet[TCP]
        protocole = "TCP"
        flags = []
        if tcp.flags.S: flags.append("SYN")
        if tcp.flags.A: flags.append("ACK")
        if tcp.flags.F: flags.append("FIN")
        if tcp.flags.R: flags.append("RST")
        if tcp.flags.P: flags.append("PSH")
        info_extra = f"port {tcp.sport} -> {tcp.dport} | flags: {'+'.join(flags) if flags else '-'}"

    elif paquet.haslayer(UDP):
        udp = paquet[UDP]
        protocole = "UDP"
        info_extra = f"port {udp.sport} -> {udp.dport}"

    elif paquet.haslayer(ICMP):
        protocole = "ICMP"
        info_extra = f"type={paquet[ICMP].type}"

    else:
        protocole = str(ip.proto)
        info_extra = ""

    taille = len(paquet)
    heure = datetime.now().strftime("%H:%M:%S")

    print(f"[{heure}] {protocole:<5} | {ip.src:<15} -> {ip.dst:<15} | {taille:>4} bytes | {info_extra}")


iface_msg = f"interface {interface}" if interface else "toutes les interfaces"
print(f"=== Sniffer demarre sur {iface_msg} - Ctrl+C pour arreter ===\n")
sniff(iface=interface, prn=analyser_paquet, store=False)
