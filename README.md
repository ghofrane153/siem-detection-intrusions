
# Plateforme SIEM de Détection d'Intrusions

Capture réseau temps réel, détection par signatures et machine learning, 
centralisation des alertes via Wazuh + ELK.

## Stack
Scapy • Suricata • Wazuh • ELK • XGBoost • Tailscale • DVWA

## Architecture
- 2x Kali Linux (capteurs Suricata + Wazuh Agent)
- 1x Ubuntu Server (Wazuh Manager + ELK + DVWA)
- Réseau VPN Tailscale

## Fonctionnalités
- F1 — Sniffer réseau Python/Scapy
- F2 — 9 règles de détection Suricata
- F3 — Classification XGBoost (99% accuracy) sur NSL-KDD
- F4 — Dashboard centralisé Wazuh/Kibana
- F5 — Simulation et validation (Nmap, Hydra, SQLi, XSS)
