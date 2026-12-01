# 🛡️ Plateforme SIEM de détection d'intrusions

Plateforme de supervision de la sécurité qui **capture le trafic réseau en temps réel**, **détecte les attaques** par signatures (Suricata) et par **machine learning** (XGBoost), puis **centralise les alertes** dans un tableau de bord Wazuh / Kibana.

Le projet a été validé dans un laboratoire isolé, avec des attaques simulées (scan de ports, force brute, injection SQL, XSS, SYN flood) contre une application web volontairement vulnérable (DVWA).

---

## 🎯 Objectifs

- Mettre en place une chaîne complète de détection : **collecte → détection → centralisation → visualisation**
- Combiner deux approches complémentaires : **règles de signatures** (attaques connues) et **machine learning** (classification du type d'attaque)
- Valider la détection sur des **scénarios d'attaque réalistes**

---

## 🏗️ Architecture

```
        ┌──────────────────────┐          ┌──────────────────────┐
        │   Kali Linux #1      │          │   Kali Linux #2      │
        │  Suricata (IDS)      │          │  Suricata (IDS)      │
        │  Agent Wazuh         │          │  Agent Wazuh         │
        │  Sniffer Scapy       │          │  Outils d'attaque    │
        └──────────┬───────────┘          └──────────┬───────────┘
                   │     Réseau privé VPN Tailscale (tailscale0)     │
                   └───────────────────┬─────────────────────┘
                                       ▼
                    ┌──────────────────────────────────────┐
                    │           Ubuntu Server              │
                    │  Wazuh Manager (corrélation)         │
                    │  ELK : Elasticsearch, Logstash,      │
                    │        Kibana (stockage, tableaux)   │
                    │  DVWA (application web vulnérable)   │
                    └──────────────────────────────────────┘
```

| Machine           | Rôle                                                                       |
| ----------------- | -------------------------------------------------------------------------- |
| 2 × Kali Linux    | Capteurs réseau (Suricata + agent Wazuh) et génération des attaques        |
| 1 × Ubuntu Server | Wazuh Manager, pile ELK et application cible DVWA                          |
| Tailscale         | Réseau privé chiffré entre les trois machines (`HOME_NET = 100.64.0.0/10`) |

---

## 🧰 Stack technique

| Domaine                   | Outils                                             |
| ------------------------- | -------------------------------------------------- |
| Capture réseau            | Python, Scapy                                      |
| Détection par signatures  | Suricata                                           |
| SIEM et corrélation       | Wazuh (manager + agents)                           |
| Stockage et visualisation | Elasticsearch, Logstash, Kibana                    |
| Machine learning          | XGBoost, scikit-learn, Pandas, NumPy (jeu NSL-KDD) |
| Réseau                    | Tailscale (VPN)                                    |
| Cible de test             | DVWA                                               |
| Outils d'attaque          | Nmap, Hydra, injections SQL et XSS                 |

---

## ⚙️ Fonctionnalités

### F1 — Sniffer réseau (`sniffer.py`)

Capture des paquets IP / TCP / UDP / ICMP en temps réel avec Scapy. Affiche pour chaque paquet : adresses source et destination, ports, protocole, taille et flags TCP (SYN, ACK, FIN, RST, PSH).

### F2 — Détection par signatures (`local.rules`)

9 règles Suricata personnalisées :

| SID     | Détection                         | Principe                                      |
| ------- | --------------------------------- | --------------------------------------------- |
| 1000001 | Scan de ports SYN (Nmap)          | ≥ 20 paquets SYN en 3 s depuis la même source |
| 1000002 | Force brute SSH                   | ≥ 5 connexions au port 22 en 60 s             |
| 9000001 | Ping ICMP                         | Test de connectivité                          |
| 1000004 | Injection SQL (`' OR`)            | Motif dans l'URI HTTP                         |
| 1000005 | DoS SYN flood                     | ≥ 100 paquets SYN en 5 s                      |
| 1000006 | Injection SQL (`UNION SELECT`)    | Motif dans l'URI HTTP                         |
| 1000007 | XSS (`<script>`)                  | Motif dans l'URI HTTP                         |
| 1000008 | XSS (`onerror=`)                  | Motif dans l'URI HTTP                         |
| 1000009 | Force brute HTTP (connexion DVWA) | ≥ 5 requêtes POST sur `/login.php` en 10 s    |

### F3 — Classification des attaques par machine learning (`train.py`)

Modèle **XGBoost multiclasse** entraîné sur **NSL-KDD** pour classer le trafic en 5 catégories : **normal, DoS, Probe, R2L, U2R**.

- Encodage des variables catégorielles par `LabelEncoder`, sauvegardé pour être réutilisé à l'identique en temps réel
- Découpage stratifié 80 % / 20 %
- Entraînement accéléré sur GPU (CUDA), avec repli possible sur CPU

### F3 bis — Prédiction en temps réel (`eve_to_kdd.py`)

Lecture en continu des alertes Suricata (`eve.json`) et transformation de chaque événement en **vecteur de 41 caractéristiques au format KDD** :

- caractéristiques de flux : durée, octets envoyés et reçus, protocole, service, état de connexion ;
- caractéristiques statistiques recalculées par **fenêtres glissantes** : connexions des 2 dernières secondes et 100 dernières connexions vers le même hôte.

Le modèle prédit ensuite la catégorie d'attaque avec un **niveau de confiance** et un code couleur (🔴 attaque avec confiance > 85 %, 🟡 attaque possible, 🟢 normal).

### F4 — Tableau de bord centralisé (Wazuh / Kibana)

Les alertes Suricata sont remontées par les agents Wazuh vers le manager, puis visualisées dans Kibana.

### F5 — Simulation et validation

Lancement d'attaques réelles contre DVWA pour vérifier que chaque scénario est bien détecté et remonté dans le tableau de bord.

---

## 🧪 Scénarios d'attaque et résultats de détection

| Attaque                              | Outil             | Règle déclenchée | Résultat    |
| ------------------------------------ | ----------------- | ---------------- | ----------- |
| Scan de ports                        | Nmap              | 1000001          | ✅ Détectée |
| Force brute SSH                      | Hydra             | 1000002          | ✅ Détectée |
| Force brute sur la page de connexion | Hydra             | 1000009          | ✅ Détectée |
| Injection SQL                        | Navigateur / DVWA | 1000004, 1000006 | ✅ Détectée |
| XSS                                  | Navigateur / DVWA | 1000007, 1000008 | ✅ Détectée |
| SYN flood                            | —                 | 1000005          | ✅ Détectée |

---

## 📊 Résultats du modèle

Évaluation sur les **20 % de KDDTrain+ mis de côté** (découpage stratifié, `random_state=42`) :

| Métrique          | Valeur        |
| ----------------- | ------------- |
| Accuracy          | 99 %          |
| Précision (macro) | _à compléter_ |
| Rappel (macro)    | _à compléter_ |
| F1-score (macro)  | _à compléter_ |

> Les valeurs détaillées par classe sont affichées par `train.py` (`classification_report`).

---

## 🖼️ Captures d'écran

| Tableau de bord Kibana               | Alertes Wazuh                    | Prédiction en temps réel                      |
| ------------------------------------ | -------------------------------- | --------------------------------------------- |
| ![Kibana](docs/dashboard-kibana.png) | ![Wazuh](docs/alertes-wazuh.png) | ![Prédiction](docs/prediction-temps-reel.png) |

---

## 🚀 Installation et utilisation

### 1. Prérequis

- Trois machines (2 × Kali Linux, 1 × Ubuntu Server) reliées par **Tailscale**
- Sur Ubuntu : **Wazuh Manager**, pile **ELK** et **DVWA**
- Sur Kali : **Suricata** et l'**agent Wazuh**

### 2. Règles Suricata

Copier `local.rules` dans le dossier des règles de Suricata, définir `HOME_NET` sur `100.64.0.0/10` et l'interface d'écoute sur `tailscale0`, puis redémarrer Suricata.

### 3. Dépendances Python

```bash
pip install -r requirements.txt
```

### 4. Sniffer

```bash
sudo python3 sniffer.py -i tailscale0
```

### 5. Entraînement du modèle

Télécharger le jeu **NSL-KDD** sur le site de l'Université du Nouveau-Brunswick (UNB), placer `KDDTrain+.txt` dans le dossier du projet, puis :

```bash
python3 train.py
```

Le script produit le modèle `xgb_gpu_kdd.json` et les encodeurs `le_protocol.pkl`, `le_service.pkl`, `le_flag.pkl`.

### 6. Prédiction en temps réel

```bash
python3 eve_to_kdd.py --model xgb_gpu_kdd.json --eve /var/log/suricata/eve.json
```

---

## 📁 Structure du dépôt

```
siem-detection-intrusions/
├── sniffer.py          # F1 – Capture réseau (Scapy)
├── local.rules         # F2 – 9 règles de détection Suricata
├── train.py            # F3 – Entraînement du modèle XGBoost sur NSL-KDD
├── eve_to_kdd.py       # F3 bis – Prédiction temps réel à partir des alertes Suricata
├── requirements.txt    # Dépendances Python
├── docs/               # Captures d'écran
└── README.md
```

---

## 🔭 Limites et améliorations possibles

- **Évaluation :** le score est mesuré sur une partie de KDDTrain+. Une évaluation sur **KDDTest+**, qui contient des attaques absentes de l'entraînement, ou sur un jeu plus récent comme **CIC-IDS2017**, serait plus réaliste.
- **Caractéristiques approchées :** certaines caractéristiques KDD liées au contenu (tentatives de connexion échouées, accès root…) ne sont pas disponibles dans `eve.json` et sont fixées à 0 en temps réel.
- **Centralisation :** envoyer les prédictions du modèle vers Wazuh pour les afficher dans le même tableau de bord que les alertes Suricata.
- **Réponse automatique :** bloquer automatiquement une adresse IP malveillante avec Wazuh Active Response.

---

## ⚠️ Avertissement

Ce projet a été réalisé **uniquement dans un laboratoire isolé**, sur des machines et une application volontairement vulnérables qui m'appartiennent. Les attaques simulées ne doivent jamais être lancées contre des systèmes sans autorisation explicite.

---

## 👩‍💻 Auteure

**Ghofrane Kerkeni** — Élève ingénieure à l'ESIGELEC
