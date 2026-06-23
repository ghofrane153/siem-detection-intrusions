"""
eve_to_kdd.py
=============
Transforme les alertes Suricata (eve.json) en vecteurs de 41 features
compatibles KDD Cup 99 / NSL-KDD pour le modele XGBoost entraine.

Utilise les LabelEncoders sauvegardes durant le training (le_protocol.pkl,
le_service.pkl, le_flag.pkl) pour garantir un encodage identique entre
l'entrainement et l'inference temps reel.

Usage:
    python3 eve_to_kdd.py --model /path/to/xgb_gpu_kdd.json [--eve /var/log/suricata/eve.json]

Requirements:
    pip3 install xgboost numpy joblib --break-system-packages
"""

import json
import time
import argparse
import os
import sys
from collections import deque, defaultdict
from datetime import datetime

import numpy as np
import xgboost as xgb
import joblib

# ─────────────────────────────────────────────────────────────────────────────
# ENCODERS — charges depuis les fichiers sauvegardes pendant le training
# ─────────────────────────────────────────────────────────────────────────────

ENCODER_DIR = os.path.dirname(os.path.abspath(__file__))

le_protocol = joblib.load(os.path.join(ENCODER_DIR, "le_protocol.pkl"))
le_service = joblib.load(os.path.join(ENCODER_DIR, "le_service.pkl"))
le_flag = joblib.load(os.path.join(ENCODER_DIR, "le_flag.pkl"))


def encode_protocol(proto):
    try:
        return int(le_protocol.transform([proto])[0])
    except Exception:
        return int(le_protocol.transform(["tcp"])[0])


def encode_service(service_name):
    try:
        return int(le_service.transform([service_name])[0])
    except Exception:
        return int(le_service.transform(["other"])[0])


def encode_flag(flag_name):
    try:
        return int(le_flag.transform([flag_name])[0])
    except Exception:
        return int(le_flag.transform(["OTH"])[0])


# KDD service names mapped from common destination ports
PORT_TO_SERVICE = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain_u",
    80: "http", 110: "pop_3", 111: "sunrpc", 113: "auth", 119: "nntp",
    143: "imap4", 443: "https", 445: "microsoft_ds", 512: "exec",
    513: "login", 514: "shell", 515: "printer", 587: "smtp",
    993: "imap4", 995: "pop_3", 3306: "sql_net", 3389: "remote_job",
    5900: "vnc_query", 6667: "IRC", 8080: "http_8001",
}

# KDD attack class labels (pour affichage)
ATTACK_LABELS = {
    0: "normal",
    1: "dos",
    2: "probe",
    3: "r2l",
    4: "u2r",
}

# Ordre exact des 41 colonnes KDD — doit correspondre au training
KDD_COLUMNS = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
    "hot", "num_failed_logins", "logged_in", "num_compromised",
    "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login",
    "count", "srv_count",
    "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]


# ─────────────────────────────────────────────────────────────────────────────
# SLIDING WINDOW — reproduit les features count/rate/dst_host_* de KDD
# ─────────────────────────────────────────────────────────────────────────────

class SlidingWindow:
    """
    Maintient deux fenetres (a l'image de KDD) :
    - time_window  : connexions des 2 dernieres secondes (count/srv_count/rates)
    - host_window  : 100 dernieres connexions vers la meme IP dest (dst_host_*)
    """

    def __init__(self, time_window=2.0, host_window_size=100):
        self.time_window = time_window
        self.host_window_size = host_window_size
        self.time_conn: deque = deque()
        self.host_conn: dict = defaultdict(lambda: deque(maxlen=host_window_size))

    def add(self, ts: float, dest_ip: str, dest_port: int, flag: str):
        self.time_conn.append((ts, dest_ip, dest_port, flag))
        self.host_conn[dest_ip].append((dest_port, flag))
        self._prune(ts)

    def _prune(self, now: float):
        while self.time_conn and (now - self.time_conn[0][0]) > self.time_window:
            self.time_conn.popleft()

    def compute_time_features(self, dest_ip: str, dest_port: int) -> dict:
        window = list(self.time_conn)
        if not window:
            return self._zero_time_features()

        same_host = [c for c in window if c[1] == dest_ip]
        same_svc = [c for c in window if c[2] == dest_port]
        count = len(same_host)
        srv_count = len(same_svc)

        def rate(lst, flag_fn):
            return round(sum(1 for c in lst if flag_fn(c[3])) / max(len(lst), 1), 4)

        is_syn_err = lambda f: f in ("S0", "S1", "S2", "S3")
        is_rej_err = lambda f: f in ("REJ", "RSTO", "RSTR")

        return {
            "count": count,
            "srv_count": srv_count,
            "serror_rate": rate(same_host, is_syn_err),
            "srv_serror_rate": rate(same_svc, is_syn_err),
            "rerror_rate": rate(same_host, is_rej_err),
            "srv_rerror_rate": rate(same_svc, is_rej_err),
            "same_srv_rate": round(srv_count / max(count, 1), 4),
            "diff_srv_rate": round(1 - (srv_count / max(count, 1)), 4),
            "srv_diff_host_rate": round(
                len(set(c[1] for c in same_svc)) / max(srv_count, 1), 4
            ),
        }

    def compute_host_features(self, dest_ip: str, dest_port: int) -> dict:
        window = list(self.host_conn[dest_ip])
        n = len(window)
        if n == 0:
            return self._zero_host_features()

        same_svc = [c for c in window if c[0] == dest_port]
        srv_count = len(same_svc)

        def rate(lst, flag_fn):
            return round(sum(1 for c in lst if flag_fn(c[1])) / max(len(lst), 1), 4)

        is_syn_err = lambda f: f in ("S0", "S1", "S2", "S3")
        is_rej_err = lambda f: f in ("REJ", "RSTO", "RSTR")

        return {
            "dst_host_count": n,
            "dst_host_srv_count": srv_count,
            "dst_host_same_srv_rate": round(srv_count / max(n, 1), 4),
            "dst_host_diff_srv_rate": round(1 - (srv_count / max(n, 1)), 4),
            "dst_host_same_src_port_rate": rate(same_svc, lambda f: True),
            "dst_host_srv_diff_host_rate": round(
                len(set(c[0] for c in window if c[0] != dest_port)) / max(n, 1), 4
            ),
            "dst_host_serror_rate": rate(window, is_syn_err),
            "dst_host_srv_serror_rate": rate(same_svc, is_syn_err),
            "dst_host_rerror_rate": rate(window, is_rej_err),
            "dst_host_srv_rerror_rate": rate(same_svc, is_rej_err),
        }

    def _zero_time_features(self):
        return {k: 0 for k in [
            "count", "srv_count", "serror_rate", "srv_serror_rate",
            "rerror_rate", "srv_rerror_rate", "same_srv_rate",
            "diff_srv_rate", "srv_diff_host_rate"
        ]}

    def _zero_host_features(self):
        return {k: 0 for k in [
            "dst_host_count", "dst_host_srv_count",
            "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
            "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
            "dst_host_serror_rate", "dst_host_srv_serror_rate",
            "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
        ]}


# ─────────────────────────────────────────────────────────────────────────────
# EVE → KDD TRANSFORMER
# ─────────────────────────────────────────────────────────────────────────────

class EveToKDD:

    def __init__(self):
        self.window = SlidingWindow()

    def _get_service(self, dest_port: int, proto: str) -> str:
        if proto == "icmp":
            return "ecr_i"
        if proto == "udp" and dest_port == 53:
            return "domain_u"
        return PORT_TO_SERVICE.get(dest_port, "other")

    def _get_flag(self, event: dict) -> str:
        """Mappe l'etat de connexion Suricata vers un flag KDD."""
        tcp = event.get("tcp", {})
        flow = event.get("flow", {})

        state = flow.get("state", "")
        if state == "established":
            return "SF"
        if state == "new":
            return "S0"
        if state == "closed":
            return "SF"
        if state == "reset":
            return "RSTO"

        tcp_state = tcp.get("state", "")
        if tcp_state == "syn_sent":
            return "S0"
        if tcp_state == "syn_recv":
            return "S1"
        if tcp_state == "close_wait":
            return "SF"
        if tcp_state == "reset":
            return "RSTO"

        return "OTH"

    def transform(self, event: dict):
        """Convertit un evenement eve.json en vecteur numpy de 41 features KDD."""
        try:
            proto_raw = event.get("proto", "tcp").lower()
            src_ip = event.get("src_ip", "")
            dest_ip = event.get("dest_ip", "")
            dest_port = int(event.get("dest_port", 0))
            flow = event.get("flow", {})
            alert_info = event.get("alert", {})

            ts_str = event.get("timestamp", "")
            try:
                ts = datetime.fromisoformat(ts_str[:19]).timestamp()
            except Exception:
                ts = time.time()

            duration = float(flow.get("age", 0))
            src_bytes = int(flow.get("bytes_toserver", 0))
            dst_bytes = int(flow.get("bytes_toclient", 0))

            protocol_type = encode_protocol(proto_raw)

            service_name = self._get_service(dest_port, proto_raw)
            service = encode_service(service_name)

            flag_name = self._get_flag(event)
            flag = encode_flag(flag_name)

            land = 1 if src_ip == dest_ip else 0

            severity = alert_info.get("severity", 3)
            hot = max(0, 4 - severity)

            self.window.add(ts, dest_ip, dest_port, flag_name)

            time_feats = self.window.compute_time_features(dest_ip, dest_port)
            host_feats = self.window.compute_host_features(dest_ip, dest_port)

            row = {
                "duration": duration,
                "protocol_type": protocol_type,
                "service": service,
                "flag": flag,
                "src_bytes": src_bytes,
                "dst_bytes": dst_bytes,
                "land": land,
                "wrong_fragment": 0,
                "urgent": 0,
                "hot": hot,
                "num_failed_logins": 0,
                "logged_in": 0,
                "num_compromised": 0,
                "root_shell": 0,
                "su_attempted": 0,
                "num_root": 0,
                "num_file_creations": 0,
                "num_shells": 0,
                "num_access_files": 0,
                "num_outbound_cmds": 0,
                "is_host_login": 0,
                "is_guest_login": 0,
                **time_feats,
                **host_feats,
            }

            vector = np.array([row[col] for col in KDD_COLUMNS], dtype=np.float32)
            return vector

        except Exception as e:
            print(f"[!] Erreur de transformation : {e} - event: {event.get('event_type')}")
            return None


# ─────────────────────────────────────────────────────────────────────────────
# MAIN — lit eve.json en continu, transforme, predit
# ─────────────────────────────────────────────────────────────────────────────

def load_model(model_path: str) -> xgb.Booster:
    model = xgb.Booster()
    model.load_model(model_path)
    print(f"[*] Modele charge : {model_path}")
    return model


def predict(model: xgb.Booster, vector: np.ndarray):
    """Retourne (classe, confiance)."""
    dmat = xgb.DMatrix(vector.reshape(1, -1), feature_names=KDD_COLUMNS)
    proba = model.predict(dmat)[0]

    if hasattr(proba, "__len__"):
        cls = int(np.argmax(proba))
        conf = float(proba[cls])
    else:
        cls = int(proba > 0.5)
        conf = float(proba) if cls == 1 else float(1 - proba)

    return cls, conf


def format_prediction(event: dict, cls: int, conf: float) -> str:
    label = ATTACK_LABELS.get(cls, f"class_{cls}")
    src = f"{event.get('src_ip')}:{event.get('src_port')}"
    dst = f"{event.get('dest_ip')}:{event.get('dest_port')}"
    sig = event.get("alert", {}).get("signature", "—")
    ts = event.get("timestamp", "")[:19].replace("T", " ")
    severity = "ROUGE" if cls != 0 and conf > 0.85 else "JAUNE" if cls != 0 else "VERT"

    return (
        f"\n[{severity}] [{ts}] PREDICTION: {label.upper()} (conf={conf:.2%})\n"
        f"   Flow      : {src} -> {dst} ({event.get('proto', '?').upper()})\n"
        f"   Signature : {sig}\n"
        f"   Category  : {event.get('alert', {}).get('category', '—')}\n"
    )


def tail_and_predict(model: xgb.Booster, eve_path: str, only_alerts: bool = True):
    transformer = EveToKDD()
    print(f"[*] Lecture de {eve_path} - Ctrl+C pour arreter\n")

    with open(eve_path, "r") as f:
        f.seek(0, 2)  # va a la fin du fichier — seulement les nouveaux evenements
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.05)
                continue

            try:
                event = json.loads(line.strip())
            except json.JSONDecodeError:
                continue

            if only_alerts and event.get("event_type") != "alert":
                continue

            vector = transformer.transform(event)
            if vector is None:
                continue

            cls, conf = predict(model, vector)
            print(format_prediction(event, cls, conf))


# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Eve.json -> KDD -> prediction XGBoost")
    parser.add_argument(
        "--model",
        required=True,
        help="Chemin vers le modele XGBoost (ex: xgb_gpu_kdd.json)"
    )
    parser.add_argument(
        "--eve",
        default="/var/log/suricata/eve.json",
        help="Chemin vers eve.json (defaut: /var/log/suricata/eve.json)"
    )
    parser.add_argument(
        "--all-events",
        action="store_true",
        help="Traite tous les types d'evenements, pas seulement les alertes"
    )
    args = parser.parse_args()

    if not os.path.exists(args.model):
        print(f"[!] Modele non trouve : {args.model}")
        sys.exit(1)

    if not os.path.exists(args.eve):
        print(f"[!] eve.json non trouve : {args.eve}")
        sys.exit(1)

    model = load_model(args.model)
    tail_and_predict(model, args.eve, only_alerts=not args.all_events)
