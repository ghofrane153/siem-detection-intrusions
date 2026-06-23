"""
train.py
========
Entrainement du modele XGBoost sur NSL-KDD - F3 du projet SIEM.

IMPORTANT : utilise LabelEncoder (pas pd.get_dummies) pour rester
compatible avec eve_to_kdd.py qui encode chaque feature individuellement
au moment de l'inference temps reel.

Requirements:
    pip install xgboost pandas numpy scikit-learn joblib --break-system-packages
"""

import pandas as pd
import numpy as np
import xgboost as xgb
import joblib

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import accuracy_score, classification_report

# ----------------------------------------------------
# 1) LOAD DATA
# ----------------------------------------------------

columns = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
    'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
    'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
    'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
    'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
    'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate', 'label', 'difficulty'
]

print("Chargement des donnees...")
df = pd.read_csv("KDDTrain+.txt", names=columns)

# ----------------------------------------------------
# 2) LABEL MAPPING (MULTICLASS IDS)
# ----------------------------------------------------

attack_map = {
    'normal': 0,
    'back': 1, 'land': 1, 'neptune': 1, 'pod': 1,
    'smurf': 1, 'teardrop': 1,
    'ipsweep': 2, 'nmap': 2, 'portsweep': 2, 'satan': 2,
    'ftp_write': 3, 'guess_passwd': 3, 'imap': 3,
    'multihop': 3, 'phf': 3, 'spy': 3, 'warezclient': 3,
    'buffer_overflow': 4, 'rootkit': 4, 'perl': 4
}

df["label"] = df["label"].map(lambda x: attack_map.get(x, 1))

y = df["label"]
X = df.drop(["label", "difficulty"], axis=1)

# ----------------------------------------------------
# 3) ENCODING DES FEATURES CATEGORIELLES
#    LabelEncoder (PAS get_dummies) pour rester compatible
#    avec l'encodage utilise dans eve_to_kdd.py au moment
#    de l'inference temps reel.
# ----------------------------------------------------

le_protocol = LabelEncoder()
le_service = LabelEncoder()
le_flag = LabelEncoder()

X["protocol_type"] = le_protocol.fit_transform(X["protocol_type"])
X["service"] = le_service.fit_transform(X["service"])
X["flag"] = le_flag.fit_transform(X["flag"])

# Sauvegarde les encoders - necessaires pour eve_to_kdd.py
joblib.dump(le_protocol, "le_protocol.pkl")
joblib.dump(le_service, "le_service.pkl")
joblib.dump(le_flag, "le_flag.pkl")
print("Encoders sauvegardes : le_protocol.pkl, le_service.pkl, le_flag.pkl")

# ----------------------------------------------------
# 4) TRAIN / TEST SPLIT
# ----------------------------------------------------

X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# ----------------------------------------------------
# 5) XGBOOST CONFIG (GPU si disponible, sinon CPU)
# ----------------------------------------------------

params = {
    "objective": "multi:softprob",
    "num_class": 5,
    "eval_metric": "mlogloss",
    "learning_rate": 0.05,
    "max_depth": 8,
    "subsample": 0.9,
    "colsample_bytree": 0.9,
    "tree_method": "hist",
    "device": "cuda"   # remplacer par "cpu" si pas de GPU disponible
}

dtrain = xgb.DMatrix(X_train, label=y_train)
dtest = xgb.DMatrix(X_test, label=y_test)

# ----------------------------------------------------
# 6) ENTRAINEMENT
# ----------------------------------------------------

print("Entrainement XGBoost...")

model = xgb.train(
    params,
    dtrain,
    num_boost_round=600
)

# ----------------------------------------------------
# 7) PREDICTION
# ----------------------------------------------------

y_pred = np.argmax(model.predict(dtest), axis=1)

# ----------------------------------------------------
# 8) EVALUATION
# ----------------------------------------------------

print("\nAccuracy:", accuracy_score(y_test, y_pred))
print("\nClassification Report:\n")
print(classification_report(y_test, y_pred))

# ----------------------------------------------------
# 9) SAUVEGARDE DU MODELE
# ----------------------------------------------------

model.save_model("xgb_gpu_kdd.json")
print("\nModele sauvegarde avec succes : xgb_gpu_kdd.json")
