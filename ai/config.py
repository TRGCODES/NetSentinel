"""
config.py - Central settings for the NetSentinel ML module.

Every other script imports paths and constants from here, so if you move
files around you only need to change this one file.
"""
from pathlib import Path

# ----------------------------------------------------------------------
# Folder layout (all paths are relative to the project folder)
# ----------------------------------------------------------------------
ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
MODEL_DIR = ROOT_DIR / "models"
RESULTS_DIR = ROOT_DIR / "results"

TRAIN_FILE = DATA_DIR / "KDDTrain+.txt"
TEST_FILE = DATA_DIR / "KDDTest+.txt"
MODEL_FILE = MODEL_DIR / "netsentinel_model.joblib"

# ----------------------------------------------------------------------
# Reproducibility
# ----------------------------------------------------------------------
RANDOM_STATE = 42          # same number -> same results every run
VALIDATION_SIZE = 0.20     # 20 % of the TRAIN file is kept aside for validation

# ----------------------------------------------------------------------
# NSL-KDD column names (41 features + label + difficulty level)
# Source: Tavallaee et al., "A Detailed Analysis of the KDD CUP 99 Data Set", 2009
# ----------------------------------------------------------------------
COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate", "label", "difficulty",
]

CATEGORICAL_FEATURES = ["protocol_type", "service", "flag"]
FEATURE_COLUMNS = [c for c in COLUMNS if c not in ("label", "difficulty")]
NUMERIC_FEATURES = [c for c in FEATURE_COLUMNS if c not in CATEGORICAL_FEATURES]

# ----------------------------------------------------------------------
# Attack name -> attack family (standard NSL-KDD grouping).
# The test file contains some attack types that never appear in training
# (e.g. "mailbomb", "apache2"). They are still mapped to a family here so
# we can report how well the model handles UNSEEN attacks.
# ----------------------------------------------------------------------
ATTACK_FAMILY = {
    # Denial of Service - flood a host so legitimate users cannot use it
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS",
    "smurf": "DoS", "teardrop": "DoS", "apache2": "DoS", "mailbomb": "DoS",
    "processtable": "DoS", "udpstorm": "DoS",
    # Probe - scanning the network to find targets / open ports
    "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe", "satan": "Probe",
    "mscan": "Probe", "saint": "Probe",
    # Remote-to-Local - outsider trying to gain access (password guessing etc.)
    "ftp_write": "R2L", "guess_passwd": "R2L", "imap": "R2L", "multihop": "R2L",
    "phf": "R2L", "spy": "R2L", "warezclient": "R2L", "warezmaster": "R2L",
    "sendmail": "R2L", "named": "R2L", "snmpgetattack": "R2L",
    "snmpguess": "R2L", "xlock": "R2L", "xsnoop": "R2L", "worm": "R2L",
    # User-to-Root - normal user trying to become administrator
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R",
    "rootkit": "U2R", "httptunnel": "U2R", "ps": "U2R", "sqlattack": "U2R",
    "xterm": "U2R",
}

