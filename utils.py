# utils.py
import os
from datetime import datetime

def ensure_dir(path):
    d = os.path.dirname(path)
    if d and not os.path.exists(d):
        os.makedirs(d, exist_ok=True)

def timestamp():
    return datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
