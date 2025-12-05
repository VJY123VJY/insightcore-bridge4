import json, os, hashlib
from pathlib import Path
from src.utils.logger import append_log

def compute_hashes(paths):
    h = {}
    for p in paths:
        if Path(p).exists():
            with open(p,"rb") as f:
                h[p] = hashlib.sha256(f.read()).hexdigest()
    return h

def check_tamper(expected_file="config/expected_hashes.json"):
    if not Path(expected_file).exists():
        return True
    expected = json.loads(Path(expected_file).read_text())
    current = compute_hashes(expected.keys())
    for k,v in expected.items():
        if current.get(k) != v:
            append_log("logs/tamper_log.json", {"event":"tamper_detected","file":k,"expected":v,"actual":current.get(k),"ts":__import__("time").time()})
            return False
    append_log("logs/tamper_log.json", {"event":"clean_start","ts":__import__("time").time()})
    return True
