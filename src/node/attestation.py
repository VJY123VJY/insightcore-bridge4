import psutil, time, os, hashlib, json
from pathlib import Path

def file_tree_hash(root: str):
    m = hashlib.sha256()
    for p in sorted(Path(root).rglob("*")):
        if p.is_file():
            m.update(p.name.encode())
            m.update(p.read_bytes())
    return m.hexdigest()

def build_attestation():
    # approximate CPU/mem using psutil if available; else dummy values
    try:
        import psutil
        cpu = psutil.cpu_percent(interval=0.1)
        mem = psutil.virtual_memory().percent
        uptime = time.time() - psutil.boot_time()
    except Exception:
        cpu, mem, uptime = 10.5, 32.0, 3600
    integrity = file_tree_hash("src")
    return {
        "cpu": cpu,
        "memory": mem,
        "uptime": int(uptime),
        "build": "dev-build-1",
        "integrity_hash": integrity,
        "ts": int(time.time())
    }
