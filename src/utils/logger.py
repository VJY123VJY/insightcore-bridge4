import json, os, threading
_lock = threading.Lock()

def append_log(path: str, entry: dict):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with _lock:
        try:
            data = []
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f) or []
        except Exception:
            data = []
        data.append(entry)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
