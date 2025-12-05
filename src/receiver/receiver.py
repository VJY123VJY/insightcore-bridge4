# receiver.py - InsightBridge Phase IV (fixed + debug)
import sys
import os
import json
import time
from pathlib import Path

# -------------------------------
# Add project root so "src" package is found
# -------------------------------
# Keep this relative to the file location (two levels up in your original code)
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.append(ROOT)

# -------------------------------
# Imports from utils
# -------------------------------
# These must exist in your project as before
from src.utils.crypto_utils import load_public_key, verify, fingerprint, sha256_hex
from src.utils.logger import append_log
from src.utils.nonce_cache import NonceCache
import jwt

# -------------------------------
# GLOBALS
# -------------------------------
nonce_cache = NonceCache(max_items=200, expiry_seconds=300)
SECRET = "dev-secret-key"  # ensure sender uses same secret

# -------------------------------
# LOAD NODECERT
# -------------------------------
def load_nodecert():
    """Load node certificate from project root /config/nodecert.json"""
    path = os.path.join(ROOT, "config", "nodecert.json")
    if not Path(path).exists():
        raise FileNotFoundError(f"nodecert.json not found at {path}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

# -------------------------------
# VERIFY NODE CERTIFICATE
# -------------------------------
def verify_nodecert(nodecert: dict) -> (bool, str):
    pub_path = Path(ROOT) / "src" / "node" / "keys" / "node_pub.pem"
    if not pub_path.exists():
        msg = f"Node public key not found at {pub_path}"
        print("DEBUG:", msg)
        append_log("logs/handshake_log.json", {
            "event": "node_identity_rejected",
            "reason": "pubkey_missing",
            "detail": str(pub_path),
            "ts": int(time.time())
        })
        return False, msg

    expected = fingerprint(pub_path.read_bytes())
    # normalize configured fingerprint: ensure string, strip whitespace, lowercase
    actual = nodecert.get("pub_fingerprint")
    if isinstance(actual, str):
        actual = actual.strip().lower()
    else:
        actual = ""

    if actual != expected:
        append_log("logs/handshake_log.json", {
            "event": "node_identity_rejected",
            "reason": "fingerprint_mismatch",
            "expected": expected,
            "actual": actual,
            "ts": int(time.time())
        })
        msg = "fingerprint_mismatch"
        print("DEBUG:", msg, "expected:", expected, "actual:", actual)
        return False, msg

    append_log("logs/handshake_log.json", {
        "event": "node_identity_verified",
        "node_id": nodecert.get("node_id"),
        "ts": int(time.time())
    })
    return True, "node_verified"

# -------------------------------
# VERIFY SIGNED CHALLENGE
# -------------------------------
def verify_signed_challenge(signed):
    payload = signed["payload"]
    signature = bytes.fromhex(signed["signature"])
    msg = json.dumps(payload, sort_keys=True).encode()

    node_pub = Path(ROOT) / "src" / "node" / "keys" / "node_pub.pem"
    pub = load_public_key(node_pub.read_bytes())
    ok = verify(pub, msg, signature)

    append_log("logs/handshake_log.json", {
        "event": "handshake_attempt",
        "node": payload.get("from"),
        "ok": ok,
        "ts": int(time.time())
    })
    return ok

# -------------------------------
# VERIFY TOKEN
# -------------------------------
def verify_token(token, expected_node_id) -> (bool, str):
    if not token:
        append_log("logs/token_refresh_log.json", {
            "event": "token_rejected",
            "reason": "missing_token",
            "ts": int(time.time())
        })
        return False, "missing_token"

    if not expected_node_id:
        append_log("logs/token_refresh_log.json", {
            "event": "token_rejected",
            "reason": "missing_expected_node_id",
            "ts": int(time.time())
        })
        return False, "missing_expected_node_id"

    try:
        # decode will raise ExpiredSignatureError when token is expired
        claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        append_log("logs/token_refresh_log.json", {
            "event": "token_rejected",
            "reason": "expired",
            "ts": int(time.time())
        })
        return False, "expired"
    except Exception as e:
        append_log("logs/token_refresh_log.json", {
            "event": "token_rejected",
            "reason": "invalid",
            "err": str(e),
            "ts": int(time.time())
        })
        return False, f"invalid_token: {e}"

    # token present and decoded; check subject (node binding)
    sub = claims.get("sub")
    if sub != expected_node_id:
        append_log("logs/token_refresh_log.json", {
            "event": "token_rejected",
            "reason": "node_mismatch",
            "claims_sub": sub,
            "expected": expected_node_id,
            "ts": int(time.time())
        })
        return False, "node_mismatch"

    append_log("logs/token_refresh_log.json", {
        "event": "token_accepted",
        "sub": sub,
        "exp": claims.get("exp"),
        "ts": int(time.time())
    })
    return True, "token_accepted"

# -------------------------------
# HANDLE HEARTBEAT + ATTESTATION
# -------------------------------
def handle_heartbeat(heartbeat) -> (bool, str):
    # basic sanity checks
    if not isinstance(heartbeat, dict):
        return False, "invalid_heartbeat_format"

    node_id = heartbeat.get("node_id")
    token = heartbeat.get("token")

    # load nodecert (wrap with try to provide meaningful message)
    try:
        nodecert = load_nodecert()
    except Exception as e:
        msg = f"failed_load_nodecert: {e}"
        print("DEBUG:", msg)
        return False, msg

    # Step 1 – Verify node identity
    ok, reason = verify_nodecert(nodecert)
    if not ok:
        return False, f"node_identity_failed: {reason}"

    # Step 2 – Verify short-lived rotating token
    ok, reason = verify_token(token, node_id)
    if not ok:
        return False, f"token_verification_failed: {reason}"

    # Step 3 – Log attestation
    att = heartbeat.get("attestation", {})
    append_log("logs/attestation_log.json", {
        "node": node_id,
        "attestation": att,
        "ts": int(time.time())
    })

    return True, "ok"

# -------------------------------
# MAIN RECEIVER LOOP
# -------------------------------
def start_receiver():
    print("Receiver started... waiting for input...")

    sample_file = Path(ROOT) / "sample_heartbeat.json"

    if sample_file.exists():
        heartbeat = json.loads(sample_file.read_text())
        print("Processing heartbeat...")
        ok, reason = handle_heartbeat(heartbeat)
        print("Heartbeat accepted:", ok)
        print("Reason   :", reason)

        # helpful debug print of what was received (avoid printing secrets)
        debug_summary = {
            "node_id": heartbeat.get("node_id"),
            "has_token": bool(heartbeat.get("token")),
            "attestation_keys": list(heartbeat.get("attestation", {}).keys()) if isinstance(heartbeat.get("attestation", {}), dict) else None
        }
        print("Heartbeat summary:", json.dumps(debug_summary, indent=2))
    else:
        print("No sample heartbeat found. Generate one from node.")
        print("Create a sample_heartbeat.json with fields: node_id, token, attestation (optional).")
        print("Place it in the project root to test the receiver.")
        print(  "Expected format:")
        


# -------------------------------
# ENTRY POINT
# -------------------------------
if __name__ == "__main__":
    start_receiver()
