import os, json, time, uuid
from pathlib import Path
from src.utils.crypto_utils import load_private_key, load_public_key, sign, fingerprint, sha256_hex
from src.token_manager import TokenManager
from src.utils.logger import append_log
from src.attestation import build_attestation

# dev: load PEM files from src/node/keys/
KEY_DIR = Path(__file__).resolve().parents[2] / "node" / "keys"
PRIV_PEM = (KEY_DIR / "node_priv.pem").read_bytes()
PUB_PEM = (KEY_DIR / "node_pub.pem").read_bytes()
priv = load_private_key(PRIV_PEM)
pub_pem = PUB_PEM
NODE_ID = "node:vijay:001"
token_manager = TokenManager(NODE_ID, lifetime_seconds=300)

def send_challenge(receiver):
    # create random nonce
    nonce = uuid.uuid4().hex
    payload = {"nonce": nonce, "from": NODE_ID, "ts": int(time.time())}
    # in real network send to receiver endpoint; here, call receiver API directly (demo)
    return payload

def sign_challenge_response(challenge_payload):
    msg = json.dumps(challenge_payload, sort_keys=True).encode()
    signature = sign(priv, msg)
    return {"payload": challenge_payload, "signature": signature.hex(), "node_id": NODE_ID}

def send_heartbeat(receiver):
    att = build_attestation()
    token = token_manager.refresh_if_needed()
    heartbeat = {"node_id": NODE_ID, "attestation": att, "token": token["token"], "ts": int(time.time())}
    # demo: log heartbeat locally and "send" to receiver
    append_log("logs/attestation_log.json", {"node": NODE_ID, "heartbeat": heartbeat, "result": "sent", "ts": int(time.time())})
    return heartbeat

# Example: create nodecert file (sanitized)
def write_nodecert():
    nodecert = {
        "node_id": NODE_ID,
        "pub_fingerprint": fingerprint(pub_pem),
        "build_hash": sha256_hex(b"dev-build-1"),
        "issued": int(time.time())
    }
    Path("config").mkdir(exist_ok=True)
    with open("config/nodecert.json", "w", encoding="utf-8") as f:
        json.dump(nodecert, f, indent=2)
    return nodecert
