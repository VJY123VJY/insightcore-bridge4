#!/bin/bash

echo "📌 Setting up InsightBridge Trusted Node environment..."

# Create core folders
mkdir -p config keys logs src tests

# Create empty log files
touch logs/handshake_log.json
touch logs/token_refresh_log.json
touch logs/attestation_log.json
touch logs/tam

per_log.json
touch logs/risk_log.json
touch logs/replay_attempts.json
touch logs/security_rejections.json
touch logs/buffer_quarantine.json
touch logs/audit_chain.json

# Create placeholder node certificate file
cat <<EOF > config/nodecert.json
{
    "node_id": "NODE-001",
    "public_key_fingerprint": "PLACEHOLDER-FINGERPRINT",
    "build_hash": "BUILD-HASH-HERE",
    "issued_at": "$(date -Iseconds)"
}
EOF

echo "✔ InsightBridge Trusted Node folder structure created."
echo "✔ All logs initialized."
echo "✔ Node certificate file created."

