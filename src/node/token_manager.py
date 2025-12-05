import jwt, time
from typing import Dict

SECRET = "dev-secret-key"  # in prod use private keys and RS256

class TokenManager:
    def __init__(self, node_id, lifetime_seconds=300):
        self.node_id = node_id
        self.lifetime = lifetime_seconds
        self.current_token = None

    def issue_token(self):
        iat = int(time.time())
        exp = iat + self.lifetime
        payload = {"sub": self.node_id, "iat": iat, "exp": exp}
        token = jwt.encode(payload, SECRET, algorithm="HS256")
        self.current_token = {"token": token, "iat": iat, "exp": exp}
        return self.current_token

    def refresh_if_needed(self):
        if not self.current_token or self.current_token["exp"] - int(time.time()) < (self.lifetime // 2):
            return self.issue_token()
        return self.current_token
