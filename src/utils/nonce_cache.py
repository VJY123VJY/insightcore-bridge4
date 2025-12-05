import time, collections

class NonceCache:
    def __init__(self, max_items=1000, expiry_seconds=300):
        self.cache = collections.deque()
        self.index = set()
        self.max_items = max_items
        self.expiry_seconds = expiry_seconds

    def add(self, nonce):
        now = time.time()
        self.cache.append((nonce, now))
        self.index.add(nonce)
        self._expire()
        while len(self.cache) > self.max_items:
            n, t = self.cache.popleft()
            self.index.discard(n)

    def seen(self, nonce):
        self._expire()
        return nonce in self.index

    def _expire(self):
        cutoff = time.time() - self.expiry_seconds
        while self.cache and self.cache[0][1] < cutoff:
            n, t = self.cache.popleft()
            self.index.discard(n)
