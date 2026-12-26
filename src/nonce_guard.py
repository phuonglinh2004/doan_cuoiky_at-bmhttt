import hashlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def key_id(key):
    return hashlib.sha256(key).hexdigest()


class GuardedAESGCM:
    def __init__(self, detector):
        self.detector = detector

    def encrypt(self, key, nonce, plaintext, aad=None):
        cipher = AESGCM(key)
        if not isinstance(nonce, bytes) or not nonce:
            raise ValueError("AES-GCM nonce must be a non-empty bytes value")

        detected = self.detector.process(key_id(key), nonce.hex())
        if detected:
            return {
                "alert": True,
                "blocked": True,
                "cipher_called": False,
            }

        cipher.encrypt(nonce, plaintext, aad)
        return {
            "alert": False,
            "blocked": False,
            "cipher_called": True,
        }
