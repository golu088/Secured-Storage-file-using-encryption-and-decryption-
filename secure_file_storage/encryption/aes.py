
import os, secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class AESEncryption:
    name = "AES-GCM-256"

    def encrypt(self, data: bytes):
        key = AESGCM.generate_key(bit_length=256)
        aesgcm = AESGCM(key)
        nonce = secrets.token_bytes(12)
        ct = aesgcm.encrypt(nonce, data, None)
        # Return both ciphertext bundle and the raw key (caller stores key securely/wrapped)
        return nonce + ct, key

    def decrypt(self, enc_bundle: bytes, key: bytes):
        nonce, ct = enc_bundle[:12], enc_bundle[12:]
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ct, None)
