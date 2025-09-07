
from .aes import AESEncryption
from .rsa import RSAEncryption

class EncryptionFactory:
    @staticmethod
    def create(algorithm: str):
        algo = (algorithm or "AES").upper()
        if algo == "AES":
            return AESEncryption()
        if algo == "RSA":
            return RSAEncryption()
        raise ValueError("Unknown encryption algorithm: " + str(algorithm))
