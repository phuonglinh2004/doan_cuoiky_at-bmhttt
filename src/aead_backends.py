from typing import Protocol

from Crypto import __version__ as pycryptodome_version
from Crypto.Cipher import AES as PyCryptoAES
from cryptography import __version__ as cryptography_version
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends.openssl.backend import backend as openssl_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AuthenticationError(Exception):
    """Raised when authenticated decryption rejects a message."""


class AeadBackend(Protocol):
    name: str
    version: str
    implementation: str

    def encrypt(self, key, nonce, plaintext, aad, tag_length):
        ...

    def decrypt(self, key, nonce, ciphertext, tag, aad):
        ...


def _validate_tag_length(tag_length):
    if not 4 <= tag_length <= 16:
        raise ValueError("AES-GCM tag length must be between 4 and 16 bytes")


class CryptographyBackend:
    name = "cryptography"
    version = cryptography_version
    implementation = openssl_backend.openssl_version_text()

    def encrypt(self, key, nonce, plaintext, aad, tag_length):
        _validate_tag_length(tag_length)
        encrypted = AESGCM(key).encrypt(nonce, plaintext, aad)
        return encrypted[:-16], encrypted[-16:][:tag_length]

    def decrypt(self, key, nonce, ciphertext, tag, aad):
        _validate_tag_length(len(tag))
        decryptor = Cipher(
            algorithms.AES(key),
            modes.GCM(nonce, tag, min_tag_length=len(tag)),
        ).decryptor()
        decryptor.authenticate_additional_data(aad or b"")
        try:
            return decryptor.update(ciphertext) + decryptor.finalize()
        except InvalidTag as error:
            raise AuthenticationError("AES-GCM authentication failed") from error


class PyCryptodomeBackend:
    name = "PyCryptodome"
    version = pycryptodome_version
    implementation = "PyCryptodome AES-GCM"

    def encrypt(self, key, nonce, plaintext, aad, tag_length):
        _validate_tag_length(tag_length)
        cipher = PyCryptoAES.new(
            key,
            PyCryptoAES.MODE_GCM,
            nonce=nonce,
            mac_len=tag_length,
        )
        cipher.update(aad or b"")
        return cipher.encrypt_and_digest(plaintext)

    def decrypt(self, key, nonce, ciphertext, tag, aad):
        _validate_tag_length(len(tag))
        cipher = PyCryptoAES.new(
            key,
            PyCryptoAES.MODE_GCM,
            nonce=nonce,
            mac_len=len(tag),
        )
        cipher.update(aad or b"")
        try:
            return cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError as error:
            if str(error) == "MAC check failed":
                raise AuthenticationError("AES-GCM authentication failed") from error
            raise


def get_backends():
    return CryptographyBackend(), PyCryptodomeBackend()
