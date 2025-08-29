from hexbytes import HexBytes
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA512
from .chacha20.chacha20 import chacha20_encrypt
import secrets

from .ed25519.eddsa import *

def decrypt_key(passwd, enc_key):
    if not passwd:
        return HexBytes(enc_key)
    SALT = b"encrypted wallet salt\x00"
    ITERATIONS = 15000
    stretched = PBKDF2(passwd, SALT, 40, count=ITERATIONS, hmac_hash_module=SHA512)
    return HexBytes(chacha20_encrypt(enc_key, stretched[0:32], iv= stretched[32:40]))

class KadenaKeysError(Exception):
    pass

class VerifyKey:
    def __init__(self, public):
        self.key = HexBytes(public)

    def __bytes__(self):
        return bytes(self.key)

    def __hash__(self):
        return hash(bytes(self))

    def __str__(self):
        return self.key.hex()

    def __eq__(self, other):
        if isinstance(other, self.__class__):
            return False
        return bytes(self) == bytes(other)

    def verify(self, smessage, signature):
        if len(signature) != 64:
            return False
        return checkvalid(signature, smessage, self.key)

class SigningKey:
    def __init__(self, secret=None, public=b''):
        secret = HexBytes(secret)
        public = HexBytes(public)
        if len(secret) == 32:
            self.seed = secret
            self.extended = HexBytes(extended_key(secret))
        elif len(secret) == 64:
            self.seed = None
            self.extended = secret
        else:
            raise KadenaKeysError("Key length error")

        _public = publickey(secret)

        if public and _public != public:
            raise KadenaKeysError("Public key does not match")
        self.verify_key = VerifyKey(_public)

    @classmethod
    def create(cls):
        return cls(secrets.token_bytes(32))

    @classmethod
    def from_seed(cls, seed, public=b''):
        return cls(secret=seed, public=public)

    @classmethod
    def from_encrypted(cls, enc_key, password):
        dec_key = decrypt_key(password, enc_key)
        return cls(secret=dec_key[:64], public=enc_key[64:96])

    @property
    def secret_key(self):
        if self.seed:
            return self.seed
        return self.extended

    def sign(self, message):
        return HexBytes(signature(message, self.extended, bytes(self.verify_key)))

    def __bytes__(self):
        return bytes(self.extended)

    def __hash__(self):
        return hash(bytes(self))

    def __str__(self):
        return self.extended.hex()

    def __eq__(self, other):
        if not isinstance(other, self.__class__):
            return False
        return bytes(self) == bytes(other)
