import yaml
from hexbytes import HexBytes

from .kadena_keys import SigningKey, VerifyKey
from .chainweaver_wallet import ChainWeaverWallet

class Signer:
    SCHEME = None

    @property
    def scheme(self):
        return self.SCHEME

    @property
    def pubKey(self):
        raise NotImplementedError()

    @property
    def addr(self):
        raise NotImplementedError()

    def sign(self, data):
        raise NotImplementedError()

    def as_dict(self):
        dct =  {'scheme':self.scheme, 'pubKey': self.pubKey, 'addr': self.addr}
        return dct

class KdaSigner(Signer):
    SCHEME = "ED25519"

    def __init__(self, key):
        self._key = key

    def sign(self, data):
        return self._key.sign(data)

    def verify(self, smessage, signature):
        return self._key.verify_key.verify(smessage, signature)

    @classmethod
    def from_encrypted_key(cls, enc_key, password):
        return cls(SigningKey.from_encrypted(HexBytes(enc_key), password))

    @classmethod
    def from_file(cls, yaml_file):
        with open(yaml_file, "r") as fd:
            data = yaml.safe_load(fd)
        return cls(SigningKey(data['secret'], data['public']))

    def save_to_file(self, yaml_file):
        _pub = bytes(self._key.verify_key).hex()
        _sec = bytes(self._key.secret_key).hex()
        _yaml_data = {'public':_pub, 'secret':_sec}
        with open(yaml_file, "w") as fd:
            yaml.dump(_yaml_data, fd, default_flow_style=False)


    @classmethod
    def create(cls):
        return cls(SigningKey.create())

    @classmethod
    def from_wallet(cls, wallet_file, key_index, password):
        wallet = ChainWeaverWallet(wallet_file)
        wallet.decrypt_wallet(password)
        return cls(wallet.get_key(key_index))

    @property
    def pubKey(self):
       return bytes(self._key.verify_key).hex()

    @property
    def k_account(self):
        return "k:"+self.pubKey

    @property
    def addr(self):
        return self.pubKey

    def __hash__(self):
        return hash(self._key)

    def __str__(self):
        return str(self._key)

    def __eq__(self, other):
        if not isinstance(other, self.__class__):
            return False
        return self._key == other._key
