from functools import partialmethod
import simplejson
from .kadena_keys import *

class ChainWeaverWalletPasswordError(Exception):
    pass

class ChainWeaverWalletError(Exception):
    pass

FRONTEND_STORAGE_VERSION = 'StoreFrontend_Version'
BIP_STORAGE_VERSION = 'BIPStorage_Version'
BIP_STORAGE_DATA = 'BIPStorage_Data'
FRONTEND_STORAGE_DATA = 'StoreFrontend_Data'
BIP_STORAGE_ROOT_KEY = 'BIPStorage_RootKey'
FRONTEND_STORAGE_WALLET_KEYS = 'StoreFrontend_Wallet_Keys'

SUPPORTED_FRONTEND_STORAGE_VERSION = set([1,])
SUPPORTED_BIP_STORAGE_VERSION = set([0,])

class ChainWeaverWallet:
    def __init__(self, filename):
        self._master_key = None
        self._keys = {}
        self._raw = None
        self._load_file(filename)

    def _load_file(self, filename):
        try:
            with open(filename, "r") as fd:
                self._raw = simplejson.load(fd)
        except Exception as e:
            raise ChainWeaverWalletError from e

        for topic, supported in zip((BIP_STORAGE_VERSION, FRONTEND_STORAGE_VERSION), (SUPPORTED_BIP_STORAGE_VERSION, SUPPORTED_FRONTEND_STORAGE_VERSION)):
            if topic not in self._raw:
                raise ChainWeaverWalletError("Missing topic:{} in wallet".format(topic))
            if self._raw[topic] not in supported:
                raise ChainWeaverWalletError("{}:{:d} Not supported".format(topic, self._raw[topic]))

        # Sanity check
        self.load_master_key()


    def _load_element(self, topic, name):
        if topic not in self._raw:
            raise ChainWeaverWalletError("Missing topic:{} in wallet".format(topic))

        for (_name, _), data in self._raw[topic]:
            if _name == name:
                return data
        else:
            raise ChainWeaverWalletError("Missing element:{} in {} in wallet".format(name,topic))

    load_master_key = partialmethod(_load_element, BIP_STORAGE_DATA, BIP_STORAGE_ROOT_KEY)
    load_wallet_keys = partialmethod(_load_element, FRONTEND_STORAGE_DATA, FRONTEND_STORAGE_WALLET_KEYS)

    def import_master_key(self, password):
        _key = HexBytes(self.load_master_key())
        try:
            self._master_key = SigningKey.from_encrypted(_key, password)
        except KadenaKeysError as ex:
            raise ChainWeaverWalletPasswordError from ex

    def import_wallet_keys(self, password):
        for idx, data in self.load_wallet_keys():
            sk = HexBytes(data['pair']['private'])
            try:
                _key = SigningKey.from_encrypted(sk, password)
                self._keys[idx] = _key
                self._keys[_key.verify_key] = _key

            except KadenaKeysError as ex:
                raise ChainWeaverWalletPasswordError from ex

    def decrypt_wallet(self, password):
        self.import_master_key(password)

        try:
            self.import_wallet_keys(password)
        except ChainWeaverWalletPasswordError:
            # Should not happen since master key has been verified
            raise ChainWeaverWalletError("Error in wallets keys decrypt")

    def get_key(self, idx):
        if idx not in self._keys:
            raise ChainWeaverWalletError("Key does not exist")
        return self._keys[idx]

    def __len__(self):
        return len(self._keys)//2


    def __iter__(self):
        for i in range(len(self)):
            yield self._keys[i]
