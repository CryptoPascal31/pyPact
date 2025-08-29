import pprint
from decimal import Decimal
from functools import partial
from collections.abc import Iterable
from enum import Enum
import re
from datetime import datetime, timedelta


from .kadena_json import loads, dumps

from .signers import Signer
from .kadena_exceptions import *
from .kadena_common import *

from .kadena_json import validate_pact_req_key_list


REQ_KEY_REGEXP = re.compile("^(\\w|-){43}$")
DEFAULT_TX_TIME_OFFSET = timedelta(seconds=10)


def _ensure_type(x, typ):
    try:
        return typ(x)
    except ValueError:
        raise InvalidPactType("Expected {!s}".format(typ))

def _ensure_request_key(x):
    REQUEST_KEY_SIZE = 43
    x = str(x)
    if len(x) != REQUEST_KEY_SIZE:
        raise InvalidPactType("Bad Request key format: should be a string of len={:d}".format(REQUEST_KEY_SIZE))
    return x

class SignerCabability:
    def __init__(self, name, *args):
        self.name = name
        self.args = list(args)

    def as_dict(self):
        return {"name":self.name, "args":self.args}


class PactPayload:
    PAYLOAD_TYPE = "undef"

    def _as_internal_dict(self):
        raise NotImplementedError()

    def as_dict(self):
        return {self.PAYLOAD_TYPE:self._as_internal_dict()}

    def is_valid(self):
        raise NotImplementedError()


class ExecPayload(PactPayload):
    PAYLOAD_TYPE = 'exec'

    def __init__(self, code=None, data=None):
        self.data = data
        self.code = code

    def _as_internal_dict(self):
        return {'data': self.data if self.data else {}, 'code':self.code}


class ContPayload(PactPayload):
    PAYLOAD_TYPE = "cont"
    def __init__(self):
        self.pactId = None
        self.rollback = False
        self.step = None
        self.data = {}
        self.proof = None

    @classmethod
    def continue_from_result(cls, res, proof):
        payl = cls()
        payl.pactId = res.pactId
        payl.step = res.step + 1
        if payl.step >= res.stepCount:
            raise KadenaInvalidException("Continuation Step invalid")
        payl.proof = proof
        return payl


    def _as_internal_dict(self):
        return {'pactId':self.pactId, 'rollback':self.rollback, 'step':self.step, 'data': self.data, 'proof': self.proof}


class PactPublicMeta:
    DEFAULT_SENDER = "PyKadena"
    DEFAULT_GAS_LIMIT = 400
    DEFAULT_GAS_PRICE = Decimal(1e-8)
    DEFAULT_TTL = 12*60*60

    def __init__(self):
        self._chainId = None
        self._sender = None
        self._gasLimit = None
        self._gasPrice = None
        self._ttl = None
        self._creationTime = None

    @classmethod
    def basic_meta(cls, chain, sender=None, gasLimit=None, gasPrice=None, **kwargs):
        mt = cls()
        mt.chainId = chain
        mt.sender = sender if sender else cls.DEFAULT_SENDER
        mt.gasLimit = gasLimit if gasLimit else cls.DEFAULT_GAS_LIMIT
        mt.gasPrice = gasPrice if gasPrice else cls.DEFAULT_GAS_PRICE
        mt.ttl = cls.DEFAULT_TTL
        return mt

    @classmethod
    def from_dict(cls, dct):
        mt = cls()
        mt.chainId = int(dct['chainId'])
        mt.creationTime = int(dct.get('creationTime', 0))
        mt.gasLimit = int(dct.get('gasLimit', 0))
        mt.gasPrice = Decimal(dct.get('gasPrice', 0.0))
        mt.sender = dct.get('sender', None)
        mt.ttl = int(dct.get('ttl', 0))
        return mt


    @property
    def chainId(self):
        return self._chainId

    @chainId.setter
    def chainId(self, val):
        self._chainId = str(val)

    @property
    def sender(self):
        return self._sender

    @sender.setter
    def sender(self, val):
        self._sender = str(val)

    @property
    def gasLimit(self):
        return self._gasLimit

    @gasLimit.setter
    def gasLimit(self, val):
        self._gasLimit = _ensure_type(val, int)

    @property
    def gasPrice(self):
        return self._gasPrice

    @gasPrice.setter
    def gasPrice(self, val):
        self._gasPrice = _ensure_type(val, float)

    @property
    def ttl(self):
        return self._ttl

    @ttl.setter
    def ttl(self, val):
        self._ttl = _ensure_type(val, int)

    @property
    def creationTime(self):
        if not self._creationTime:
            self.creationTime = datetime.now() - DEFAULT_TX_TIME_OFFSET
        return int(self._creationTime.timestamp())

    @creationTime.setter
    def creationTime(self, val):
        if isinstance(val, datetime):
            self._creationTime = val
        elif isinstance(val, int):
            self._creationTime = datetime.fromtimestamp(val)
        else:
            raise InvalidPactType("Error in datetime")

    def is_valid(self):
        return self.chainId is not None and self.sender is not None and self.gasLimit is not None and self.gasPrice is not None and self.ttl is not None

    def as_dict(self):
        return {'chainId': self.chainId, 'sender':self.sender, 'gasLimit':self.gasLimit, 'gasPrice':self.gasPrice, 'ttl':self.ttl, 'creationTime': self.creationTime}

class PactCommand:
    def __init__(self):
        self._meta = None
        self._signers = []
        self._signers_caps = []
        self.payload = None
        self._nonce = None
        self.networkId = None

    @classmethod
    def create(cls, pact_code, chain, networkId, **kwargs):
        cmd = cls()
        cmd.meta = PactPublicMeta.basic_meta(chain, **kwargs)
        cmd.networkId = networkId
        cmd.payload = ExecPayload(code=pact_code)
        return cmd

    @classmethod
    def create_continuation(cls, cont_result, proof,  networkId, **kwargs):
        cmd = cls()
        chain = int(cont_result.yield_provenance['targetChainId'])
        cmd.meta = PactPublicMeta.basic_meta(chain, **kwargs)
        cmd.networkId = networkId
        cmd.payload = ContPayload.continue_from_result(cont_result, proof)
        return cmd

    @property
    def meta(self):
        if not self._meta:
            self._meta = PactPublicMeta()
        return self._meta

    @meta.setter
    def meta(self, val):
        self._meta = val

    @property
    def nonce(self):
        if not self._nonce:
            self._nonce = str(datetime.utcnow())
        return self._nonce

    @nonce.setter
    def nonce(self, val):
        self._nonce = str(val)

    @property
    def hash(self):
        return k_hash_b64(self._cmd_json.encode())

    @property
    def sigs(self):
        msg = k_hash(self._cmd_json.encode())
        return [{'sig':bytes(x.sign(msg)).hex()} for x in self._signers]

    def add_signer(self, sig, *caps):
        if sig is None:
            return
        if sig in self._signers:
            idx = self._signers.index(sig)
            self._signers_caps[idx].extend(caps)
        else:
            self._signers.append(sig)
            if caps:
                self._signers_caps.append(list(caps))
            else:
                self._signers_caps.append([])

    def is_valid(self):
        return self.meta.is_valid() and self.payload is not None and self.nonce is not None

    @property
    def _cmd(self):
        def __prepare_signers(sig, caps):
            data = sig.as_dict()
            if caps:
                data['clist'] = [x.as_dict() for x in caps]
            return data
        signers = [__prepare_signers(*x) for x in zip(self._signers, self._signers_caps)]

        return {'networkId':self.networkId, 'payload': self.payload.as_dict() , 'signers': signers , 'meta': self.meta.as_dict(), 'nonce': self.nonce}


    @property
    def _cmd_json(self):
        return dumps(self._cmd)

    @property
    def _cmd_escaped_json(self):
        if not self.payload:
            return b''
        return dumps(self._cmd_json).encode()

    def as_dict(self, stringify=True):
        return {'hash': self.hash, 'sigs':self.sigs, 'cmd':self._cmd_json if stringify else self._cmd }

    @property
    def json(self):
        return dumps(self.as_dict(stringify=True))

    @property
    def listen_cmd(self):
        return ListenCommand(self.hash)

class PactCommandList(list):
    def __init__(self, *args):
        super().__init__()
        self.extend(args)

    def as_dict(self, stringify=True):
        return {"cmds": [x.as_dict(stringify=stringify) for x in self]}

    @property
    def json(self):
        return dumps(self.as_dict(stringify=True))

    @property
    def hash(self):
        return [x.hash for x in self]

class ListenCommand:
    def __init__(self, key):
        self._key = _ensure_request_key(key)

    def as_dict(self):
        return {"listen":self._key}

    @property
    def json(self):
        return dumps(self.as_dict())

class RequestKeysList(list):
    def __init__(self, *args):
        super().__init__()

        if len(args) == 1:
            try:
                data = loads(args[0], validator=validate_pact_req_key_list)
                self.extend(data['requestKeys'])
                return
            except KadenaJsonException:
                pass

        for rk in args:
            if not REQ_KEY_REGEXP.match(rk):
                raise ValueError("Invalid Request Key")
            self.append(rk)

    def as_dict(self):
        return {"requestKeys": [str(x) for x in self]}

    @property
    def json(self):
        return dumps(self.as_dict())


class SpvRequest:
    def __init__(self, req_key, target_chain):
        self.req_key = req_key
        self.target_chain = target_chain

    @classmethod
    def create_from_result(cls, result):
        if not result.can_be_continued:
            raise KadenaInvalidException("Result can not be continued")
        return cls(result.reqKey, int(result.continuation.yield_provenance['targetChainId']))

    def as_dict(self):
        return {'requestKey': self.req_key, 'targetChainId': str(self.target_chain)}

    @property
    def json(self):
        return dumps(self.as_dict())
