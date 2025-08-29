import pprint
from datetime import datetime

from .kadena_json import loads, dumps
from .pact_errors import PactError
from .kadena_exceptions import *
from .pact_rest_api import PactPublicMeta, ContPayload
from .kadena_json import validate_pact_result
from .kadena_json import validate_pact_event
from .kadena_json import validate_pact_continuation


class PactEvent:

    class _Module:
        def __init__(self, mod):
            if isinstance(mod, str):
                self._mod = mod
            elif isinstance(mod,dict):
                if mod['namespace']:
                    self._mod = mod['namespace']+'.'+mod['name']
                else:
                     self._mod = mod['name']

        def __str__(self):
            return self._mod


    def __init__(self, data):
        data = validate_pact_event(data)
        self.name = data['name']
        self.params = data['params']
        self.module = self._Module(data['module'])

    def __str__(self):
        return str(self.module) +"."+ self.name + "(" +", ".join(map(str,self.params))+")"




class ResultMeta:
    def __init__(self, dct):
        self.blockHash = dct.get('blockHash',None)
        self.blockHeight = int(dct.get('blockHeight',0))
        self.blockTime = datetime.fromtimestamp(dct['blockTime']//1000000) if 'blockTime' in dct else datetime.utcnow()
        self.prevBlockHash = dct.get('prevBlockHash', 0)

        pub_meta = dct.get('publicMeta', None)
        self.public = PactPublicMeta.from_dict(pub_meta) if pub_meta else None


class PactResultContinuation:
    def __init__(self, dct):
        dct = validate_pact_continuation(dct)
        self.continuation = dct['continuation']
        self.excuted = dct['executed']
        self.pactId = dct['pactId']
        self.step = dct['step']
        self.stepCount = dct['stepCount']
        self.stepHasRollback = dct['stepHasRollback']

        if dct['yield']:
            self.yied_data = dct['yield']['data']
            self.yield_provenance = dct['yield']['provenance']
            self.yield_source = dct['yield']['source']
        else:
            self.yied_data = None
            self.yield_provenance = None
            self.yield_source = None


class PactResult:
    def __init__(self, data_in):
        try:
            data_in = loads(data_in, validator=validate_pact_result)
        except KadenaJsonException as exp:
             raise PactResultException from exp

        self.gas = data_in['gas']
        self.reqKey = data_in['reqKey']

        self.events = [PactEvent(x) for x in data_in.get('events',[])]
        self.txId = data_in['txId']
        if 'continuation' in data_in and data_in['continuation']:
            self.continuation = PactResultContinuation(data_in['continuation'])
        else:
            self.continuation = None

        self.meta = ResultMeta(data_in['metaData']) if 'metaData' in data_in and data_in['metaData'] else None


        _res = data_in['result']
        self.successful = _res['status'] == 'success'
        if self.successful:
            self._result = _res['data']
            self.error = None
        else:
            self._result = None
            self.error = PactError(_res['error'])

    def __str__(self):
        if self.successful:
            return pprint.pformat(self.result)
        else:
            return str(self.error)

    @property
    def can_be_continued(self):
        return self.continuation != None

    @property
    def result(self):
        if not self.successful:
            raise PactResultException("Response not successful")
        return self._result

class PactResultList:
    def __init__(self, data_in):
        if isinstance(data_in, (str, bytes)):
            data_in = loads(data_in)

        def __process_result(_key, data):
            pr =  PactResult(data)
            if pr.reqKey != _key:
                raise PactResultException("Invalid result list: Keyed Key={:s} != Inside key:{:s}".format(_key, pr.reqKey))
            return pr

        self._inner = {k:__process_result(k, v) for k,v in data_in.items()}

    def __contains__(self, key):
        return key in self._inner

    def __getitem__(self, key):
        return self._inner[key]

    def keys(self):
        return self._inner.keys()

    def item(self):
        return self._inner.items()

    def values(self):
        return self._inner.values()