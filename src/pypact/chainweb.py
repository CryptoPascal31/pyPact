from aiohttp import ClientSession, ClientError
import asyncio
from datetime import datetime, timedelta
from itertools import starmap
from functools import partial

from fastjsonschema import JsonSchemaException

#from .pact_parser_2 import PactParser
from .pact_rest_api import PactCommand, PactCommandList, RequestKeysList, ListenCommand, SignerCabability, SpvRequest
from .pact_result import PactResult, PactResultList
#from .pact_types import python_to_pact
#from .pact_builtin import describe_module, describe_keyset, define_keyset
from .kadena_exceptions import KadenaChainError,KadenaThrottlingError, KadenaTimeoutError, KadenaInvalidRequestError
from aiolimiter import AsyncLimiter

from .kadena_json import dumps, loads
from .kadena_json import validate_chainweb_info
from .kadena_json import validate_module_meta

DEFAULT_SENDER="pyKadena"

def urljoin(*args): return "/".join(args)

def sanitize_name(x): return x.replace("-", "_")

class KadenaChain:
    def __init__(self, kad, chain_id):
        self._kad = kad
        self.chain_id = chain_id

    @property
    def chain_url(self):
        return urljoin(self._kad.api_url, self._kad.network_id, "chain", str(self.chain_id))

    @property
    def pact_url(self):
        return urljoin(self.chain_url, "pact")

    @property
    def api_url(self):
        return urljoin(self.pact_url, "api", "v1")

    @property
    def session(self):
        return self._kad.session

    @property
    def limiter(self):
        return self._kad.limiter

    @property
    def net_id(self):
        return self._kad.network_id

    async def __request(self, req_type, data_in, is_api=True):
        _url = self.api_url if is_api else self.pact_url
        async with self.limiter:
            try:
                async with self.session.post(urljoin(_url, req_type), data=data_in) as resp:
                    if resp.status == 200:
                        return await resp.text()
                    if resp.status == 400:
                        raise KadenaInvalidRequestError("Request Error={:d}/{:s}".format(resp.status, await resp.text()))
                    if resp.status == 503:
                        raise KadenaThrottlingError()
                    if resp.status == 504:
                        raise KadenaTimeoutError()
                    raise KadenaChainError("HTTP Request code={:d}/{:s}".format(resp.status,resp.reason))

            except ClientError as exp:
                raise KadenaChainError from exp

    async def _request(self, *args, timeout=600.0, **kwargs):
        wait_time = 0.5
        timeout_dt = datetime.now() + timedelta(seconds=timeout)
        while True:
            try:
                return await self.__request(*args, **kwargs)
            except KadenaThrottlingError:
                await asyncio.sleep(wait_time)
                wait_time *= 1.666
            except KadenaTimeoutError:
                await asyncio.sleep(0.0)
            if datetime.now() > timeout_dt:
                raise KadenaChainError("Kadena Timeout Error")

    def create_command(self, pact_code, **kwargs):
        if 'sender' not in kwargs:
            kwargs['sender'] = DEFAULT_SENDER
        return PactCommand.create(pact_code, self.chain_id, self.net_id, **kwargs)

    async def local(self, cmd_in, **kwargs):
        if isinstance(cmd_in, str):
            cmd_in = self.create_command(cmd_in, **kwargs)
        return PactResult(await self._request("local", cmd_in.json))

    async def local_result(self, cmd_in, **kwargs):
        resp = await self.local(cmd_in, **kwargs)
        if resp.successful:
            return resp.result
        else:
            raise KadenaChainError(str(resp.error))

    async def send(self, *args):
        if isinstance(args[0], PactCommandList):
            cl = args[0]
        else:
            cl = PactCommandList(*args)
        return RequestKeysList(await self._request("send", cl.json))

    async def poll(self, *args):
        if isinstance(args[0], RequestKeysList):
            rkl = args[0]
        else:
            rkl = RequestKeysList(*args)
        return PactResultList(await self._request("poll", rkl.json))

    async def poll_until(self, *args):
        if isinstance(args[0], RequestKeysList):
            rkl = args[0]
        else:
            rkl = RequestKeysList(*args)

        while True:
            prl = PactResultList(await self._request("poll", rkl.json))
            for key in rkl:
                if key not in prl:
                    break
            else:
                break
            await asyncio.sleep(self._kad.POLL_TIME)
        return prl

    async def spv(self, data):
        if isinstance(data, PactResult):
            data = SpvRequest.create_from_result(data)

        _spv = await self._request("spv", data.json, is_api=False)
        return loads(_spv)

    async def spv_until(self, data):
        while True:
            try:
                return await self.spv(data)
            except KadenaInvalidRequestError:
                pass
            await asyncio.sleep(self._kad.POLL_TIME)


    async def listen(self, arg0):
        if isinstance(arg0, ListenCommand):
            request_key = arg0
        elif isinstance(arg0, (str, bytes)):
            request_key = ListenCommand(arg0)
        elif isinstance(arg0, PactCommand):
            request_key = arg0.listen_cmd
        else:
            raise ValueError("Argument error")

        for _ in range(10):
            try:
                return PactResult(await self._request("listen", request_key.json))
            except KadenaTimeoutError:
                #Tiemout retry
                pass


    @staticmethod
    def _split_namespace(str_in):
        names = str_in.split(".")
        if len(names) == 1:
            return ".", names[0]
        if len(names) == 2:
            return tuple(names)
        else:
            raise KadenaChainError("Incorrect module")

    async  def list_modules(self, namespace=None):
        data = await self.local_result("(list-modules)")

        if not namespace:
            return data
        else:
            return list(filter(lambda x: self._split_namespace(x)[0] == namespace, data))

class Chainweb:
    NAME = "Kadena XXX"
    MINIMUM_GAS_PRICE = 0.0
    MAX_REQUEST_PER_MINUTE = 60
    POLL_TIME = 2.0

    def __init__(self, server=None):
        self.session = None
        self.limiter = AsyncLimiter(self.MAX_REQUEST_PER_MINUTE, 60.0)
        self.server = server
        self.api_version = None
        self.network_id = None
        self.chains = {}

    def __str__(self):
        _str = self.NAME
        if self.network_id:
            _str += "/" + self.network_id
        if self.server:
            _str += "(" + self.server  + ")"
        return _str

    @property
    def api_url(self):
        return urljoin(self.server, "chainweb", self.api_version)

    def _get_connector(self):
        return None

    async def connect(self):
        self.session = ClientSession(headers={'Content-type':"application/json"}, json_serialize=dumps, connector=self._get_connector())
        try:
            await self._update_info()
        except:
            await self.close()
            raise

    async def close(self):
        await self.session.close()

    async def __aenter__(self):
        await self.connect()
        return self

    async def __aexit__(self, exc_t, exc_v, exc_tb):
        await self.close()

    async def _update_info(self):
        if not self.server:
            raise KadenaChainError("Server undefined")

        try:
            async with self.limiter:
                async with self.session.get(urljoin(self.server, "info")) as resp:
                    if resp.status != 200:
                        raise KadenaChainError("HTTP Request code={:d}/{:s}".format(resp.status,resp.reason))
                    data = await resp.text()
                    data = loads(data, validator=validate_chainweb_info)
        except ClientError as excp:
            raise KadenaChainError(str(excp))

        self.api_version = data["nodeApiVersion"]
        self.network_id = data["nodeVersion"]
        chains_list = sorted([int(x) for x in data["nodeChains"]])

        self.chains = {i:KadenaChain(self,i) for i in chains_list}
        for i,ch in self.chains.items():
            setattr(self, "chain{:d}".format(i), ch)


class ChainwebMainnet(Chainweb):
    NAME = "Kadena Mainnet"
    MINIMUM_GAS_PRICE = 1e-8

    def __init__(self):
        super().__init__("https://api.chainweb.com")

class ChainwebTestnet(Chainweb):
    NAME = "Kadena Testnet"
    MINIMUM_GAS_PRICE = 1e-9

    def __init__(self):
        super().__init__("https://api.testnet.chainweb.com")


#async def main():
#    print("Start")
#    async with Kadena("https://api.testnet.chainweb.com") as kad:
#        print("Connected")
#
#        async def __get_bal(ch):
#            mod = await kad.chains[ch].get_contract("coin")
#            return await mod.get_balance("merlu").local_result()
#
#        print(await asyncio.gather(*[__get_bal(i) for i in range(20)]))
#        await asyncio.sleep(1.0)
#        print(await asyncio.gather(*[__get_bal(i) for i in range(20)]))
#
#x = asyncio.run(main())
#async def main():
#    async with Kadena("https://api.testnet.chainweb.com") as kad:
#        print(await kad.chains[0].list_modules("hft"))
#
#asyncio.run(main())


#kad = Kadena("https://api.testnet.chainweb.com")
