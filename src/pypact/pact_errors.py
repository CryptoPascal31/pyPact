from enum import Enum

from .kadena_exceptions import PactResultException
from .kadena_json import validate_pact_error

class PactErrorType(Enum):
    EVAL = "EvalError"
    ARGS = "ArgsError"
    DB = "DbError"
    TX_FAILURE = "TxFailure"
    SYNTAX = "SyntaxError"
    GAS = "GasError"

class PactErrorException(PactResultException):
    def __init__(self, pact_error):
        self._pact_error = pact_error

    @property
    def message(self):
        return self._pact_error.msg

    @property
    def callStack(self):
        return self._pact_error.callStack

    @property
    def info(self):
        return self._pact_error.info

    def __str__(self):
        return str(self._pact_error)


class EvalErrorException(PactErrorException):
    pass

class ArgsErrorException(PactErrorException):
    pass

class DbErrorException(PactErrorException):
    pass

class TxFailureErrorException(PactErrorException):
    pass

class SyntaxErrorException(PactErrorException):
    pass

class GasErrorException(PactErrorException):
    pass

class PactError:

    _EXCEPTIONS_TABLE = { PactErrorType.EVAL: EvalErrorException,
                          PactErrorType.ARGS: ArgsErrorException,
                          PactErrorType.DB: DbErrorException,
                          PactErrorType.TX_FAILURE: TxFailureErrorException,
                          PactErrorType.SYNTAX: SyntaxErrorException,
                          PactErrorType.GAS: GasErrorException,
                         }

    def __init__(self, data):
        data = validate_pact_error(data)
        self.msg = data['message']
        self.info = data['info']
        self.type = PactErrorType(data['type'])
        self.callstack = data['callStack']

    def __str__(self):
        return str(self.type)+':'+self.msg

    def to_exception(self):
        excp_class = self._EXCEPTIONS_TABLE[self.type]
        return excp_class(self)
