class InvalidPactType(Exception):
    pass

class KadenaInvalidException(Exception):
    pass

class KadenaJsonException(Exception):
    pass

class PactResultException(Exception):
    pass

class KadenaChainError(Exception):
    pass

class KadenaInvalidRequestError(KadenaChainError):
    pass

class KadenaThrottlingError(KadenaChainError):
    pass

class KadenaTimeoutError(KadenaChainError):
    pass