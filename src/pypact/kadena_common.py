import base64
import hashlib

def _ensure_bytes(x):
    if isinstance(x, str):
        return x.encode('ascii')
    else:
        return x

def b64_encode(data):
    data = _ensure_bytes(data)   
    encoded = base64.urlsafe_b64encode(data).rstrip(b'=')
    return encoded.decode('ascii')

_PADDING_TABLE = [b"", b"===", b"==", b"="]

def b64_decode(data):
    data = _ensure_bytes(data)
    padding = _PADDING_TABLE[len(data)%4]
    return base64.urlsafe_b64decode(data+padding)
    
def k_hash(data):
    hs = hashlib.blake2b(digest_size=32)
    hs.update(data)
    return hs.digest()
    
def k_hash_b64(data):
    return b64_encode(k_hash(data))