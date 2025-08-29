from .basic import (bytes_to_clamped_scalar,
                             bytes_to_scalar, scalar_to_bytes,
                             bytes_to_element, Base)
import hashlib, binascii


def H(m):
    return hashlib.sha512(m).digest()

def sk_to_a_rH(sk):
    if len(sk) == 32:
        # This is a seed
        h = H(sk)
        a = bytes_to_clamped_scalar(h[:32])
        RH = h[32:]
    elif len(sk) == 64:
        # This is an extended key
        a = bytes_to_scalar(sk[:32])
        RH = sk[32:]
    else:
        raise ValueError("Bad signing key length %d" % len(sk))
    return a, RH

def extended_key(sk):
    a, RH = sk_to_a_rH(sk)
    return scalar_to_bytes(a) + RH

def publickey(sk):
    a, _ = sk_to_a_rH(sk)
    A = Base.scalarmult(a)
    return A.to_bytes()

def Hint(m):
    h = H(m)
    return int(binascii.hexlify(h[::-1]), 16)

def signature(m,sk,pk):
    a, RH = sk_to_a_rH(sk)
    r = Hint(RH + m)
    R = Base.scalarmult(r)
    R_bytes = R.to_bytes()
    S = r + Hint(R_bytes + pk + m) * a
    return R_bytes + scalar_to_bytes(S)

def checkvalid(s, m, pk):
    if len(s) != 64: raise Exception("signature length is wrong")
    if len(pk) != 32: raise Exception("public-key length is wrong")
    R = bytes_to_element(s[:32])
    A = bytes_to_element(pk)
    S = bytes_to_scalar(s[32:])
    h = Hint(s[:32] + pk + m)
    v1 = Base.scalarmult(S)
    v2 = R.add(A.scalarmult(h))
    return v1==v2
