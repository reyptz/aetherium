"""INSECURE test double for the KEM interface.

The mask below is derived from the PUBLIC key only, so anyone holding
(pk, C) recovers k_seed and the shared secret. This module provides NO
confidentiality. kem.py loads it only when AETHERIUM_ALLOW_STUB=1.
"""
import hashlib
import os
from typing import Tuple

# support both package-relative and top-level imports
try:
    from .utils import H256, xor_bytes
except Exception:
    from utils import H256, xor_bytes


PK_BYTES = 32
SK_BYTES = 32
CT_BYTES = 64


def _variable_length_mask(pk: bytes, length: int) -> bytes:
    """SHAKE-256 based mask of arbitrary length, derived from pk."""
    return hashlib.shake_256(pk + b"kem-mask").digest(length)


def keygen(seed: bytes = None) -> Tuple[bytes, bytes]:
    """Return (pk, sk). For the stub, sk is a 32-byte seed, pk = H256(sk)."""
    if seed is None:
        seed = os.urandom(32)
    sk = seed
    pk = H256(sk)
    return pk, sk


def enc(pk: bytes, k_seed: bytes = None) -> Tuple[bytes, bytes]:
    """Deterministic KEM.Enc(pk; k_seed) -> (ciphertext, shared_secret)

    The ciphertext embeds k_seed xored with a mask derived from pk.
    """
    if k_seed is None:
        k_seed = os.urandom(64)
    mask = _variable_length_mask(pk, len(k_seed))
    C = xor_bytes(k_seed, mask)
    SS = H256(k_seed + pk)
    return C, SS


def dec(sk: bytes, C: bytes) -> bytes:
    """Deterministic KEM.Dec(sk, C) -> shared_secret

    Recovers k_seed using sk -> pk, then derives SS.
    """
    pk = H256(sk)
    mask = _variable_length_mask(pk, len(C))
    k_seed = xor_bytes(C, mask)
    SS = H256(k_seed + pk)
    return SS
