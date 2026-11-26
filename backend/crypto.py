import base64
import binascii
import math
import time
from dataclasses import dataclass
from functools import lru_cache

import tenseal as ts
import tenseal.sealapi
from ckks_config import match_profile


class CryptoError(Exception):
    pass


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise CryptoError(f"Invalid Base64: {exc}") from exc


def read_params(context: ts.Context) -> dict:
    parms = context.seal_context().data.key_context_data().parms()
    scale_bits = math.log2(context.global_scale)
    return {
        "poly_modulus_degree": parms.poly_modulus_degree(),
        "coeff_mod_bit_sizes": [m.bit_count() for m in parms.coeff_modulus()],
        "global_scale_bits": int(scale_bits) if scale_bits.is_integer() else scale_bits,
    }


@dataclass
class PublicContext:
    context: ts.Context
    profile: str
    params: dict

    @property
    def slot_count(self) -> int:
        return self.params["poly_modulus_degree"] // 2

    @property
    def top_level(self) -> int:
        return self.context.seal_context().data.first_context_data().chain_index()

    def level(self, vector: ts.CKKSVector) -> int:
        parms_id = vector.ciphertext()[0].parms_id()
        return self.context.seal_context().data.get_context_data(parms_id).chain_index()

    def info(self, vector: ts.CKKSVector) -> dict:
        return {"level": self.level(vector), "scale_bits": math.log2(vector.ciphertext()[0].scale)}

    def encrypt(self, values: float | list[float]) -> ts.CKKSVector:
        values = [values] if isinstance(values, (int, float)) else list(values)
        return ts.ckks_vector(self.context, [float(v) for v in values])

    def load_ciphertext(self, data: bytes, *, size: int | None = None, fresh: bool = False) -> ts.CKKSVector:
        try:
            vector = ts.ckks_vector_from(self.context, data)
        except Exception as exc:
            raise CryptoError(f"Ciphertext could not be loaded for this context: {exc}") from exc
        ciphertext = vector.ciphertext()[0]
        if ciphertext.size() != 2:
            raise CryptoError("Ciphertext must have 2 polynomials (relinearized)")
        if size is not None and vector.size() != size:
            raise CryptoError(f"Expected {size} encrypted value(s), got {vector.size()}")
        if fresh:
            if self.level(vector) != self.top_level:
                raise CryptoError("Input ciphertext must be freshly encrypted (top level)")
            if ciphertext.scale != self.context.global_scale:
                raise CryptoError("Input ciphertext scale does not match the context scale")
        return vector


@lru_cache(maxsize=32)
def load_public_context(data: bytes) -> PublicContext:
    try:
        context = ts.context_from(data)
    except Exception as exc:
        raise CryptoError(f"Public context could not be loaded: {exc}") from exc
    if context.is_private():
        raise CryptoError("Context contains a secret key; the server must not receive it")
    if not context.has_public_key():
        raise CryptoError("Context has no public key")
    if not context.has_relin_keys():
        raise CryptoError("Context has no relinearization key")
    params = read_params(context)
    profile = match_profile(params)
    if profile is None:
        raise CryptoError(f"Parameters do not match any allowed profile: {params}")
    context.auto_relin = True
    context.auto_rescale = True
    context.auto_mod_switch = True
    return PublicContext(context, profile, params)


class Timer:
    def __init__(self):
        self.ms: dict[str, float] = {}

    def run(self, name: str, fn):
        start = time.perf_counter()
        result = fn()
        self.ms[name] = (time.perf_counter() - start) * 1000
        return result


def topup(pc: PublicContext, balance_ct: bytes, amount_ct: bytes) -> tuple[bytes, dict]:
    balance = pc.load_ciphertext(balance_ct, size=1)
    amount = pc.load_ciphertext(amount_ct, size=1, fresh=True)
    timer = Timer()
    try:
        new_balance = timer.run("add", lambda: balance + amount)
    except Exception as exc:
        raise CryptoError(f"Homomorphic addition failed: {exc}") from exc
    return new_balance.serialize(), timer.ms


def compute_bill(
    pc: PublicContext,
    quantity: ts.CKKSVector,
    prices: list[float],
    percents: list[float],
    fixed_cuts: list[float],
    timer: Timer,
) -> ts.CKKSVector:
    c_p = timer.run("encrypt_price", lambda: pc.encrypt(prices))
    c_d = timer.run("encrypt_discount", lambda: pc.encrypt([1 - d for d in percents]))
    c_k = timer.run("encrypt_cut", lambda: pc.encrypt(fixed_cuts))
    c_u = timer.run("mult_relin_rescale_1", lambda: c_p * quantity)
    c_v = timer.run("mult_relin_rescale_2", lambda: c_u * c_d)
    return timer.run("sub_cut", lambda: c_v - c_k)


def transact(
    pc: PublicContext,
    balance_ct: bytes,
    quantity_ct: bytes,
    metadata_ct: bytes,
    price: float,
    percent: float,
    fixed_cut: float,
) -> tuple[bytes, bytes, dict]:
    balance = pc.load_ciphertext(balance_ct, size=1)
    quantity = pc.load_ciphertext(quantity_ct, size=1, fresh=True)
    pc.load_ciphertext(metadata_ct, size=3, fresh=True)
    timer = Timer()
    try:
        bill = compute_bill(pc, quantity, [price], [percent], [fixed_cut], timer)
        new_balance = timer.run("sub_balance", lambda: balance - bill)
    except Exception as exc:
        raise CryptoError(f"Homomorphic evaluation failed: {exc}") from exc
    return bill.serialize(), new_balance.serialize(), timer.ms
