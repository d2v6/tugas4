import base64
import binascii
import io
import json
import math
import os
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

import tenseal as ts
import tenseal.sealapi
from ckks_config import get_profile

KEYS_DIR = Path(os.getenv("KEYS_DIR", Path(__file__).parent / "keys"))
PARAMS_FILE = "params.json"
SECRET_FILE = "secret.key"
PUBLIC_FILE = "public.key"

USER_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
PARAM_KEYS = ("poly_modulus_degree", "coeff_mod_bit_sizes", "global_scale_bits")


class CryptoError(Exception):
    """Raised for invalid keys, ciphertexts or encodings."""


def validate_user_id(user_id: str) -> str:
    if not isinstance(user_id, str) or not USER_ID_PATTERN.fullmatch(user_id):
        raise CryptoError("user_id must be 1-32 characters: letters, digits, '_' or '-'")
    return user_id


@dataclass
class Keyring:
    user_id: str
    context: ts.Context  # private context, holds the secret key
    params: dict  # profile name + PARAM_KEYS + library info

    @property
    def slot_count(self) -> int:
        return self.params["poly_modulus_degree"] // 2

    def public_context(self) -> bytes:
        return self.context.serialize(
            save_public_key=True,
            save_secret_key=False,
            save_galois_keys=False,
            save_relin_keys=True,
        )

    def public_params(self) -> dict:
        return {k: self.params[k] for k in PARAM_KEYS}

    def encrypt(self, values: float | list[float]) -> bytes:
        values = [values] if isinstance(values, (int, float)) else list(values)
        if not values or len(values) > self.slot_count:
            raise CryptoError(f"Need 1..{self.slot_count} values, got {len(values)}")
        if not all(isinstance(v, (int, float)) and math.isfinite(v) for v in values):
            raise CryptoError("Values must be finite numbers")
        return ts.ckks_vector(self.context, [float(v) for v in values]).serialize()

    def decrypt(self, ciphertext: bytes, length: int | None = None) -> list[float]:
        try:
            vector = ts.ckks_vector_from(self.context, ciphertext)
            values = vector.decrypt()
        except Exception as exc:
            raise CryptoError(f"Could not load or decrypt ciphertext: {exc}") from exc
        return values[:length] if length else values


def generate(user_id: str, profile_name: str | None = None) -> Keyring:
    validate_user_id(user_id)
    profile = get_profile(profile_name)
    context = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=profile["poly_modulus_degree"],
        coeff_mod_bit_sizes=profile["coeff_mod_bit_sizes"],
    )
    context.global_scale = 2 ** profile["global_scale_bits"]
    context.generate_relin_keys()
    params = {
        "user_id": user_id,
        "profile": profile["name"],
        **{k: profile[k] for k in PARAM_KEYS},
        "library": "tenseal",
        "library_version": ts.__version__,
    }
    return Keyring(user_id, context, params)


def _from_files(params_json: bytes, secret_key: bytes) -> Keyring:
    try:
        params = json.loads(params_json)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CryptoError("params.json is not valid JSON") from exc
    if not isinstance(params, dict):
        raise CryptoError("params.json must contain a JSON object")
    user_id = validate_user_id(params.get("user_id"))
    for field in ("profile", "library_version"):
        value = params.get(field)
        if not isinstance(value, str) or not value.strip():
            raise CryptoError(f"params.json requires a nonempty {field}")
    if params.get("library") != "tenseal":
        raise CryptoError("params.json must identify TenSEAL as the library")
    for field in ("poly_modulus_degree", "global_scale_bits"):
        if type(params.get(field)) is not int:
            raise CryptoError(f"params.json requires an integer {field}")
    bit_sizes = params.get("coeff_mod_bit_sizes")
    if not isinstance(bit_sizes, list) or not bit_sizes or any(type(size) is not int for size in bit_sizes):
        raise CryptoError("params.json requires a nonempty list of integer coeff_mod_bit_sizes")
    try:
        context = ts.context_from(secret_key)
    except Exception as exc:
        raise CryptoError(f"Could not load secret.key: {exc}") from exc
    if not context.is_private():
        raise CryptoError("secret.key does not contain a secret key")
    if not context.has_public_key():
        raise CryptoError("secret.key does not contain a public key")
    if not context.has_relin_keys():
        raise CryptoError("secret.key does not contain a relinearization key")
    parms = context.seal_context().data.key_context_data().parms()
    if parms.scheme().name != "CKKS":
        raise CryptoError("secret.key must contain a CKKS context")
    if parms.poly_modulus_degree() != params["poly_modulus_degree"]:
        raise CryptoError("Polynomial degree in secret.key does not match params.json")
    if [modulus.bit_count() for modulus in parms.coeff_modulus()] != bit_sizes:
        raise CryptoError("Coefficient modulus chain in secret.key does not match params.json")
    if math.frexp(context.global_scale) != (0.5, params["global_scale_bits"] + 1):
        raise CryptoError("Scale in secret.key does not match params.json")
    return Keyring(user_id, context, params)


def save(keyring: Keyring, directory: Path | None = None) -> Path:
    directory = Path(directory or KEYS_DIR / keyring.user_id)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / PARAMS_FILE).write_text(json.dumps(keyring.params, indent=2), encoding="utf-8")
    (directory / SECRET_FILE).write_bytes(keyring.context.serialize(save_secret_key=True, save_galois_keys=False))
    (directory / PUBLIC_FILE).write_bytes(keyring.public_context())
    return directory


def load(user_id: str, directory: Path | None = None) -> Keyring:
    validate_user_id(user_id)
    directory = Path(directory or KEYS_DIR / user_id)
    try:
        params_json = (directory / PARAMS_FILE).read_bytes()
        secret_key = (directory / SECRET_FILE).read_bytes()
    except FileNotFoundError as exc:
        raise CryptoError(f"No saved keys for '{user_id}'") from exc
    keyring = _from_files(params_json, secret_key)
    if keyring.user_id != user_id:
        raise CryptoError("The saved key files belong to a different user ID")
    return keyring


def saved_users() -> list[str]:
    if not KEYS_DIR.exists():
        return []
    return sorted(p.name for p in KEYS_DIR.iterdir() if (p / SECRET_FILE).exists())


def export_bundle(keyring: Keyring) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(PARAMS_FILE, json.dumps(keyring.params, indent=2))
        zf.writestr(SECRET_FILE, keyring.context.serialize(save_secret_key=True, save_galois_keys=False))
        zf.writestr(PUBLIC_FILE, keyring.public_context())
    return buffer.getvalue()


def import_bundle(data: bytes) -> Keyring:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            params_json = zf.read(PARAMS_FILE)
            secret_key = zf.read(SECRET_FILE)
    except (zipfile.BadZipFile, KeyError, OSError, RuntimeError) as exc:
        raise CryptoError(f"Invalid key bundle: {exc}") from exc
    return _from_files(params_json, secret_key)


def artifact_sizes(keyring: Keyring) -> dict:
    ctx = keyring.context
    only = {"save_public_key": False, "save_secret_key": False, "save_galois_keys": False, "save_relin_keys": False}
    sizes = {
        "params": len(ctx.serialize(**only)),
        "secret_key": len(ctx.serialize(**{**only, "save_secret_key": True})),
        "public_key": len(ctx.serialize(**{**only, "save_public_key": True})),
        "relin_key": len(ctx.serialize(**{**only, "save_relin_keys": True})),
        "public_context": len(keyring.public_context()),
        "ciphertext_fresh": len(keyring.encrypt(0.0)),
    }
    return {name: {"binary": n, "base64": 4 * math.ceil(n / 3)} for name, n in sizes.items()}


# --- Encoding helpers -------------------------------------------------------


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise CryptoError(f"Invalid Base64: {exc}") from exc


def preview(b64: str, length: int = 48) -> str:
    return b64 if len(b64) <= length else f"{b64[:length]}… ({len(b64):,} chars)"


def decode_ids(values: list[float], tolerance: float = 0.01) -> list[int]:
    result = []
    for v in values:
        rounded = round(v)
        if abs(v - rounded) > tolerance:
            raise CryptoError(f"Decrypted value {v} is not within {tolerance} of an integer")
        result.append(rounded)
    return result
