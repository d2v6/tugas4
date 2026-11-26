import json
import os
from pathlib import Path

CONFIG_PATH = Path(os.getenv("CKKS_CONFIG", Path(__file__).parent.parent / "config" / "ckks_profiles.json"))


def load_profiles() -> dict:
    data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    return data["profiles"]


def match_profile(params: dict) -> str | None:
    keys = ("poly_modulus_degree", "coeff_mod_bit_sizes", "global_scale_bits")
    for name, profile in load_profiles().items():
        if all(params.get(k) == profile[k] for k in keys):
            return name
    return None
