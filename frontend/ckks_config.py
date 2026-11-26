import json
import os
from pathlib import Path

CONFIG_PATH = Path(os.getenv("CKKS_CONFIG", Path(__file__).parent.parent / "config" / "ckks_profiles.json"))


def load_config() -> dict:
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def get_profile(name: str | None = None) -> dict:
    config = load_config()
    name = name or os.getenv("CKKS_PROFILE") or config["default_profile"]
    if name not in config["profiles"]:
        raise ValueError(f"Unknown CKKS profile '{name}'. Options: {list(config['profiles'])}")
    return {"name": name, **config["profiles"][name]}
