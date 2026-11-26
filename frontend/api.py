import os

import requests

import crypto
from crypto import Keyring

BACKEND_URL = os.getenv("BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")
TIMEOUT = 120


class ApiError(Exception):
    def __init__(self, status: int, detail):
        self.status = status
        self.detail = detail
        super().__init__(f"HTTP {status}: {detail}")


def _request(method: str, path: str, **kwargs) -> dict:
    response = requests.request(method, f"{BACKEND_URL}{path}", timeout=TIMEOUT, **kwargs)
    try:
        body = response.json()
    except ValueError:
        body = {"detail": response.text}
    if not response.ok:
        raise ApiError(response.status_code, body.get("detail", body))
    return body


def activate(keyring: Keyring) -> tuple[dict, dict]:
    payload = {
        "user_id": keyring.user_id,
        "params": keyring.public_params(),
        "public_context": crypto.b64encode(keyring.public_context()),
        "balance_ct": crypto.b64encode(keyring.encrypt(0)),
    }
    return payload, _request("POST", "/activate", json=payload)


def check_balance(user_id: str) -> dict:
    return _request("GET", f"/balance/{user_id}")


def topup(keyring: Keyring, amount: float) -> tuple[dict, dict]:
    payload = {"user_id": keyring.user_id, "amount_ct": crypto.b64encode(keyring.encrypt(amount))}
    return payload, _request("POST", "/topup", json=payload)


def transact(keyring: Keyring, product_id: int, quantity: int, discount_id: int, discount_code: str | None) -> tuple[dict, dict]:
    payload = {
        "user_id": keyring.user_id,
        "product_id": product_id,
        "discount_code": discount_code,
        "quantity_ct": crypto.b64encode(keyring.encrypt(quantity)),
        "metadata_ct": crypto.b64encode(keyring.encrypt([product_id, quantity, discount_id])),
    }
    return payload, _request("POST", "/transact", json=payload)


def transactions(user_id: str) -> dict:
    return _request("GET", f"/transactions/{user_id}")


def catalog() -> dict:
    return _request("GET", "/catalog")
