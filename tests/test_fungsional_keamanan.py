# Unit tests for U01-U05

import contextlib
import json
import math
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from decimal import Decimal
import requests

ROOT = Path(__file__).resolve().parents[1]
RESULTS = Path(__file__).resolve().parent / "results"
FRONTEND = ROOT / "frontend"
BACKEND = ROOT / "backend"
BACKEND_PYTHON = BACKEND / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
sys.path.insert(0, str(FRONTEND))

import api
import crypto

TOLERANCES = {"fast": (Decimal("0.01"), Decimal("0.000002")),
"precise": (Decimal("0.001"), Decimal("0.00000001")),}
ZERO = Decimal("0")

REOPEN_CLIENT = """
import json
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
import api
import crypto

keyring = crypto.import_bundle(Path(sys.argv[2]).read_bytes())
balance = api.check_balance(keyring.user_id)
history = api.transactions(keyring.user_id)
print(json.dumps({
    'params': keyring.params,
    'balance': keyring.decrypt(crypto.b64decode(balance['balance_ct']))[0],
    'history': [
        {
            'tx_id': row['tx_id'],
            'metadata': crypto.decode_ids(keyring.decrypt(crypto.b64decode(row['metadata_ct']))),
            'bill': keyring.decrypt(crypto.b64decode(row['bill_ct']))[0],
        }
        for row in history['transactions']
    ],
}))
"""

def decrypt(keyring, ciphertext):
    return keyring.decrypt(crypto.b64decode(ciphertext))

def hide_paths(text):
    return text.replace(str(ROOT) + os.sep, "").replace(str(Path.home()), "~")

def shorten(value):
    if isinstance(value, dict):
        return {key: shorten(item) for key, item in value.items()}
    if isinstance(value, list):
        return [shorten(item) for item in value]
    if isinstance(value, str) and len(value) > 64:
        return crypto.preview(value, 64)
    return value

def jsonable(value):
    if isinstance(value, Decimal):
        return float(value) if value.is_finite() else str(value)
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(item) for item in value]
    return value

class ShopSpecTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BACKEND_PYTHON.is_file():
            raise RuntimeError(f"Install the backend requirements first: {BACKEND_PYTHON}")
        workspace = cls.enterClassContext(tempfile.TemporaryDirectory())
        cls.folder = Path(workspace)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            cls.port = listener.getsockname()[1]
        previous_url = api.BACKEND_URL
        cls.addClassCleanup(setattr, api, "BACKEND_URL", previous_url)
        api.BACKEND_URL = f"http://127.0.0.1:{cls.port}"
        cls.addClassCleanup(cls.stop_backend)
        cls.start_backend()

    @classmethod
    def start_backend(cls):
        cls.backend = subprocess.Popen(
            [str(BACKEND_PYTHON), "-m", "uvicorn", "main:app",
                "--host", "127.0.0.1", "--port", str(cls.port), "--log-level", "warning",],
            cwd=BACKEND,
            env={**os.environ, "DB_PATH": str(cls.folder / "shop.db")},
        )
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if cls.backend.poll() is not None:
                raise RuntimeError(f"Backend exited with code {cls.backend.returncode}")
            try:
                if requests.get(f"{api.BACKEND_URL}/health", timeout=0.5).ok:
                    return
            except requests.RequestException:
                pass
            time.sleep(0.1)
        raise RuntimeError("Backend did not become ready")

    @classmethod
    def stop_backend(cls):
        backend = getattr(cls, "backend", None)
        if backend is not None and backend.poll() is None:
            backend.terminate()
            try:
                backend.wait(timeout=10)
            except subprocess.TimeoutExpired:
                backend.kill()
                backend.wait()

    def run(self, result=None):
        self.records = {}
        self.current = None
        started = time.strftime("%Y-%m-%d %H:%M:%S")
        result = super().run(result)
        problems = [
            (kind, test, trace)
            for kind, entries in (("ERROR", result.errors), ("FAIL", result.failures))
            for test, trace in entries
            if test is self or getattr(test, "test_case", None) is self
        ]
        name = self.id().rsplit(".", 1)[-1]
        report = {
            "test": name,
            "started": started,
            "result": problems[0][0] if problems else "PASS",
            "records": self.records,
            "failures": [
                {"type": kind, "test": str(test), "traceback": hide_paths(trace).splitlines()} for kind, test, trace in problems
            ],
        }
        path = RESULTS / name.split("_")[1] / f"{name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return result

    @contextlib.contextmanager
    def scenario(self, name):
        self.current = name
        self.records.setdefault(name, [])
        with self.subTest(scenario=name):
            yield

    def record(self, profile, check, **fields):
        entry = jsonable({"profile": profile, "check": check, **fields})
        print(json.dumps(entry, ensure_ascii=False), flush=True)
        self.records.setdefault(self.current, []).append(entry)

    def account(self, case, profile):
        return crypto.generate(f"{case}-{profile}", profile)

    def measure(self, profile, value, expected, check, amount=ZERO, **fields):
        actual = Decimal(str(value))
        expected = Decimal(expected)
        floor, rate = TOLERANCES[profile]
        limit = floor + rate * abs(Decimal(amount))
        error = abs(actual - expected) if actual.is_finite() else None
        self.record(profile, check, expected=expected, raw=float(value), error=error, limit=limit,
                    within_limit=error is not None and error <= limit, **fields)
        return error, limit

    def assertAmount(self, profile, value, expected, check, amount=ZERO, **fields):
        error, limit = self.measure(profile, value, expected, check, amount, **fields)
        self.assertIsNotNone(error, f"{check}: nonfinite result")
        self.assertLessEqual(error, limit, check)

    def assertWrong(self, profile, value, expected, check, amount=ZERO, **fields):
        error, limit = self.measure(profile, value, expected, check, amount, **fields)
        if error is not None:
            self.assertGreater(error, limit, check)

    def test_u01_activate_and_check_zero(self):
        with self.scenario("activate and check the zero balance"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    key = self.account("u01", profile)
                    payload, activation = api.activate(key)
                    self.record(profile, "activation", request="POST /activate", sent=shorten(payload),
                                received=shorten(activation))
                    self.assertEqual(activation["status"], "activated")
                    self.assertEqual(activation["profile"], profile)
                    self.assertEqual(activation["user_id"], key.user_id)
                    checked = api.check_balance(key.user_id)
                    self.record(profile, "CheckBalance after activation", request=f"GET /balance/{key.user_id}",
                                received=shorten(checked),
                                same_ciphertext_as_activation=activation["balance_ct"] == checked["balance_ct"])
                    self.assertEqual(checked["user_id"], key.user_id)
                    self.assertEqual(activation["balance_ct"], checked["balance_ct"])
                    self.assertAmount(profile, decrypt(key, checked["balance_ct"])[0], ZERO, "initial balance")

    def test_u02_restore_keys_and_restart_backend(self):
        with self.scenario("restore keys and restart the backend"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    key = self.account("u02", profile)
                    path = self.folder / f"{key.user_id}.zip"
                    path.write_bytes(crypto.export_bundle(key))
                    params = key.params.copy()
                    api.activate(key)
                    api.topup(key, 100000)
                    _, purchase = api.transact(key, 1, 2, 3, "COMBO")
                    self.record(profile, "before the restart: activate, topup 100000, Strawberry Cake x2 with COMBO",
                                key_bundle_bytes=path.stat().st_size, tx_id=purchase["tx_id"])
                    del key
                    self.stop_backend()
                    self.start_backend()
                    reopened = subprocess.run(
                        [sys.executable, "-c", REOPEN_CLIENT, str(FRONTEND), str(path)],
                        env={**os.environ, "BACKEND_URL": api.BACKEND_URL},
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(reopened.returncode, 0, reopened.stderr)
                    result = json.loads(reopened.stdout)
                    self.record(profile, "new client process with the imported key bundle, after the backend restart",
                                params_restored=result["params"] == params,
                                history_tx_ids=[row["tx_id"] for row in result["history"]],
                                history_metadata=[row["metadata"] for row in result["history"]])
                    self.assertEqual(result["params"], params)
                    self.assertEqual(len(result["history"]), 1)
                    row = result["history"][0]
                    self.assertEqual(row["tx_id"], purchase["tx_id"])
                    self.assertEqual(row["metadata"], [1, 2, 3])
                    bill = Decimal("22000")
                    self.assertAmount(profile, row["bill"], bill, "restored bill", bill)
                    self.assertAmount(profile, result["balance"], Decimal("78000"), "restored balance", bill)

    def test_u03_distinct_keys_isolate_accounts_with_the_same_parameters(self):
        with self.scenario("distinct keys isolate accounts with the same parameters"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    first = self.account("u03-first", profile)
                    second = self.account("u03-second", profile)
                    self.record(profile, "two keyrings made with the same profile",
                                same_params=first.public_params() == second.public_params(),
                                different_public_contexts=first.public_context() != second.public_context())
                    self.assertEqual(first.public_params(), second.public_params())
                    self.assertNotEqual(first.public_context(), second.public_context())
                    for key, amount in ((first, 30000), (second, 50000)):
                        api.activate(key)
                        api.topup(key, amount)
                    _, first_purchase = api.transact(first, 1, 1, 0, None)
                    _, second_purchase = api.transact(second, 4, 1, 0, None)
                    for key, purchase, expected, bill in (
                        (first, first_purchase, Decimal("17500"), Decimal("12500")),
                        (second, second_purchase, Decimal("42000"), Decimal("8000")),
                    ):
                        balance = api.check_balance(key.user_id)
                        self.assertAmount(profile, decrypt(key, balance["balance_ct"])[0], expected,
                                          f"{key.user_id} balance", bill)
                        rows = api.transactions(key.user_id)["transactions"]
                        self.record(profile, f"{key.user_id} history", own_tx_id=purchase["tx_id"],
                                    history_tx_ids=[row["tx_id"] for row in rows])
                        self.assertEqual([row["tx_id"] for row in rows], [purchase["tx_id"]])
                    check = "second key decrypts the first account's balance"
                    try:
                        wrong_value = decrypt(second, first_purchase["balance_ct"])[0]
                    except crypto.CryptoError as exc:
                        self.record(profile, check, rejected=str(exc))
                    else:
                        self.assertWrong(profile, wrong_value, Decimal("17500"), check, 12500)

    def test_u04_repeated_integer_and_decimal_topups(self):
        with self.scenario("repeated integer and decimal top-ups"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    key = self.account("u04", profile)
                    api.activate(key)
                    expected = ZERO
                    for amount in map(Decimal, ("100000", "0.50", "30.25", "2000")):
                        _, response = api.topup(key, float(amount))
                        expected += amount
                        self.assertAmount(profile, decrypt(key, response["balance_ct"])[0],
                                          expected, f"after topup {amount}")
                    stored = api.check_balance(key.user_id)["balance_ct"]
                    self.record(profile, "stored balance after the last topup",
                                stored_balance_equals_response=stored == response["balance_ct"])
                    self.assertEqual(stored, response["balance_ct"])

    def test_u05_discounted_bills_balances_and_history(self):
        # All purchases use product 1 (Strawberry Cake, Rp 12500).
        orders = [
            (1, None, 0, Decimal("12500")),
            (2, "HEMAT10", 1, Decimal("22500")),
            (3, "POTONG500", 2, Decimal("37000")),
            (4, "COMBO", 3, Decimal("44500")),
        ]
        with self.scenario("discounted bills, balances and history"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    key = self.account("u05", profile)
                    api.activate(key)
                    api.topup(key, 200000)
                    expected_balance = Decimal("200000")
                    bills_applied = ZERO
                    expected_history = []
                    for quantity, code, discount_id, bill in orders:
                        payload, purchase = api.transact(key, 1, quantity, discount_id, code)
                        expected_balance -= bill
                        bills_applied += abs(bill)
                        self.assertAmount(profile, decrypt(key, purchase["bill_ct"])[0], bill,
                                          f"{code or 'NONE'} bill", abs(bill))
                        self.assertAmount(profile, decrypt(key, purchase["balance_ct"])[0], expected_balance,
                                          f"{code or 'NONE'} balance", bills_applied)
                        expected_history.append((payload, purchase, quantity, discount_id, bill))
                    checked = api.check_balance(key.user_id)
                    self.assertAmount(profile, decrypt(key, checked["balance_ct"])[0], expected_balance,
                                      "final stored balance", bills_applied)
                    rows = api.transactions(key.user_id)["transactions"]
                    self.record(profile, "transaction history", rows=len(rows), expected_rows=len(expected_history))
                    self.assertEqual(len(rows), len(expected_history))
                    for row, (payload, purchase, quantity, discount_id, bill) in zip(
                        rows, expected_history, strict=True
                    ):
                        metadata = crypto.decode_ids(decrypt(key, row["metadata_ct"]))
                        self.record(profile, f"history row for quantity {quantity}",
                                    tx_id_matches=row["tx_id"] == purchase["tx_id"],
                                    bill_ct_matches=row["bill_ct"] == purchase["bill_ct"],
                                    metadata_ct_matches=row["metadata_ct"] == payload["metadata_ct"],
                                    metadata=metadata, expected_metadata=[1, quantity, discount_id])
                        self.assertEqual(row["tx_id"], purchase["tx_id"])
                        self.assertEqual(row["bill_ct"], purchase["bill_ct"])
                        self.assertEqual(row["metadata_ct"], payload["metadata_ct"])
                        self.assertEqual(metadata, [1, quantity, discount_id])
                        self.assertAmount(profile, decrypt(key, row["bill_ct"])[0], bill,
                                          f"history bill {quantity}", abs(bill))


if __name__ == "__main__":
    unittest.main(verbosity=2)
