import json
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

    def account(self, case, profile):
        return crypto.generate(f"{case}-{profile}", profile)

    def assertAmount(self, profile, value, expected, label, amount=ZERO):
        actual = Decimal(str(value))
        floor, rate = TOLERANCES[profile]
        limit = floor + rate * amount
        self.assertTrue(actual.is_finite(), f"{label}: nonfinite result {actual}")
        error = abs(actual - expected)
        print(
            f"{profile:<7} {label + ':':<33} expected={str(expected):>9} "
            f"raw={str(actual):>24} error={str(error):>22} limit={str(limit):>10}",
            flush=True,
        )
        self.assertLessEqual(error, limit, label)

    def test_u01_activate_and_check_zero(self):
        for profile in TOLERANCES:
            with self.subTest(profile=profile):
                key = self.account("u01", profile)
                _, activation = api.activate(key)
                self.assertEqual(activation["status"], "activated")
                self.assertEqual(activation["profile"], profile)
                self.assertEqual(activation["user_id"], key.user_id)
                checked = api.check_balance(key.user_id)
                self.assertEqual(checked["user_id"], key.user_id)
                self.assertEqual(activation["balance_ct"], checked["balance_ct"])
                self.assertAmount(
                    profile, decrypt(key, checked["balance_ct"])[0], ZERO, "U01 initial balance"
                )

    def test_u02_restore_keys_and_restart_backend(self):
        for profile in TOLERANCES:
            with self.subTest(profile=profile):
                key = self.account("u02", profile)
                path = self.folder / f"{key.user_id}.zip"
                path.write_bytes(crypto.export_bundle(key))
                params = key.params.copy()
                api.activate(key)
                api.topup(key, 100000)
                _, purchase = api.transact(key, 1, 2, 3, "COMBO")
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
                self.assertEqual(result["params"], params)
                self.assertEqual(len(result["history"]), 1)
                row = result["history"][0]
                self.assertEqual(row["tx_id"], purchase["tx_id"])
                self.assertEqual(row["metadata"], [1, 2, 3])
                bill = Decimal("22000")
                self.assertAmount(profile, row["bill"], bill, "U02 restored bill", bill)
                self.assertAmount(profile, result["balance"], Decimal("78000"),
                                  "U02 restored balance", bill)

    def test_u03_distinct_keys_isolate_accounts_with_the_same_parameters(self):
        for profile in TOLERANCES:
            with self.subTest(profile=profile):
                first = self.account("u03-first", profile)
                second = self.account("u03-second", profile)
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
                    self.assertAmount(
                        profile, decrypt(key, balance["balance_ct"])[0], expected,
                        f"U03 {key.user_id} balance", bill,
                    )
                    records = api.transactions(key.user_id)["transactions"]
                    self.assertEqual([row["tx_id"] for row in records], [purchase["tx_id"]])
                try:
                    wrong_value = decrypt(second, first_purchase["balance_ct"])[0]
                except crypto.CryptoError as exc:
                    print(f"{profile} U03 wrong key: rejected ({exc})", flush=True)
                else:
                    wrong = Decimal(str(wrong_value))
                    print(f"{profile} U03 wrong key: expected=17500 raw={wrong}", flush=True)
                    floor, rate = TOLERANCES[profile]
                    if wrong.is_finite():
                        self.assertGreater(abs(wrong - Decimal("17500")), floor + rate * 12500)

    def test_u04_repeated_integer_and_decimal_topups(self):
        for profile in TOLERANCES:
            with self.subTest(profile=profile):
                key = self.account("u04", profile)
                api.activate(key)
                expected = ZERO
                for amount in map(Decimal, ("100000", "0.50", "30.25", "2000")):
                    _, response = api.topup(key, float(amount))
                    expected += amount
                    self.assertAmount(profile, decrypt(key, response["balance_ct"])[0],
                                      expected, f"U04 after topup {amount}")
                self.assertEqual(
                    api.check_balance(key.user_id)["balance_ct"], response["balance_ct"]
                )

    def test_u05_discounted_bills_balances_and_history(self):
        # All purchases use product 1 (Strawberry Cake, Rp 12500).
        orders = [
            (1, None, 0, Decimal("12500")),
            (2, "HEMAT10", 1, Decimal("22500")),
            (3, "POTONG500", 2, Decimal("37000")),
            (4, "COMBO", 3, Decimal("44500")),
        ]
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
                    self.assertAmount(
                        profile, decrypt(key, purchase["bill_ct"])[0], bill,
                        f"U05 {code or 'NONE'} bill", abs(bill),
                    )
                    self.assertAmount(
                        profile, decrypt(key, purchase["balance_ct"])[0], expected_balance,
                        f"U05 {code or 'NONE'} balance", bills_applied,
                    )
                    expected_history.append((payload, purchase, quantity, discount_id, bill))
                checked = api.check_balance(key.user_id)
                self.assertAmount(
                    profile, decrypt(key, checked["balance_ct"])[0], expected_balance,
                    "U05 final stored balance", bills_applied,
                )
                rows = api.transactions(key.user_id)["transactions"]
                self.assertEqual(len(rows), len(expected_history))
                for row, (payload, purchase, quantity, discount_id, bill) in zip(
                    rows, expected_history, strict=True
                ):
                    self.assertEqual(row["tx_id"], purchase["tx_id"])
                    self.assertEqual(row["bill_ct"], purchase["bill_ct"])
                    self.assertEqual(row["metadata_ct"], payload["metadata_ct"])
                    self.assertEqual(
                        crypto.decode_ids(decrypt(key, row["metadata_ct"])),
                        [1, quantity, discount_id],
                    )
                    self.assertAmount(profile, decrypt(key, row["bill_ct"])[0], bill,
                                      f"U05 history bill {quantity}", abs(bill))


if __name__ == "__main__":
    unittest.main(verbosity=2)
