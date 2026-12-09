# Unit tests for numerical accuracy

import contextlib
import json
import math
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from decimal import Decimal
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
RESULTS = Path(__file__).resolve().parent / "results"
FRONTEND = ROOT / "frontend"
BACKEND = ROOT / "backend"
BACKEND_PYTHON = BACKEND / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
sys.path.insert(0, str(FRONTEND))

import api
import crypto

PROFILES = ("fast", "precise")
TOLERANCES = {
    "fast": (Decimal("0.01"), Decimal("0.000002")),
    "precise": (Decimal("0.001"), Decimal("0.00000001")),
}
ZERO = Decimal(0)

PRODUCTS = {
    1: ("Strawberry Cake", Decimal(12500)),
    2: ("Chocolate Cake", Decimal(15000)),
    3: ("Cheesecake", Decimal(18000)),
    4: ("Coffee", Decimal(8000)),
    5: ("Croissant", Decimal("9500.50")),
}

DISCOUNTS = {
    0: (None, Decimal(0), Decimal(0)),
    1: ("HEMAT10", Decimal("0.10"), Decimal(0)),
    2: ("POTONG500", Decimal(0), Decimal(500)),
    3: ("COMBO", Decimal("0.10"), Decimal(500)),
}

# Five sequential transaction chains combining topup, non-discounted transact, and discounted transact.
# Each step is ("topup", amount_str) or ("transact", product_id, quantity, discount_id).
CHAINS = [
    (
        "rangkaian_1",
        "4 operasi setelah Activate: kombinasi topup, transaksi diskon COMBO hingga saldo nol, topup lagi, dan transaksi tanpa diskon.",
        [
            ("topup", "22000"),
            ("transact", 1, 2, 3),
            ("topup", "50000"),
            ("transact", 4, 1, 0),
        ],
    ),
    (
        "rangkaian_2",
        "5 operasi setelah Activate: topup bulat dan desimal, transaksi tanpa diskon, diskon persentase HEMAT10, dan potongan tetap POTONG500.",
        [
            ("topup", "100000"),
            ("transact", 1, 2, 0),
            ("transact", 2, 1, 1),
            ("topup", "15000.75"),
            ("transact", 3, 2, 2),
        ],
    ),
    (
        "rangkaian_3",
        "6 operasi setelah Activate: produk harga desimal (Croissant) dan seluruh variasi diskon.",
        [
            ("topup", "50000.50"),
            ("transact", 5, 3, 0),
            ("transact", 5, 2, 1),
            ("topup", "30000"),
            ("transact", 1, 2, 3),
            ("transact", 4, 1, 2),
        ],
    ),
    (
        "rangkaian_4",
        "7 operasi setelah Activate: menguji saldo negatif lalu pelunasan tepat ke y = 0 sebelum transaksi lanjutan.",
        [
            ("topup", "20000"),
            ("transact", 3, 2, 0),
            ("transact", 4, 1, 1),
            ("topup", "23200"),
            ("topup", "40000"),
            ("transact", 2, 2, 3),
            ("transact", 5, 1, 0),
        ],
    ),
    (
        "rangkaian_5",
        "8 operasi setelah Activate: nilai kumulatif besar dengan 6 pembelian (tanpa diskon dan diskon) serta 2 topup.",
        [
            ("topup", "250000"),
            ("transact", 3, 4, 3),
            ("transact", 2, 3, 1),
            ("transact", 1, 2, 2),
            ("topup", "75000.25"),
            ("transact", 5, 5, 0),
            ("transact", 4, 6, 3),
            ("transact", 3, 3, 0),
        ],
    ),
]


def decrypt_one(keyring, ciphertext_b64: str) -> float:
    return keyring.decrypt(crypto.b64decode(ciphertext_b64), 1)[0]


def hide_paths(text: str) -> str:
    return text.replace(str(ROOT) + os.sep, "").replace(str(Path.home()), "~")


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


def compute_error(expected: Decimal, raw_value: float) -> tuple[Decimal, Decimal | None]:
    """Compute exact absolute error and relative error using Decimal arithmetic."""
    actual = Decimal(str(raw_value))
    e_abs = abs(expected - actual)
    e_rel = None if expected == ZERO else e_abs / abs(expected)
    return e_abs, e_rel


def tolerance_limit(profile: str, nominal: Decimal) -> Decimal:
    floor, rate = TOLERANCES[profile]
    return floor + rate * abs(nominal)


class AccuracyChainTests(unittest.TestCase):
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
            [
                str(BACKEND_PYTHON),
                "-m",
                "uvicorn",
                "main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(cls.port),
                "--log-level",
                "warning",
            ],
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
            "tolerances": {profile: {"floor": str(floor), "rate": str(rate)} for profile, (floor, rate) in TOLERANCES.items()},
            "records": self.records,
            "failures": [{"type": kind, "test": str(test), "traceback": hide_paths(trace).splitlines()} for kind, test, trace in problems],
        }
        path = RESULTS / name.split("_")[1] / f"{name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return result

    @contextlib.contextmanager
    def scenario(self, name: str):
        self.current = name
        self.records.setdefault(name, [])
        with self.subTest(scenario=name):
            yield

    def record(self, profile: str, **fields):
        entry = jsonable({"profile": profile, **fields})
        self.records.setdefault(self.current, []).append(entry)
        return entry

    def _run_chain(self, profile: str, chain_id: str, description: str, ops: list[tuple]):
        key = crypto.generate(f"g01-{chain_id}-{profile}", profile)
        _, activation = api.activate(key)
        checked = api.check_balance(key.user_id)

        expected_balance = ZERO
        bills_applied = ZERO
        steps = []

        raw_init = decrypt_one(key, checked["balance_ct"])
        init_e_abs, init_e_rel = compute_error(expected_balance, raw_init)
        init_limit = tolerance_limit(profile, bills_applied)
        init_ok = math.isfinite(raw_init) and init_e_abs <= init_limit
        steps.append(
            {
                "step": 0,
                "operation": "Activate",
                "detail": "Saldo awal 0",
                "expected_balance": str(expected_balance),
                "raw_balance": raw_init,
                "e_abs": f"{init_e_abs:.6e}",
                "e_rel": None,
                "e_rel_note": "undefined (y = 0)",
                "limit": str(init_limit),
                "within_limit": init_ok,
            }
        )
        self.assertTrue(init_ok, f"{profile} {chain_id} Activate error {init_e_abs} > {init_limit}")

        for idx, op in enumerate(ops, start=1):
            kind = op[0]
            if kind == "topup":
                amount = Decimal(op[1])
                _, response = api.topup(key, float(amount))
                expected_balance += amount
                raw_balance = decrypt_one(key, response["balance_ct"])
                e_abs, e_rel = compute_error(expected_balance, raw_balance)
                limit = tolerance_limit(profile, bills_applied)
                within_limit = math.isfinite(raw_balance) and e_abs <= limit
                step_entry = {
                    "step": idx,
                    "operation": "Topup",
                    "detail": f"Topup {amount}",
                    "expected_balance": str(expected_balance),
                    "raw_balance": raw_balance,
                    "e_abs": f"{e_abs:.6e}",
                    "e_rel": f"{e_rel:.6e}" if e_rel is not None else None,
                    "e_rel_note": "undefined (y = 0)" if e_rel is None else None,
                    "limit": str(limit),
                    "within_limit": within_limit,
                }
                steps.append(step_entry)
                self.assertTrue(
                    within_limit,
                    f"{profile} {chain_id} step {idx} Topup error {e_abs} > {limit}",
                )
            elif kind == "transact":
                _, product_id, quantity, discount_id = op
                product_name, price = PRODUCTS[product_id]
                discount_code, percent, fixed_cut = DISCOUNTS[discount_id]
                bill_expected = (price * Decimal(quantity) * (Decimal(1) - percent)) - fixed_cut

                _, response = api.transact(key, product_id, quantity, discount_id, discount_code)
                bill_raw = decrypt_one(key, response["bill_ct"])
                bill_e_abs, bill_e_rel = compute_error(bill_expected, bill_raw)
                bill_limit = tolerance_limit(profile, abs(bill_expected))
                bill_ok = math.isfinite(bill_raw) and bill_e_abs <= bill_limit

                expected_balance -= bill_expected
                bills_applied += abs(bill_expected)
                raw_balance = decrypt_one(key, response["balance_ct"])
                e_abs, e_rel = compute_error(expected_balance, raw_balance)
                limit = tolerance_limit(profile, bills_applied)
                within_limit = math.isfinite(raw_balance) and e_abs <= limit

                label_disc = discount_code or "NONE"
                step_entry = {
                    "step": idx,
                    "operation": "Transact",
                    "detail": f"{product_name} x{quantity} ({label_disc})",
                    "bill_expected": str(bill_expected),
                    "bill_raw": bill_raw,
                    "bill_e_abs": f"{bill_e_abs:.6e}",
                    "bill_e_rel": f"{bill_e_rel:.6e}" if bill_e_rel is not None else None,
                    "bill_limit": str(bill_limit),
                    "bill_within_limit": bill_ok,
                    "expected_balance": str(expected_balance),
                    "raw_balance": raw_balance,
                    "e_abs": f"{e_abs:.6e}",
                    "e_rel": f"{e_rel:.6e}" if e_rel is not None else None,
                    "e_rel_note": "undefined (y = 0)" if e_rel is None else None,
                    "limit": str(limit),
                    "within_limit": within_limit,
                }
                steps.append(step_entry)
                self.assertTrue(
                    bill_ok,
                    f"{profile} {chain_id} step {idx} bill error {bill_e_abs} > {bill_limit}",
                )
                self.assertTrue(
                    within_limit,
                    f"{profile} {chain_id} step {idx} balance error {e_abs} > {limit}",
                )
            else:
                raise ValueError(f"Unknown operation kind: {kind}")

        # Verify persisted balance matches last operation balance ciphertext.
        final_checked = api.check_balance(key.user_id)
        self.assertEqual(final_checked["balance_ct"], response["balance_ct"])

        abs_values = [Decimal(s["e_abs"]) for s in steps]
        rel_values = [Decimal(s["e_rel"]) for s in steps if s["e_rel"] is not None]
        topup_count = sum(1 for op in ops if op[0] == "topup")
        no_disc_count = sum(1 for op in ops if op[0] == "transact" and op[3] == 0)
        disc_count = sum(1 for op in ops if op[0] == "transact" and op[3] != 0)
        last = steps[-1]

        summary = {
            "chain_id": chain_id,
            "description": description,
            "operation_count": len(ops),
            "composition": {
                "topup": topup_count,
                "transact_no_discount": no_disc_count,
                "transact_with_discount": disc_count,
            },
            "steps_measured": len(steps),
            "max_e_abs": f"{max(abs_values):.6e}",
            "max_e_rel": f"{max(rel_values):.6e}" if rel_values else None,
            "final_expected": last["expected_balance"],
            "final_raw": last["raw_balance"],
            "final_e_abs": last["e_abs"],
            "final_e_rel": last["e_rel"],
            "all_within_limit": all(s["within_limit"] and s.get("bill_within_limit", True) for s in steps),
        }

        self.record(profile, summary=summary, steps=steps)

    def test_g01_accuracy_chains(self):
        for chain_id, description, ops in CHAINS:
            with self.scenario(chain_id):
                for profile in PROFILES:
                    with self.subTest(chain=chain_id, profile=profile):
                        self._run_chain(profile, chain_id, description, ops)


if __name__ == "__main__":
    unittest.main(verbosity=2)
