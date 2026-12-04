# Unit tests for U06-U10

import contextlib
import importlib.util
import json
import math
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from collections import Counter
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

import requests
import tenseal as ts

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
JSON_HEADER = {"Content-Type": "application/json"}
NO_KEYS = {"save_public_key": False, "save_secret_key": False, "save_galois_keys": False, "save_relin_keys": False}
STRAWBERRY, CHEESECAKE, COFFEE = 1, 3, 4
b64 = crypto.b64encode


def decrypt(keyring, ciphertext):
    return keyring.decrypt(crypto.b64decode(ciphertext))


def load_server_crypto():
    def load(name, path):
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module

    frontend_config = sys.modules["ckks_config"]
    sys.modules["ckks_config"] = load("server_ckks_config", BACKEND / "ckks_config.py")
    try:
        return load("server_crypto", BACKEND / "crypto.py")
    finally:
        sys.modules["ckks_config"] = frontend_config


def gui_flags_negative(value):
    return (round(value, 2) or 0.0) < 0


def hide_paths(text):
    return text.replace(str(ROOT) + os.sep, "").replace(str(Path.home()), "~")


def error_detail(body):
    if isinstance(body, dict):
        body = body.get("detail", body)
    if isinstance(body, list):
        body = "; ".join(f"{'.'.join(map(str, error['loc']))}: {error['msg']}" for error in body)
    return str(body)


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


class EvaluationLimitAndInvalidInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BACKEND_PYTHON.is_file():
            raise RuntimeError(f"Install the backend requirements first: {BACKEND_PYTHON}")
        cls.server = load_server_crypto()
        cls.folder = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            cls.port = listener.getsockname()[1]
        cls.addClassCleanup(setattr, api, "BACKEND_URL", api.BACKEND_URL)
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

    def account(self, user_id, profile, topup):
        key = crypto.generate(user_id, profile)
        activation, _ = api.activate(key)
        api.topup(key, topup)
        return key, activation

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

    def assertRejectedOrWrong(self, profile, check, compute, expected, amount):
        try:
            values = compute()
        except (ValueError, RuntimeError, self.server.CryptoError) as exc:
            self.record(profile, check, rejected_by_library=str(exc))
            return
        for name, reference in expected.items():
            self.assertWrong(profile, values[name], reference, f"{check}: {name}", amount)

    def http(self, method, path, **kwargs):
        response = requests.request(method, f"{api.BACKEND_URL}{path}", timeout=api.TIMEOUT, **kwargs)
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, response.text

    def db_state(self):
        with contextlib.closing(sqlite3.connect(self.folder / "shop.db")) as conn:
            return (
                conn.execute("SELECT * FROM accounts ORDER BY user_id").fetchall(),
                conn.execute("SELECT * FROM transactions ORDER BY rowid").fetchall(),
            )

    def assertRejected(self, check, path, status=400, method="POST", profile="fast", **kwargs):
        before = self.db_state()
        actual, body = self.http(method, path, **kwargs)
        unchanged = self.db_state() == before
        sent = kwargs.get("json", kwargs.get("data"))
        self.record(profile, check, request=f"{method} {path}",
                    **({"sent": shorten(sent)} if sent is not None else {}),
                    expected_status=status, http_status=actual, database_unchanged=unchanged,
                    detail=error_detail(body))
        self.assertEqual(actual, status, check)
        self.assertTrue(unchanged, check)

    def test_u06_insufficient_balance(self):
        with self.scenario("bill above balance"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    key, _ = self.account(f"u06-over-{profile}", profile, 10000)
                    payload, purchase = api.transact(key, CHEESECAKE, 1, 0, None)
                    self.record(profile, "Cheesecake x1 (bill 18000) bought with balance 10000",
                                request="POST /transact", sent=shorten(payload), received=shorten(purchase))
                    self.assertAmount(profile, decrypt(key, purchase["bill_ct"])[0], 18000, "bill", 18000)
                    balance = decrypt(key, purchase["balance_ct"])[0]
                    self.assertAmount(profile, balance, -8000, "balance 10000 - 18000", 18000,
                                      gui_flags_negative=gui_flags_negative(balance))
                    self.assertTrue(gui_flags_negative(balance))

                    stored = api.check_balance(key.user_id)["balance_ct"]
                    history = [row["tx_id"] for row in api.transactions(key.user_id)["transactions"]]
                    self.record(profile, "server state after the purchase",
                                stored_balance_equals_response=stored == purchase["balance_ct"],
                                history_tx_ids=history)
                    self.assertEqual(stored, purchase["balance_ct"])
                    self.assertEqual(history, [purchase["tx_id"]])

                    _, second = api.transact(key, COFFEE, 2, 1, "HEMAT10")
                    self.record(profile, "Coffee x2 with HEMAT10 (bill 14400) bought with balance -8000",
                                request="POST /transact", tx_id=second["tx_id"])
                    self.assertAmount(profile, decrypt(key, second["bill_ct"])[0], 14400, "bill", 14400)
                    balance = decrypt(key, second["balance_ct"])[0]
                    self.assertAmount(profile, balance, -22400, "balance -8000 - 14400", 18000 + 14400,
                                      gui_flags_negative=gui_flags_negative(balance))
                    self.assertTrue(gui_flags_negative(balance))

        with self.scenario("bill equal to balance"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    key, _ = self.account(f"u06-equal-{profile}", profile, 22000)
                    _, purchase = api.transact(key, STRAWBERRY, 2, 3, "COMBO")
                    balance = decrypt(key, purchase["balance_ct"])[0]
                    self.assertAmount(profile, balance, 0, "balance 22000 - 22000 (Strawberry Cake x2 with COMBO)",
                                      22000, raw_below_zero=balance < 0,
                                      gui_flags_negative=gui_flags_negative(balance))
                    self.assertFalse(gui_flags_negative(balance), "the GUI flags a zero balance as negative")

    def test_u07_multiplication_depth_limit(self):
        with self.scenario("depth limit with small values"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    key = crypto.generate(f"u07-depth-{profile}", profile)
                    pc = self.server.load_public_context(key.public_context())
                    scale_bits = pc.params["global_scale_bits"]
                    self.record(profile, "parameters", coeff_mod_bit_sizes=pc.params["coeff_mod_bit_sizes"],
                                global_scale_bits=scale_bits, top_level=pc.top_level)
                    self.assertEqual(pc.top_level, len(pc.params["coeff_mod_bit_sizes"]) - 2)
                    vector = pc.load_ciphertext(key.encrypt(1.5), size=1, fresh=True)
                    expected = Decimal("1.5")
                    for step in range(pc.top_level + 1):
                        if step:
                            vector = vector * pc.encrypt(1.5)
                            expected *= Decimal("1.5")
                        info = pc.info(vector)
                        self.assertAmount(profile, key.decrypt(vector.serialize())[0], expected, f"1.5^{step + 1}",
                                          expected, multiplications=step, level=info["level"],
                                          scale=f"2^{info['scale_bits']:g}")
                        self.assertEqual(info["level"], pc.top_level - step)
                        self.assertEqual(info["scale_bits"], scale_bits)
                    with self.assertRaises(ValueError) as rejected:
                        vector * pc.encrypt(1.5)
                    self.record(profile, f"1.5^{pc.top_level + 2}", multiplications=pc.top_level + 1,
                                rejected_by_library=str(rejected.exception))

        with self.scenario("bill values overflow the last level"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    key = crypto.generate(f"u07-bill-{profile}", profile)
                    pc = self.server.load_public_context(key.public_context())
                    vector = pc.load_ciphertext(key.encrypt(2), size=1, fresh=True)
                    expected = Decimal(2)
                    formula = "2"
                    for factor in ("12500", "0.9"):
                        vector = vector * pc.encrypt(float(factor))
                        expected *= Decimal(factor)
                        formula += f" x {factor}"
                        info = pc.info(vector)
                        self.assertAmount(profile, key.decrypt(vector.serialize())[0], expected, formula, expected,
                                          level=info["level"], scale=f"2^{info['scale_bits']:g}")
                    self.assertEqual(pc.level(vector), pc.top_level - 2)

                    vector = vector * pc.encrypt(2.0)
                    expected *= 2
                    formula += " x 2"
                    self.assertEqual(pc.level(vector), 0)
                    q0 = pc.context.seal_context().data.key_context_data().parms().coeff_modulus()[0].value()
                    period = Fraction(q0, 2 ** pc.params["global_scale_bits"])
                    wrapped = Fraction(expected) - round(Fraction(expected) / period) * period
                    self.record(profile, "level 0 capacity", q0_bits=q0.bit_length(),
                                global_scale_bits=pc.params["global_scale_bits"], wrap_period=float(period),
                                max_abs_value=float(period / 2))
                    raw = key.decrypt(vector.serialize())[0]
                    self.assertWrong(profile, raw, expected, formula, expected, level=0)
                    self.assertAmount(profile, raw, Decimal(wrapped.numerator) / Decimal(wrapped.denominator),
                                      f"{formula}, reference wrapped modulo the level 0 period", expected, level=0)

                    with self.assertRaises(ValueError) as rejected:
                        vector * pc.encrypt(2.0)
                    self.record(profile, f"{formula} x 2", rejected_by_library=str(rejected.exception))

    def test_u08_invalid_payload_and_ciphertext(self):
        with self.scenario("invalid JSON and types"):
            key, _ = self.account("u08-types", "fast", 100000)
            api.transact(key, COFFEE, 1, 0, None)
            uid = key.user_id
            amount = b64(key.encrypt(1000))
            purchase = {"user_id": uid, "product_id": 1, "discount_code": None,
                        "quantity_ct": b64(key.encrypt(1)), "metadata_ct": b64(key.encrypt([1, 1, 0]))}
            cases = [
                ("malformed JSON", "/topup", {"data": f'{{"user_id": "{uid}", "amount_ct": ', "headers": JSON_HEADER}),
                ("JSON array instead of object", "/topup", {"json": [uid, amount]}),
                ("amount_ct is a number", "/topup", {"json": {"user_id": uid, "amount_ct": 1000}}),
                ("user_id is a number", "/topup", {"json": {"user_id": 123, "amount_ct": amount}}),
                ("missing amount_ct", "/topup", {"json": {"user_id": uid}}),
                ("extra plaintext amount field", "/topup",
                 {"json": {"user_id": uid, "amount_ct": amount, "amount": 1000}}),
                ("product_id is a string", "/transact", {"json": {**purchase, "product_id": "1"}}),
                ("discount_code is a number", "/transact", {"json": {**purchase, "discount_code": 3}}),
                ("unknown product_id", "/transact", {"json": {**purchase, "product_id": 999}}),
                ("unknown discount_code", "/transact", {"json": {**purchase, "discount_code": "GRATIS"}}),
            ]
            for check, path, request in cases:
                with self.subTest(case=check):
                    self.assertRejected(check, path, **request)

        with self.scenario("invalid Base64 and unloadable ciphertexts"):
            key, _ = self.account("u08-binary", "fast", 100000)
            api.transact(key, COFFEE, 1, 0, None)
            uid = key.user_id
            fresh = key.encrypt(1000)
            junk = b"this is not a ciphertext " * 40
            purchase = {"user_id": uid, "product_id": 1, "discount_code": None,
                        "quantity_ct": b64(key.encrypt(1)), "metadata_ct": b64(key.encrypt([1, 1, 0]))}
            new = crypto.generate("u08-new", "fast")
            activation = {"user_id": new.user_id, "params": new.public_params(),
                          "public_context": b64(new.public_context()), "balance_ct": b64(new.encrypt(0))}
            cases = [
                ("topup: invalid Base64", "/topup", {"user_id": uid, "amount_ct": "@@not-base64@@"}),
                ("topup: Base64 of non-ciphertext bytes", "/topup", {"user_id": uid, "amount_ct": b64(junk)}),
                ("topup: truncated ciphertext", "/topup",
                 {"user_id": uid, "amount_ct": b64(fresh[: len(fresh) // 2])}),
                ("topup: two encrypted values", "/topup", {"user_id": uid, "amount_ct": b64(key.encrypt([500, 500]))}),
                ("topup: not freshly encrypted", "/topup",
                 {"user_id": uid, "amount_ct": b64((ts.ckks_vector(key.context, [1.0]) * 1000.0).serialize())}),
                ("topup: ciphertext from the precise profile", "/topup",
                 {"user_id": uid, "amount_ct": b64(crypto.generate("u08-other", "precise").encrypt(1000))}),
                ("transact: quantity_ct invalid Base64", "/transact", {**purchase, "quantity_ct": "!!!!"}),
                ("transact: metadata_ct with one value", "/transact",
                 {**purchase, "metadata_ct": b64(key.encrypt([1]))}),
                ("transact: metadata_ct non-ciphertext bytes", "/transact", {**purchase, "metadata_ct": b64(junk)}),
                ("activate: public_context invalid Base64", "/activate", {**activation, "public_context": "%%%%"}),
                ("activate: public_context non-context bytes", "/activate",
                 {**activation, "public_context": b64(junk)}),
                ("activate: context includes the secret key", "/activate",
                 {**activation,
                  "public_context": b64(new.context.serialize(save_secret_key=True, save_galois_keys=False))}),
                ("activate: params do not match the context", "/activate",
                 {**activation, "params": crypto.generate("u08-params", "precise").public_params()}),
                ("activate: balance_ct with two values", "/activate",
                 {**activation, "balance_ct": b64(new.encrypt([0, 0]))}),
            ]
            for check, path, payload in cases:
                with self.subTest(case=check):
                    self.assertRejected(check, path, json=payload)

        with self.scenario("bit flips that still load"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    key, _ = self.account(f"u08-flip-{profile}", profile, 1000)
                    pc = self.server.load_public_context(key.public_context())
                    original = key.encrypt(250.0)
                    size = len(original)
                    offsets = sorted(set(range(64)) | {size * i // 64 for i in range(1, 64)}
                                     | set(range(size - 8, size)))
                    floor, rate = TOLERANCES[profile]
                    outcomes, reasons, variants = {}, Counter(), {}
                    for offset in offsets:
                        data = bytearray(original)
                        data[offset] ^= 1
                        variants[offset] = bytes(data)
                        try:
                            pc.load_ciphertext(variants[offset], size=1, fresh=True)
                        except self.server.CryptoError as exc:
                            outcomes[offset] = "rejected"
                            reasons[str(exc).split(": ", 1)[-1]] += 1
                            continue
                        value = Decimal(str(key.decrypt(variants[offset])[0]))
                        unchanged = value.is_finite() and abs(value - 250) <= floor + rate * 250
                        outcomes[offset] = "loaded, value unchanged" if unchanged else "loaded, value changed"
                    counts = Counter(outcomes.values())
                    self.record(profile, "single-bit flips of Enc(250)", ciphertext_bytes=size, flips=len(offsets),
                                outcomes=dict(counts), rejection_reasons=dict(reasons),
                                first_offset={kind: next(o for o in offsets if outcomes[o] == kind) for kind in counts})
                    self.assertGreater(counts["rejected"], 0)

                    rejected = next(o for o in offsets if outcomes[o] == "rejected")
                    self.assertRejected(f"flip at byte {rejected} sent to /topup", "/topup", profile=profile,
                                        json={"user_id": key.user_id, "amount_ct": b64(variants[rejected])})

                    changed = next((o for o in offsets if outcomes[o] == "loaded, value changed"), None)
                    self.assertIsNotNone(changed, "no bit flip produced a loadable but changed ciphertext")
                    status, body = self.http("POST", "/topup", json={"user_id": key.user_id,
                                                                     "amount_ct": b64(variants[changed])})
                    self.record(profile, f"flip at byte {changed} sent to /topup", request="POST /topup",
                                http_status=status, tampered_amount_decrypted=key.decrypt(variants[changed])[0])
                    self.assertEqual(status, 200)
                    self.assertWrong(profile, decrypt(key, body["balance_ct"])[0], 1250,
                                     "balance after the accepted flip (honest result 1000 + 250)", 1250)

        with self.scenario("homomorphic tampering"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    key, activation = self.account(f"u08-eval-{profile}", profile, 1000)
                    public = ts.context_from(crypto.b64decode(activation["public_context"]))
                    self.record(profile, "attacker loads the public context from the /activate request",
                                has_secret_key=public.is_private())
                    self.assertFalse(public.is_private())
                    honest = ts.ckks_vector_from(public, key.encrypt(100))
                    balance = Decimal(1000)
                    for label, tampered, change in (
                        ("Enc(100) + Enc(999900)", honest + ts.ckks_vector(public, [999900.0]), Decimal(1000000)),
                        ("Enc(0) - Enc(100)", ts.ckks_vector(public, [0.0]) - honest, Decimal(-100)),
                    ):
                        payload = {"user_id": key.user_id, "amount_ct": b64(tampered.serialize())}
                        status, body = self.http("POST", "/topup", json=payload)
                        self.record(profile, f"tampered top-up {label}", request="POST /topup",
                                    sent=shorten(payload), http_status=status)
                        self.assertEqual(status, 200, label)
                        balance += change
                        self.assertAmount(profile, decrypt(key, body["balance_ct"])[0], balance,
                                          f"balance after {label}", abs(change))
                    self.assertRejected("tampered top-up Enc(100) x 10000", "/topup", profile=profile,
                                        json={"user_id": key.user_id,
                                              "amount_ct": b64((honest * 10000.0).serialize())})

    def contexts(self, profile):
        a = crypto.generate(f"u09-a-{profile}", profile)
        b = crypto.generate(f"u09-b-{profile}", profile)
        mixed = ts.context_from(a.context.serialize(save_secret_key=True))
        mixed.generate_relin_keys(b.context.secret_key())
        public = mixed.serialize(save_public_key=True, save_secret_key=False,
                                 save_galois_keys=False, save_relin_keys=True)
        own = self.server.load_public_context(a.public_context())
        return a, mixed, own, self.server.load_public_context(public)

    def test_u09_different_evaluation_keys(self):
        with self.scenario("mixed context passes server checks"):
            public_key = {**NO_KEYS, "save_public_key": True}
            relin_key = {**NO_KEYS, "save_relin_keys": True}
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    a, mixed, _, foreign = self.contexts(profile)
                    same_public = mixed.serialize(**public_key) == a.context.serialize(**public_key)
                    same_relin = mixed.serialize(**relin_key) == a.context.serialize(**relin_key)
                    self.record(profile, "public context with A's public key and B's relinearization key",
                                accepted_by_server_as_profile=foreign.profile, public_key_is_A=same_public,
                                relin_key_is_A=same_relin)
                    self.assertEqual(foreign.profile, profile)
                    self.assertTrue(same_public)
                    self.assertFalse(same_relin)

        with self.scenario("foreign relin key breaks multiplication"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    a, _, own, foreign = self.contexts(profile)
                    balance_ct, quantity_ct, metadata_ct = a.encrypt(100000), a.encrypt(2), a.encrypt([1, 2, 3])

                    def multiply(pc):
                        x = pc.load_ciphertext(a.encrypt(3.0), size=1, fresh=True)
                        y = pc.load_ciphertext(a.encrypt(4.0), size=1, fresh=True)
                        return {"3 x 4": a.decrypt((x * y).serialize())[0]}

                    def transact(pc):
                        bill, balance, _ = self.server.transact(pc, balance_ct, quantity_ct, metadata_ct,
                                                                price=12500, percent=0.1, fixed_cut=500)
                        return {"bill": a.decrypt(bill)[0], "balance": a.decrypt(balance)[0]}

                    self.assertAmount(profile, multiply(own)["3 x 4"], 12, "own key: 3 x 4", 12)
                    self.assertRejectedOrWrong(profile, "foreign key", lambda: multiply(foreign), {"3 x 4": 12}, 12)
                    expected = {"bill": 22000, "balance": 78000}
                    values = transact(own)
                    for name, reference in expected.items():
                        self.assertAmount(profile, values[name], reference, f"own key: {name}", 22000)
                    self.assertRejectedOrWrong(profile, "foreign key", lambda: transact(foreign), expected, 22000)

        with self.scenario("foreign relin key unused without multiplication"):
            for profile in TOLERANCES:
                with self.subTest(profile=profile):
                    a, _, _, foreign = self.contexts(profile)
                    balance, _ = self.server.topup(foreign, a.encrypt(100000), a.encrypt(250.5))
                    self.assertAmount(profile, a.decrypt(balance)[0], Decimal("100250.5"),
                                      "foreign key: topup 100000 + 250.5", Decimal("250.5"))
                    x = foreign.load_ciphertext(a.encrypt(3.0), size=1, fresh=True)
                    self.assertAmount(profile, a.decrypt((x * 4.0).serialize())[0], 12,
                                      "foreign key: 3 x plaintext 4", 12)

    def test_u10_unactivated_account(self):
        with self.scenario("unactivated ID gets 404"):
            key = crypto.generate("u10-ghost", "fast")
            uid = key.user_id
            topup = {"user_id": uid, "amount_ct": b64(key.encrypt(50000))}
            purchase = {"user_id": uid, "product_id": STRAWBERRY, "discount_code": None,
                        "quantity_ct": b64(key.encrypt(1)), "metadata_ct": b64(key.encrypt([STRAWBERRY, 1, 0]))}
            calls = [
                ("CheckBalance", "GET", f"/balance/{uid}", {}),
                ("Topup", "POST", "/topup", {"json": topup}),
                ("Transact", "POST", "/transact", {"json": purchase}),
                ("transaction history", "GET", f"/transactions/{uid}", {}),
            ]
            for name, method, path, request in calls:
                with self.subTest(call=name):
                    self.assertRejected(f"{name} before activation", path, status=404, method=method, **request)

            api.activate(key)
            for name, method, path, request in calls:
                status, _ = self.http(method, path, **request)
                self.record("fast", f"{name} after activation", request=f"{method} {path}", http_status=status)
                self.assertIn(status, (200, 201), name)
            self.assertAmount("fast", decrypt(key, api.check_balance(uid)["balance_ct"])[0], 37500,
                              "balance after activation: 50000 - 12500", 12500)

        with self.scenario("malformed ID gets 400"):
            amount_ct = b64(crypto.generate("u10-sender", "fast").encrypt(1000))
            cases = [
                ("CheckBalance, ID with a space", "GET", "/balance/bad id", {}),
                ("CheckBalance, ID with '!'", "GET", "/balance/ghost!", {}),
                ("CheckBalance, 33-character ID", "GET", f"/balance/{'x' * 33}", {}),
                ("transaction history, ID with '.'", "GET", "/transactions/a.b", {}),
                ("Topup, ID with a space", "POST", "/topup", {"json": {"user_id": "bad id", "amount_ct": amount_ct}}),
                ("Topup, empty ID", "POST", "/topup", {"json": {"user_id": "", "amount_ct": amount_ct}}),
                ("Transact, 33-character ID", "POST", "/transact", {"json": {
                    "user_id": "x" * 33, "product_id": 1, "discount_code": None,
                    "quantity_ct": amount_ct, "metadata_ct": amount_ct}}),
            ]
            for check, method, path, request in cases:
                with self.subTest(case=check):
                    self.assertRejected(check, path, status=400, method=method, **request)


if __name__ == "__main__":
    unittest.main(verbosity=2)
