# Performance tests for the fast and precise CKKS profiles: key generation, client cryptography, server evaluation, end-to-end time and artifact sizes

import contextlib
import importlib.metadata
import importlib.util
import json
import math
import os
import platform
import re
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
from collections import defaultdict
from decimal import Decimal
from pathlib import Path

import requests
import tenseal as ts
import tenseal.sealapi as seal

ROOT = Path(__file__).resolve().parents[1]
RESULTS = Path(__file__).resolve().parent / "results"
FRONTEND = ROOT / "frontend"
BACKEND = ROOT / "backend"
BACKEND_PYTHON = BACKEND / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
sys.path.insert(0, str(FRONTEND))

import api
import crypto
from ckks_config import get_profile

PROFILES = ("fast", "precise")
WARMUP, RUNS = 5, 30
TOPUP = 50000
PRODUCT, QUANTITY, DISCOUNT_ID, DISCOUNT_CODE = 1, 2, 3, "COMBO"
METADATA = [PRODUCT, QUANTITY, DISCOUNT_ID]
TOLERANCES = {"fast": (Decimal("0.01"), Decimal("0.000002")),
              "precise": (Decimal("0.001"), Decimal("0.00000001")),}
PARAM_KEYS = ("poly_modulus_degree", "coeff_mod_bit_sizes", "global_scale_bits")
NO_KEYS = {"save_public_key": False, "save_secret_key": False, "save_galois_keys": False, "save_relin_keys": False}
COMPRESSION = {0: "none", 1: "zlib", 2: "zstd"}
BACKEND_VERSIONS = (
    "import importlib.metadata as m, json, platform, sqlite3; "
    "print(json.dumps({**{p: m.version(p) for p in ('fastapi', 'uvicorn', 'pydantic', 'tenseal')}, "
    "'sqlite': sqlite3.sqlite_version, 'python': platform.python_version()}))"
)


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


def hide_paths(text):
    return text.replace(str(ROOT) + os.sep, "").replace(str(Path.home()), "~")


def compact_lists(text):
    return re.sub(r"\[\s+([^\[\]{}\"]*?)\s+\]",
                  lambda match: "[" + ", ".join(part.strip() for part in match.group(1).split(",")) + "]", text)


def decrypt(keyring, ciphertext):
    return keyring.decrypt(crypto.b64decode(ciphertext))


def read_line(path, prefix, separator):
    with contextlib.suppress(OSError):
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line.startswith(prefix):
                return line.split(separator, 1)[1].strip().strip('"')
    return None


def seal_version():
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "key"
        context = ts.context(ts.SCHEME_TYPE.CKKS, poly_modulus_degree=8192, coeff_mod_bit_sizes=[60, 40, 60])
        context.secret_key().data.save(str(path))
        header = path.read_bytes()[:6]
    return f"{header[3]}.{header[4]} (from the SEAL serialization header, compression {COMPRESSION.get(header[5], header[5])})"


def environment():
    memory = read_line("/proc/meminfo", "MemTotal", ":")
    backend = subprocess.run([str(BACKEND_PYTHON), "-c", BACKEND_VERSIONS], capture_output=True, text=True, check=True)
    return {
        "cpu": read_line("/proc/cpuinfo", "model name", ":") or platform.processor(),
        "logical_cpus": os.cpu_count(),
        "memory_gib": round(int(memory.split()[0]) / 1024 ** 2, 1) if memory else None,
        "os": read_line("/etc/os-release", "PRETTY_NAME", "=") or platform.platform(),
        "kernel": f"{platform.system()} {platform.release()}",
        "language": "Python",
        "runtime": f"{platform.python_implementation()} {platform.python_version()} ({platform.python_compiler()})",
        "client_libraries": {"tenseal": ts.__version__, "seal": seal_version(),
                             "requests": importlib.metadata.version("requests")},
        "backend_libraries": json.loads(backend.stdout),
    }


def profile_params():
    return {name: {key: get_profile(name)[key] for key in PARAM_KEYS} for name in PROFILES}


def seal_context(degree, bit_sizes):
    parameters = seal.EncryptionParameters(seal.SCHEME_TYPE.CKKS)
    parameters.set_poly_modulus_degree(degree)
    parameters.set_coeff_modulus(seal.CoeffModulus.Create(degree, bit_sizes))
    return seal.SEALContext(parameters, True, seal.SEC_LEVEL_TYPE.TC128)


def nearest_rank(samples, fraction):
    ordered = sorted(samples)
    return ordered[math.ceil(fraction * len(ordered)) - 1]


def summarize(samples):
    return {"n": len(samples), "median_ms": round(statistics.median(samples), 4),
            "p95_ms": round(nearest_rank(samples, 0.95), 4), "min_ms": round(min(samples), 4),
            "max_ms": round(max(samples), 4), "samples_ms": [round(sample, 4) for sample in samples]}


def binary_size(data, text=None):
    text = crypto.b64encode(data) if text is None else text
    return {"bytes": len(data), "kib": round(len(data) / 1024, 2),
            "base64_bytes": len(text), "base64_kib": round(len(text) / 1024, 2)}


def text_size(text):
    data = text.encode("utf-8")
    return {"bytes": len(data), "kib": round(len(data) / 1024, 2), "base64_bytes": None, "base64_kib": None}


class Lap:
    def __init__(self):
        self.ms = {}

    def __call__(self, name, fn):
        start = time.perf_counter_ns()
        result = fn()
        self.ms[name] = (time.perf_counter_ns() - start) / 1e6
        return result


def repeat(iteration):
    samples = defaultdict(list)
    for run in range(WARMUP + RUNS):
        lap = Lap()
        iteration(lap)
        if run >= WARMUP:
            for name, ms in lap.ms.items():
                samples[name].append(ms)
    return samples


class PerformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BACKEND_PYTHON.is_file():
            raise RuntimeError(f"Install the backend requirements first: {BACKEND_PYTHON}")
        cls.server = load_server_crypto()
        cls.environment = environment()
        cls.folder = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            cls.port = listener.getsockname()[1]
        cls.addClassCleanup(setattr, api, "BACKEND_URL", api.BACKEND_URL)
        api.BACKEND_URL = f"http://127.0.0.1:{cls.port}"
        cls.addClassCleanup(cls.stop_backend)
        cls.start_backend()
        catalog = api.catalog()
        discount = next(d for d in catalog["discounts"] if d["code"] == DISCOUNT_CODE)
        cls.prices = {"price": next(p["price"] for p in catalog["products"] if p["product_id"] == PRODUCT),
                      "percent": discount["percent"], "fixed_cut": discount["fixed_cut"]}
        cls.bill = (Decimal(str(cls.prices["price"])) * QUANTITY * (1 - Decimal(str(cls.prices["percent"])))
                    - Decimal(str(cls.prices["fixed_cut"])))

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
        self.records, self.method = {}, {}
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
            "environment": getattr(self, "environment", None),
            "method": self.method,
            "records": self.records,
            "failures": [
                {"type": kind, "test": str(test), "traceback": hide_paths(trace).splitlines()} for kind, test, trace in problems
            ],
        }
        path = RESULTS / name.split("_")[1] / f"{name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(compact_lists(json.dumps(report, indent=2, ensure_ascii=False)) + "\n", encoding="utf-8")
        return result

    def add(self, group, name, covers, profile, value):
        entries = self.records.setdefault(group, [])
        entry = next((entry for entry in entries if entry["name"] == name), None)
        if entry is None:
            entry = {"name": name, "covers": covers}
            entries.append(entry)
        entry[profile] = value

    def timings(self, layout, profile, samples):
        for group, items in layout.items():
            for name, covers in items:
                self.add(group, name, covers, profile, summarize(samples[name]))

    def timing_method(self, **extra):
        clock = time.get_clock_info("perf_counter")
        return {
            "profiles": profile_params(),
            "warmup_runs": WARMUP,
            "measured_runs": RUNS,
            "timer": f"time.perf_counter_ns, monotonic ({clock.implementation})",
            "median": "middle of the sorted samples (mean of the 15th and 16th when n = 30)",
            "p95": "nearest rank, the ceil(0.95 x n)-th smallest sample (the 29th when n = 30)",
            **extra,
        }

    def flow_method(self):
        return self.timing_method(
            inputs=f"Topup {TOPUP} and Transact product {PRODUCT} x {QUANTITY} with {DISCOUNT_CODE} "
                   f"(bill {self.bill.normalize():f})",
            sequence="one Topup then one Transact per run, on the same account, identical for both profiles",
        )

    def check_flow(self, profile, bill, balance):
        runs = WARMUP + RUNS
        expected_balance = runs * (TOPUP - self.bill)
        for name, value, expected, amount in (
            ("bill of the last Transact", bill, self.bill, self.bill),
            (f"balance after {runs} x (Topup, Transact)", balance, expected_balance, runs * (TOPUP + self.bill)),
        ):
            floor, rate = TOLERANCES[profile]
            error = abs(Decimal(str(value)) - expected)
            limit = floor + rate * amount
            self.add("main transaction flow", name,
                     "decrypted result vs the exact Decimal value, with limit = floor + rate x amount moved",
                     profile, {"expected": float(expected), "raw": value, "error": float(error),
                               "limit": float(limit), "within_limit": error <= limit})
            self.assertLessEqual(error, limit, name)

    def test_p01_key_generation(self):
        layout = {
            "what the client app calls (crypto.generate)": [
                ("ts.context", "one TenSEAL call that does several stages: find the primes of the modulus chain, build "
                               "and check the SEAL context, then make the secret key, the public key and a "
                               "relinearization key"),
                ("generate_relin_keys", "a second relinearization key replacing the one ts.context already made "
                                        "(crypto.generate calls it anyway)"),
                ("crypto.generate", "everything the client does to make new keys: ts.context, setting the scale and "
                                    "generate_relin_keys"),
            ],
            "each stage on its own (SEAL)": [
                ("parameters", "EncryptionParameters, CoeffModulus.Create (finds the primes) and SEALContext (checks "
                               "128-bit security and precomputes the NTT tables)"),
                ("secret key", "KeyGenerator(context), which samples the secret key"),
                ("public key", "KeyGenerator.create_public_key"),
                ("relinearization key", "KeyGenerator.create_relin_keys, the only evaluation key the app uses (no "
                                        "Galois keys, since the app never rotates)"),
            ],
        }
        self.method = self.timing_method(location="client only, with no server, network or database")
        for profile in PROFILES:
            with self.subTest(profile=profile):
                spec = get_profile(profile)
                degree, bit_sizes = spec["poly_modulus_degree"], spec["coeff_mod_bit_sizes"]
                made = ts.context(ts.SCHEME_TYPE.CKKS, poly_modulus_degree=degree, coeff_mod_bit_sizes=bit_sizes)
                self.assertTrue(made.is_private() and made.has_public_key() and made.has_relin_keys())

                def iteration(lap):
                    context = lap("ts.context", lambda: ts.context(ts.SCHEME_TYPE.CKKS, poly_modulus_degree=degree,
                                                                   coeff_mod_bit_sizes=bit_sizes))
                    lap("generate_relin_keys", context.generate_relin_keys)
                    lap("crypto.generate", lambda: crypto.generate(f"perf-keys-{profile}", profile))
                    parameters = lap("parameters", lambda: seal_context(degree, bit_sizes))
                    keygen = lap("secret key", lambda: seal.KeyGenerator(parameters))
                    lap("public key", lambda: keygen.create_public_key(seal.PublicKey()))
                    lap("relinearization key", lambda: keygen.create_relin_keys(seal.RelinKeys()))

                self.timings(layout, profile, repeat(iteration))

    def test_p02_client_cryptography(self):
        inputs = (("amount", f"amount_ct: Enc({TOPUP}), Topup input"),
                  ("quantity", f"quantity_ct: Enc({QUANTITY}), Transact input"),
                  ("metadata", f"metadata_ct: Enc({METADATA}), Transact input"))
        outputs = (("balance after Topup", "balance_ct returned by Topup"),
                   ("bill", "bill_ct returned by Transact"),
                   ("balance after Transact", "balance_ct returned by Transact"))
        layout = {}
        for name, group in inputs:
            layout[group] = [
                (f"encode {name}", "CKKS encoding only (SEAL CKKSEncoder.encode): number(s) to a plaintext polynomial "
                                   "at the profile's scale"),
                (f"encrypt {name}", "public-key encryption only (SEAL Encryptor.encrypt) of that plaintext"),
                (f"Keyring.encrypt {name}", "what the client app calls: TenSEAL ckks_vector (encode and encrypt in "
                                            "one call) plus serializing to bytes, without Base64"),
            ]
        for name, group in outputs:
            layout[group] = [
                (f"decrypt {name}", "secret-key decryption only (SEAL Decryptor.decrypt) to a plaintext polynomial"),
                (f"decode {name}", "CKKS decoding only (SEAL CKKSEncoder.decode_double), which returns every slot "
                                   "(N/2 numbers) as a Python list"),
                (f"Keyring.decrypt {name}", "what the client app calls: loading the bytes (deserializing) plus TenSEAL "
                                            "decrypt (decrypt and decode in one call), without Base64"),
            ]
        self.method = self.flow_method()
        self.method["location"] = "client code only, with the server functions called in-process (untimed)"
        for profile in PROFILES:
            with self.subTest(profile=profile):
                key = crypto.generate(f"perf-client-{profile}", profile)
                pc = self.server.load_public_context(key.public_context())
                context = key.context.seal_context().data
                encoder = seal.CKKSEncoder(context)
                encryptor = seal.Encryptor(context, key.context.public_key().data)
                decryptor = seal.Decryptor(context, key.context.secret_key().data)
                scale = key.context.global_scale
                state = {"balance": key.encrypt(0)}

                def client_encrypt(lap, name, values):
                    plain, cipher = seal.Plaintext(), seal.Ciphertext()
                    numbers = [float(value) for value in values]
                    lap(f"encode {name}", lambda: encoder.encode(numbers, scale, plain))
                    lap(f"encrypt {name}", lambda: encryptor.encrypt(plain, cipher))
                    return lap(f"Keyring.encrypt {name}", lambda: key.encrypt(values))

                def client_decrypt(lap, name, data):
                    cipher, plain = ts.ckks_vector_from(key.context, data).ciphertext()[0], seal.Plaintext()
                    lap(f"decrypt {name}", lambda: decryptor.decrypt(cipher, plain))
                    lap(f"decode {name}", lambda: encoder.decode_double(plain))
                    return lap(f"Keyring.decrypt {name}", lambda: key.decrypt(data))[0]

                def iteration(lap):
                    amount_ct = client_encrypt(lap, "amount", [TOPUP])
                    state["balance"], _ = self.server.topup(pc, state["balance"], amount_ct)
                    client_decrypt(lap, "balance after Topup", state["balance"])
                    quantity_ct = client_encrypt(lap, "quantity", [QUANTITY])
                    metadata_ct = client_encrypt(lap, "metadata", METADATA)
                    bill_ct, state["balance"], _ = self.server.transact(pc, state["balance"], quantity_ct,
                                                                        metadata_ct, **self.prices)
                    state["bill"] = client_decrypt(lap, "bill", bill_ct)
                    state["final"] = client_decrypt(lap, "balance after Transact", state["balance"])

                self.timings(layout, profile, repeat(iteration))
                self.check_flow(profile, state["bill"], state["final"])

    def test_p03_server_evaluation(self):
        layout = {
            "Topup (timed inside backend/crypto.py)": [
                ("add", "Enc(balance) + Enc(amount) in TenSEAL. After the first Transact the balance is at a lower "
                        "level, so TenSEAL first mod-switches the amount down to it"),
                ("crypto.topup", "the whole server crypto function without HTTP or database: load and check both "
                                 "ciphertexts, the addition, serialize the new balance"),
            ],
            "Transact (timed inside backend/crypto.py)": [
                ("encrypt_price", "the server encrypts the catalog price with the account's public key"),
                ("encrypt_discount", "the server encrypts (1 - percent)"),
                ("encrypt_cut", "the server encrypts the fixed cut"),
                ("mult_relin_rescale_1", "Enc(price) x Enc(quantity): TenSEAL multiplies, relinearizes and rescales in "
                                         "one call because the server turns on auto_relin and auto_rescale"),
                ("mult_relin_rescale_2", "x Enc(1 - percent): the same three stages, plus mod-switching the discount "
                                         "down one level first"),
                ("sub_cut", "- Enc(fixed cut), after mod-switching it down two levels, giving the bill"),
                ("sub_balance", "Enc(balance) - Enc(bill), after mod-switching the balance down if it is higher"),
                ("crypto.transact", "the whole server crypto function without HTTP or database: load and check three "
                                    "ciphertexts, all the steps above, serialize the bill and the new balance"),
            ],
            "Transact multiplications split into stages (SEAL)": [
                ("multiply 1", "SEAL Evaluator.multiply of Enc(price) and Enc(quantity), giving 3 polynomials"),
                ("relinearize 1", "SEAL Evaluator.relinearize_inplace with the relinearization key: 3 polynomials back to 2"),
                ("rescale 1", "SEAL Evaluator.rescale_to_next_inplace: divides by the last prime, one level down"),
                ("mod switch discount", "SEAL Evaluator.mod_switch_to_inplace: drops Enc(1 - percent) to the same level"),
                ("multiply 2", "SEAL Evaluator.multiply by Enc(1 - percent)"),
                ("relinearize 2", "SEAL Evaluator.relinearize_inplace"),
                ("rescale 2", "SEAL Evaluator.rescale_to_next_inplace"),
            ],
        }
        self.method = self.flow_method()
        self.method["location"] = "backend/crypto.py called in-process, with no HTTP or database"
        for profile in PROFILES:
            with self.subTest(profile=profile):
                key = crypto.generate(f"perf-server-{profile}", profile)
                pc = self.server.load_public_context(key.public_context())
                evaluator = seal.Evaluator(pc.context.seal_context().data)
                relin_keys = pc.context.relin_keys().data
                state = {"balance": key.encrypt(0)}

                def iteration(lap):
                    amount_ct = key.encrypt(TOPUP)
                    state["balance"], topup_ms = lap("crypto.topup",
                                                     lambda: self.server.topup(pc, state["balance"], amount_ct))
                    lap.ms.update(topup_ms)
                    quantity_ct, metadata_ct = key.encrypt(QUANTITY), key.encrypt(METADATA)
                    state["bill"], state["balance"], transact_ms = lap("crypto.transact", lambda: self.server.transact(
                        pc, state["balance"], quantity_ct, metadata_ct, **self.prices))
                    lap.ms.update(transact_ms)

                    price = pc.encrypt(self.prices["price"]).ciphertext()[0]
                    quantity = pc.load_ciphertext(quantity_ct, size=1, fresh=True).ciphertext()[0]
                    discount = pc.encrypt(1 - self.prices["percent"]).ciphertext()[0]
                    product, discounted = seal.Ciphertext(), seal.Ciphertext()
                    lap("multiply 1", lambda: evaluator.multiply(price, quantity, product))
                    lap("relinearize 1", lambda: evaluator.relinearize_inplace(product, relin_keys))
                    lap("rescale 1", lambda: evaluator.rescale_to_next_inplace(product))
                    lap("mod switch discount", lambda: evaluator.mod_switch_to_inplace(discount, product.parms_id()))
                    lap("multiply 2", lambda: evaluator.multiply(product, discount, discounted))
                    lap("relinearize 2", lambda: evaluator.relinearize_inplace(discounted, relin_keys))
                    lap("rescale 2", lambda: evaluator.rescale_to_next_inplace(discounted))
                    state["discounted"] = discounted

                self.timings(layout, profile, repeat(iteration))
                self.check_flow(profile, key.decrypt(state["bill"])[0], key.decrypt(state["balance"])[0])

                plain = seal.Plaintext()
                seal.Decryptor(key.context.seal_context().data, key.context.secret_key().data).decrypt(
                    state["discounted"], plain)
                value = seal.CKKSEncoder(key.context.seal_context().data).decode_double(plain)[0]
                expected = Decimal(str(self.prices["price"])) * QUANTITY * (1 - Decimal(str(self.prices["percent"])))
                floor, rate = TOLERANCES[profile]
                error, limit = abs(Decimal(str(value)) - expected), floor + rate * expected
                self.add("main transaction flow", "result of the SEAL stages (price x quantity x (1 - percent))",
                         "checks that the split-up SEAL stages compute the same thing as the server", profile,
                         {"expected": float(expected), "raw": value, "error": float(error), "limit": float(limit),
                          "within_limit": error <= limit})
                self.assertLessEqual(error, limit)

    def test_p04_end_to_end(self):
        layout = {
            "end to end over HTTP (localhost)": [
                ("Topup", "client encrypts the amount (Keyring.encrypt, Base64, JSON) → POST /topup → server reads "
                          "the account from SQLite, loads the public context (cached after the first request), runs "
                          "crypto.topup, writes the new balance and commits → client decodes and decrypts the new "
                          "balance"),
                ("Transact", "client encrypts quantity and metadata (Keyring.encrypt, Base64, JSON) → POST /transact → "
                             "server looks up the product and discount, runs crypto.transact, updates the balance, "
                             "inserts the transaction and commits → client decodes and decrypts the bill and the new "
                             "balance"),
            ],
        }
        self.method = self.flow_method()
        self.method["location"] = "frontend/api.py against the real backend on 127.0.0.1 with a temporary SQLite database"
        for profile in PROFILES:
            with self.subTest(profile=profile):
                key = crypto.generate(f"perf-e2e-{profile}", profile)
                api.activate(key)
                state = {}

                def topup():
                    _, response = api.topup(key, TOPUP)
                    return decrypt(key, response["balance_ct"])[0]

                def transact():
                    _, response = api.transact(key, PRODUCT, QUANTITY, DISCOUNT_ID, DISCOUNT_CODE)
                    return decrypt(key, response["bill_ct"])[0], decrypt(key, response["balance_ct"])[0]

                def iteration(lap):
                    lap("Topup", topup)
                    state["bill"], state["balance"] = lap("Transact", transact)

                self.timings(layout, profile, repeat(iteration))
                self.check_flow(profile, state["bill"], state["balance"])

    def test_p05_artifact_sizes(self):
        self.method = {
            "profiles": profile_params(),
            "measured": "serialized bytes as saved, sent or stored, one sample each (zstd compression makes them vary "
                        "by a few hundred bytes between runs)",
            "bytes": "binary size",
            "base64_bytes": "Base64 text length, 4 x ceil(bytes / 3), or null for JSON text",
            "kib": "bytes / 1024",
            "level": "ciphertext level, 3 = fresh, and fewer primes means fewer bytes",
        }
        for profile in PROFILES:
            with self.subTest(profile=profile):
                key = crypto.generate(f"perf-size-{profile}", profile)
                pc = self.server.load_public_context(key.public_context())
                folder = crypto.save(key, self.folder / "keys" / profile)
                activation, _ = api.activate(key)
                topup_sent, topup_received = api.topup(key, TOPUP)
                transact_sent, transact_received = api.transact(key, PRODUCT, QUANTITY, DISCOUNT_ID, DISCOUNT_CODE)
                with contextlib.closing(sqlite3.connect(self.folder / "shop.db")) as conn:
                    account = conn.execute("SELECT public_context, params_json, balance_ct FROM accounts "
                                           "WHERE user_id = ?", (key.user_id,)).fetchone()
                    stored = conn.execute("SELECT metadata_ct, bill_ct FROM transactions WHERE user_id = ?",
                                          (key.user_id,)).fetchone()

                public_context = crypto.b64decode(activation["public_context"])
                self.assertEqual(account[0], public_context)
                self.assertEqual(account[2], crypto.b64decode(transact_received["balance_ct"]))
                self.assertEqual(stored[0], crypto.b64decode(transact_sent["metadata_ct"]))
                self.assertEqual(stored[1], crypto.b64decode(transact_received["bill_ct"]))

                for name, covers, value in (
                    ("params in the /activate request", "JSON object inside the request body",
                     text_size(json.dumps(activation["params"]))),
                    ("params_json stored by the server", "JSON text in accounts.params_json: profile name and parameters",
                     text_size(account[1])),
                    ("params.json on the client", "JSON file written by crypto.save next to the keys: user ID, "
                                                  "profile, parameters and library version",
                     text_size((folder / crypto.PARAMS_FILE).read_text(encoding="utf-8"))),
                    ("context with parameters only", "TenSEAL context serialized with no keys, i.e. the parameters in "
                                                     "binary form (every key file below starts with it)",
                     binary_size(key.context.serialize(**NO_KEYS))),
                ):
                    self.add("parameters", name, covers, profile, value)

                for name, covers, data in (
                    ("secret key", "never leaves the client (Base64 size only for comparison)",
                     key.context.secret_key().data),
                    ("public key", "sent to the server inside public_context", key.context.public_key().data),
                    ("relinearization key", "the only evaluation key, sent inside public_context (no Galois keys, "
                                            "since the app never rotates)", key.context.relin_keys().data),
                ):
                    path = self.folder / f"{profile}-{name.replace(' ', '-')}"
                    data.save(str(path))
                    self.add("keys, each on its own (SEAL format)", name, covers, profile, binary_size(path.read_bytes()))

                self.add("key files and payloads", "secret.key on the client",
                         "parameters, secret key and public key, written by crypto.save and never sent (Base64 size only "
                         "for comparison). It has no relinearization key because TenSEAL remakes that from the secret "
                         "key on load", profile,
                         binary_size((folder / crypto.SECRET_FILE).read_bytes()))
                self.add("key files and payloads", "public_context",
                         "parameters, public key and relinearization key: public.key on the client, Base64 in the "
                         "/activate request, binary in accounts.public_context on the server", profile,
                         binary_size(public_context, activation["public_context"]))

                for name, covers, text in (
                    ("balance_ct at activation", "Enc(0), sent in /activate and stored", activation["balance_ct"]),
                    ("amount_ct", f"Enc({TOPUP}), sent in /topup", topup_sent["amount_ct"]),
                    ("balance_ct after Topup", "returned by /topup and stored in accounts", topup_received["balance_ct"]),
                    ("quantity_ct", f"Enc({QUANTITY}), sent in /transact", transact_sent["quantity_ct"]),
                    ("metadata_ct", f"Enc({METADATA}), sent in /transact and stored in transactions",
                     transact_sent["metadata_ct"]),
                    ("bill_ct", "returned by /transact and stored in transactions", transact_received["bill_ct"]),
                    ("balance_ct after Transact", "returned by /transact and stored in accounts",
                     transact_received["balance_ct"]),
                ):
                    data = crypto.b64decode(text)
                    level = pc.level(ts.ckks_vector_from(pc.context, data))
                    self.add("ciphertexts", name, covers, profile, {**binary_size(data, text), "level": level})


if __name__ == "__main__":
    unittest.main(verbosity=2)
