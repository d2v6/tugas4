# FHE Toko Daring

A web shop that uses CKKS homomorphic encryption to update balances and calculate
bills on the server. Key generation and decryption run on the user's device.

## Setup

Requires Python 3.11. The stack uses Streamlit, FastAPI/Uvicorn, TenSEAL 0.3.18
(Microsoft SEAL), and SQLite.

Follow the [backend setup](backend/README.md) and
[frontend setup](frontend/README.md) in two terminals, starting from their
respective directories. Each component has a pinned `requirements.txt`.
Run the frontend on the user's device to keep its secret keys local.

Open the GUI at http://localhost:8501. The backend runs at
http://127.0.0.1:8000, with interactive API documentation at
http://127.0.0.1:8000/docs.

## Usage

1. In the sidebar, choose **New**, enter a user ID, select a profile, and generate keys.
2. On **Account**, activate the account.
3. Use **Top up**, **Shop**, **Balance**, and **History** to perform the five services.
4. Export the key ZIP for backup. Use **Load** or **Import** to reopen an existing
   account after restarting.

The GUI shows decrypted values and Base64 ciphertext previews. Bills use
`price × quantity × (1 − discount) − fixed cut`. Purchases can produce a negative
balance, which the client displays after decryption.

## CKKS and key files

Parameters are stored in [ckks_profiles.json](config/ckks_profiles.json).

| Profile | Polynomial degree | Modulus chain (bits) | Scale |
|---|---:|---|---|
| fast | 8192 | 50, 40, 40, 40, 48 | 2^40 |
| precise | 16384 | 60, 50, 50, 50, 60 | 2^50 |

The server performs two ciphertext multiplications with automatic
relinearization, rescaling, and level alignment.

Key bundles contain `params.json`, `secret.key` (the combined private context),
and `public.key` (the public context with evaluation keys). Imports restore the
private context and validate its declared parameters. Use TenSEAL 0.3.18 to load
these library-native files. The client sends only the public context and
ciphertexts, serialized as binary and Base64-encoded in JSON.

Library references are the [TenSEAL documentation](https://openmined.github.io/TenSEAL/)
and [SEAL CKKS example](https://github.com/microsoft/SEAL/blob/main/native/examples/5_ckks_basics.cpp).

## REST API

Requests and responses use JSON. Fields ending in `_ct` and `public_context` are
Base64 strings. User IDs are strings, product IDs are integers, and
`discount_code` is a string or null.

| Method and path | Input | Output |
|---|---|---|
| POST /activate | user_id, params, public_context, balance_ct (encrypted zero) | user_id, status, profile, balance_ct |
| GET /balance/{user_id} | user_id in path | user_id, balance_ct |
| POST /topup | user_id, amount_ct | user_id, balance_ct, eval_ms |
| POST /transact | user_id, product_id, discount_code, quantity_ct, metadata_ct | tx_id, user_id, created_at, bill_ct, balance_ct, eval_ms |
| GET /transactions/{user_id} | user_id in path | user_id, transactions |
| GET /catalog | — | products, discounts |

`params` contains `poly_modulus_degree`, `coeff_mod_bit_sizes`, and
`global_scale_bits`. Encrypted metadata contains
`[product_id, quantity, discount_id]`. Each history record contains `tx_id`,
`created_at`, `metadata_ct`, and `bill_ct`. Evaluation timings are in milliseconds.

Successful activation and purchases return 201; other successful requests return
200. Invalid requests return 400, inactive accounts return 404, and duplicate
activation returns 409.

## Run tests

Follow the [test instructions](tests/README.md) after installing both components.
The suites start a temporary backend and database automatically.
