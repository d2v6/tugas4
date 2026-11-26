-- Server-side schema. The server only ever stores ciphertext for sensitive
-- values (balance, bill, transaction metadata). Ciphertexts and keys are
-- stored as raw serialized bytes (BLOB); they are Base64-encoded only on the wire.

PRAGMA foreign_keys = ON;

-- One row per activated user.
CREATE TABLE IF NOT EXISTS accounts (
    user_id         TEXT PRIMARY KEY,
    -- Serialized public CKKS context from the client: params + public key +
    -- relinearization key. Must NEVER contain the secret key.
    public_context  BLOB NOT NULL,
    -- Plaintext copy of the CKKS parameters (poly_modulus_degree,
    -- coeff_mod_bit_sizes, global_scale) used to validate incoming objects.
    params_json     TEXT NOT NULL,
    balance_ct      BLOB NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- Transaction history. Product ID, quantity and discount ID live only inside
-- metadata_ct; the server does not keep a plaintext copy here.
CREATE TABLE IF NOT EXISTS transactions (
    tx_id           TEXT PRIMARY KEY,           -- UUID, public identifier
    user_id         TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
    metadata_ct     BLOB NOT NULL,              -- Enc([product_id, qty, discount_id])
    bill_ct         BLOB NOT NULL,              -- Enc(total bill)
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_transactions_user
    ON transactions(user_id, created_at);

-- Non-sensitive catalog. product_id is an integer so it can be packed into
-- the encrypted metadata vector and rounded back on the client.
CREATE TABLE IF NOT EXISTS products (
    product_id      INTEGER PRIMARY KEY CHECK (product_id > 0),
    name            TEXT NOT NULL,
    price           REAL NOT NULL CHECK (price >= 0)
);

-- Discount rules: bill = price * qty * (1 - percent) - fixed_cut.
-- discount_id 0 is reserved for "no discount" (percent = 0, fixed_cut = 0).
CREATE TABLE IF NOT EXISTS discounts (
    discount_id     INTEGER PRIMARY KEY CHECK (discount_id >= 0),
    code            TEXT NOT NULL UNIQUE,
    percent         REAL NOT NULL DEFAULT 0 CHECK (percent >= 0 AND percent <= 1),
    fixed_cut       REAL NOT NULL DEFAULT 0 CHECK (fixed_cut >= 0)
);
