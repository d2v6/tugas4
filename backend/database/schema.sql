PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS accounts (
    user_id         TEXT PRIMARY KEY,
    public_context  BLOB NOT NULL,
    params_json     TEXT NOT NULL,
    balance_ct      BLOB NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS transactions (
    tx_id           TEXT PRIMARY KEY, 
    user_id         TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
    metadata_ct     BLOB NOT NULL,
    bill_ct         BLOB NOT NULL,   
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_transactions_user
    ON transactions(user_id, created_at);

CREATE TABLE IF NOT EXISTS products (
    product_id      INTEGER PRIMARY KEY CHECK (product_id > 0),
    name            TEXT NOT NULL,
    price           REAL NOT NULL CHECK (price >= 0)
);

CREATE TABLE IF NOT EXISTS discounts (
    discount_id     INTEGER PRIMARY KEY CHECK (discount_id >= 0),
    code            TEXT NOT NULL UNIQUE,
    percent         REAL NOT NULL DEFAULT 0 CHECK (percent >= 0 AND percent <= 1),
    fixed_cut       REAL NOT NULL DEFAULT 0 CHECK (fixed_cut >= 0)
);
