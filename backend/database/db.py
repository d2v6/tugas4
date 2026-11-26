import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

BASE_DIR = Path(__file__).parent
DB_PATH = Path(os.getenv("DB_PATH", BASE_DIR / "shop.db"))


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.executescript((BASE_DIR / "schema.sql").read_text(encoding="utf-8"))
        conn.executescript((BASE_DIR / "seed.sql").read_text(encoding="utf-8"))


def get_account(user_id: str) -> sqlite3.Row | None:
    conn = connect()
    try:
        return conn.execute("SELECT * FROM accounts WHERE user_id = ?", (user_id,)).fetchone()
    finally:
        conn.close()


def insert_account(user_id: str, public_context: bytes, params_json: str, balance_ct: bytes) -> None:
    with transaction() as conn:
        conn.execute(
            "INSERT INTO accounts (user_id, public_context, params_json, balance_ct) VALUES (?, ?, ?, ?)",
            (user_id, public_context, params_json, balance_ct),
        )


def lock_account(conn: sqlite3.Connection, user_id: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM accounts WHERE user_id = ?", (user_id,)).fetchone()


def update_balance(conn: sqlite3.Connection, user_id: str, balance_ct: bytes) -> None:
    conn.execute(
        "UPDATE accounts SET balance_ct = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE user_id = ?",
        (balance_ct, user_id),
    )


def insert_transaction(conn: sqlite3.Connection, tx_id: str, user_id: str, metadata_ct: bytes, bill_ct: bytes) -> str:
    conn.execute(
        "INSERT INTO transactions (tx_id, user_id, metadata_ct, bill_ct) VALUES (?, ?, ?, ?)",
        (tx_id, user_id, metadata_ct, bill_ct),
    )
    return conn.execute("SELECT created_at FROM transactions WHERE tx_id = ?", (tx_id,)).fetchone()[0]


def list_transactions(user_id: str) -> list[sqlite3.Row]:
    conn = connect()
    try:
        return conn.execute(
            "SELECT tx_id, metadata_ct, bill_ct, created_at FROM transactions WHERE user_id = ? ORDER BY rowid",
            (user_id,),
        ).fetchall()
    finally:
        conn.close()


def get_product(conn: sqlite3.Connection, product_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM products WHERE product_id = ?", (product_id,)).fetchone()


def get_discount(conn: sqlite3.Connection, code: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM discounts WHERE code = ?", (code,)).fetchone()


def get_catalog() -> dict:
    conn = connect()
    try:
        products = conn.execute("SELECT product_id, name, price FROM products ORDER BY product_id").fetchall()
        discounts = conn.execute("SELECT discount_id, code, percent, fixed_cut FROM discounts ORDER BY discount_id").fetchall()
        return {"products": [dict(r) for r in products], "discounts": [dict(r) for r in discounts]}
    finally:
        conn.close()


@contextmanager
def transaction():
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
