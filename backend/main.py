import json
import sqlite3
import uuid
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import FastAPI, HTTPException, Path, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

import crypto
from database import db
from models import (
    USER_ID_PATTERN,
    ActivateRequest,
    ActivateResponse,
    BalanceResponse,
    CatalogResponse,
    TopupRequest,
    TopupResponse,
    TransactionRecord,
    TransactionsResponse,
    TransactRequest,
    TransactResponse,
)

PathUserId = Annotated[str, Path(pattern=USER_ID_PATTERN)]


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="FHE Toko Daring", lifespan=lifespan)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    # The spec requires 400 (not FastAPI's default 422) for invalid JSON or types.
    errors = [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()]
    return JSONResponse(status_code=400, content={"detail": errors})


@app.exception_handler(crypto.CryptoError)
async def crypto_error(request: Request, exc: crypto.CryptoError):
    return JSONResponse(status_code=400, content={"detail": str(exc)})


def require_account(user_id: str, conn: sqlite3.Connection | None = None) -> sqlite3.Row:
    account = db.lock_account(conn, user_id) if conn else db.get_account(user_id)
    if account is None:
        raise HTTPException(status_code=404, detail=f"Account '{user_id}' is not activated")
    return account


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/activate", status_code=201, response_model=ActivateResponse)
def activate(body: ActivateRequest):
    public_context = crypto.b64decode(body.public_context)
    balance_ct = crypto.b64decode(body.balance_ct)

    pc = crypto.load_public_context(public_context)
    if body.params.model_dump() != pc.params:
        raise crypto.CryptoError(f"Declared params {body.params.model_dump()} do not match the context {pc.params}")
    pc.load_ciphertext(balance_ct, size=1, fresh=True)

    try:
        db.insert_account(body.user_id, public_context, json.dumps({"profile": pc.profile, **pc.params}), balance_ct)
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail=f"Account '{body.user_id}' is already activated")

    return ActivateResponse(
        user_id=body.user_id,
        status="activated",
        profile=pc.profile,
        balance_ct=crypto.b64encode(balance_ct),
    )


@app.get("/balance/{user_id}", response_model=BalanceResponse)
def check_balance(user_id: PathUserId):
    account = require_account(user_id)
    return BalanceResponse(user_id=user_id, balance_ct=crypto.b64encode(account["balance_ct"]))


@app.post("/topup", response_model=TopupResponse)
def topup(body: TopupRequest):
    amount_ct = crypto.b64decode(body.amount_ct)
    # Read, evaluate and write under one write lock so concurrent requests can't lose an update.
    # Any exception rolls back, leaving the balance unchanged.
    with db.transaction() as conn:
        account = require_account(body.user_id, conn)
        pc = crypto.load_public_context(account["public_context"])
        new_balance, eval_ms = crypto.topup(pc, account["balance_ct"], amount_ct)
        db.update_balance(conn, body.user_id, new_balance)
    return TopupResponse(user_id=body.user_id, balance_ct=crypto.b64encode(new_balance), eval_ms=eval_ms)


@app.post("/transact", status_code=201, response_model=TransactResponse)
def transact(body: TransactRequest):
    quantity_ct = crypto.b64decode(body.quantity_ct)
    metadata_ct = crypto.b64decode(body.metadata_ct)
    with db.transaction() as conn:
        account = require_account(body.user_id, conn)
        product = db.get_product(conn, body.product_id)
        if product is None:
            raise HTTPException(status_code=400, detail=f"Unknown product_id {body.product_id}")
        discount = db.get_discount(conn, body.discount_code or "NONE")
        if discount is None:
            raise HTTPException(status_code=400, detail=f"Unknown discount_code '{body.discount_code}'")

        pc = crypto.load_public_context(account["public_context"])
        bill, new_balance, eval_ms = crypto.transact(
            pc,
            account["balance_ct"],
            quantity_ct,
            metadata_ct,
            price=product["price"],
            percent=discount["percent"],
            fixed_cut=discount["fixed_cut"],
        )
        # Balance update and history record commit together or not at all.
        tx_id = str(uuid.uuid4())
        db.update_balance(conn, body.user_id, new_balance)
        created_at = db.insert_transaction(conn, tx_id, body.user_id, metadata_ct, bill)

    return TransactResponse(
        tx_id=tx_id,
        user_id=body.user_id,
        created_at=created_at,
        bill_ct=crypto.b64encode(bill),
        balance_ct=crypto.b64encode(new_balance),
        eval_ms=eval_ms,
    )


@app.get("/transactions/{user_id}", response_model=TransactionsResponse)
def get_transactions(user_id: PathUserId):
    require_account(user_id)
    records = [
        TransactionRecord(
            tx_id=row["tx_id"],
            created_at=row["created_at"],
            metadata_ct=crypto.b64encode(row["metadata_ct"]),
            bill_ct=crypto.b64encode(row["bill_ct"]),
        )
        for row in db.list_transactions(user_id)
    ]
    return TransactionsResponse(user_id=user_id, transactions=records)


@app.get("/catalog", response_model=CatalogResponse)
def catalog():
    return db.get_catalog()
