from typing import Annotated

from pydantic import BaseModel, ConfigDict, StringConstraints

USER_ID_PATTERN = r"^[A-Za-z0-9_-]{1,32}$"
UserId = Annotated[str, StringConstraints(pattern=USER_ID_PATTERN)]
Base64Str = Annotated[str, StringConstraints(min_length=4)]


class StrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class CKKSParams(StrictModel):
    poly_modulus_degree: int
    coeff_mod_bit_sizes: list[int]
    global_scale_bits: int


class ActivateRequest(StrictModel):
    user_id: UserId
    params: CKKSParams
    public_context: Base64Str
    balance_ct: Base64Str


class ActivateResponse(BaseModel):
    user_id: str
    status: str
    profile: str
    balance_ct: str


class BalanceResponse(BaseModel):
    user_id: str
    balance_ct: str


class TopupRequest(StrictModel):
    user_id: UserId
    amount_ct: Base64Str


class TopupResponse(BaseModel):
    user_id: str
    balance_ct: str
    eval_ms: dict[str, float]


class TransactRequest(StrictModel):
    user_id: UserId
    product_id: int
    discount_code: str | None = None
    quantity_ct: Base64Str
    metadata_ct: Base64Str


class TransactResponse(BaseModel):
    tx_id: str
    user_id: str
    created_at: str
    bill_ct: str
    balance_ct: str
    eval_ms: dict[str, float]


class TransactionRecord(BaseModel):
    tx_id: str
    created_at: str
    metadata_ct: str
    bill_ct: str


class TransactionsResponse(BaseModel):
    user_id: str
    transactions: list[TransactionRecord]


class Product(BaseModel):
    product_id: int
    name: str
    price: float


class Discount(BaseModel):
    discount_id: int
    code: str
    percent: float
    fixed_cut: float


class CatalogResponse(BaseModel):
    products: list[Product]
    discounts: list[Discount]
