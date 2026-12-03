import requests
import streamlit as st

import api
import crypto
from ckks_config import load_config

st.set_page_config(page_title="FHE Toko Daring", page_icon=":material/lock:", layout="wide")


# --- Helpers -----------------------------------------------------------------

def rounded_amount(value: float) -> float:
    return round(value, 2) or 0.0


def money(value: float) -> str:
    value = rounded_amount(value)
    return f"-Rp {abs(value):,.2f}" if value < 0 else f"Rp {value:,.2f}"


def short_json(obj, length: int = 48):
    """Payload with long Base64 strings cut down, for display only."""
    if isinstance(obj, dict):
        return {k: short_json(v, length) for k, v in obj.items()}
    if isinstance(obj, list):
        return [short_json(v, length) for v in obj]
    if isinstance(obj, str) and len(obj) > length:
        return crypto.preview(obj, length)
    return obj


def call(fn, *args):
    try:
        return fn(*args)
    except api.ApiError as exc:
        st.error(f"Server returned {exc.status}: {exc.detail}")
    except requests.ConnectionError:
        st.error(f"Cannot reach the backend at {api.BACKEND_URL}. Is it running?")
    except crypto.CryptoError as exc:
        st.error(f"Crypto error: {exc}")
    return None


def decrypt_one(keyring: crypto.Keyring, b64: str) -> float:
    return keyring.decrypt(crypto.b64decode(b64), 1)[0]


def show_cipher(label: str, b64: str, value: float | None = None, formatted: str | None = None):
    left, right = st.columns([2, 3])
    with left:
        st.markdown(f"**{label}**")
        if formatted is not None:
            st.markdown(f"#### {formatted}")
        if value is not None:
            st.caption(f"Raw decrypted value: `{value!r}`")
    with right:
        st.caption(f"Ciphertext (Base64, {len(b64):,} characters)")
        st.code(crypto.preview(b64, 120), language=None, wrap_lines=True)


def show_request(payload: dict, response: dict | None = None):
    with st.expander("Request and response JSON (Base64 shortened)"):
        st.markdown("**Sent to server**")
        st.json(short_json(payload))
        if response is not None:
            st.markdown("**Received from server**")
            st.json(short_json(response))


@st.cache_data(ttl=300, show_spinner=False)
def load_catalog() -> dict:
    return api.catalog()


def discount_label(d: dict) -> str:
    parts = []
    if d["percent"]:
        parts.append(f"-{d['percent'] * 100:g}%")
    if d["fixed_cut"]:
        parts.append(f"-{money(d['fixed_cut'])}")
    return f"{d['code']} ({', '.join(parts)})" if parts else "No discount"


def set_keyring(keyring: crypto.Keyring):
    st.session_state.keyring = keyring
    st.session_state.pop("bundle", None)
    st.rerun()


def require_keyring() -> crypto.Keyring:
    keyring = st.session_state.get("keyring")
    if keyring is None:
        st.info("Load, create or import an account in the sidebar first.")
        st.stop()
    return keyring


# --- Sidebar: key management ---------------------------------------------------

def sidebar():
    with st.sidebar:
        st.header("Account keys")
        keyring = st.session_state.get("keyring")
        if keyring:
            st.success(f"Using keys for **{keyring.user_id}**")
            st.caption(f"Profile `{keyring.params['profile']}` · N = {keyring.params['poly_modulus_degree']}")
            if "bundle" not in st.session_state:
                st.session_state.bundle = crypto.export_bundle(keyring)
            st.download_button(
                "Export keys (.zip)",
                st.session_state.bundle,
                file_name=f"{keyring.user_id}_keys.zip",
                mime="application/zip",
                use_container_width=True,
            )
            st.caption("The zip contains your secret key. Keep it private.")
            if st.button("Switch account", use_container_width=True):
                st.session_state.clear()
                st.rerun()
            return

        load_tab, new_tab, import_tab = st.tabs(["Load", "New", "Import"])
        with load_tab:
            saved = crypto.saved_users()
            if not saved:
                st.caption("No keys saved on this device yet.")
            else:
                user_id = st.selectbox("Saved accounts", saved)
                if st.button("Load keys", use_container_width=True):
                    keyring = call(crypto.load, user_id)
                    if keyring:
                        set_keyring(keyring)
        with new_tab:
            config = load_config()
            user_id = st.text_input("User ID", placeholder="vanessa")
            profiles = list(config["profiles"])
            profile = st.selectbox(
                "CKKS profile",
                profiles,
                index=profiles.index(config["default_profile"]),
                format_func=lambda p: f"{p}: {config['profiles'][p]['description']}",
            )
            if st.button("Generate keys", use_container_width=True):
                if user_id in crypto.saved_users():
                    st.error("Keys for this user already exist on this device. Load them instead.")
                else:
                    with st.spinner("Generating sk, pk and rk…"):
                        keyring = call(crypto.generate, user_id, profile)
                    if keyring:
                        crypto.save(keyring)
                        set_keyring(keyring)
        with import_tab:
            upload = st.file_uploader("Key bundle (.zip)", type="zip")
            if upload and st.button("Import keys", use_container_width=True):
                keyring = call(crypto.import_bundle, upload.getvalue())
                if keyring:
                    if keyring.user_id not in crypto.saved_users():
                        crypto.save(keyring)
                    set_keyring(keyring)


# --- Pages -----------------------------------------------------------------------

def account_page():
    keyring = require_keyring()
    st.title("Account")
    st.write("Keys are generated and stored on this device. Only the public context (params, pk, rk) is sent to the server.")

    col_params, col_files = st.columns(2)
    with col_params:
        st.subheader("CKKS parameters")
        st.json(keyring.params)
    with col_files:
        st.subheader("Local key files")
        st.code(str(crypto.KEYS_DIR / keyring.user_id), language=None)
        st.caption("params.json, secret.key (never sent), public.key")
        if st.button("Measure artifact sizes"):
            sizes = crypto.artifact_sizes(keyring)
            st.dataframe(
                [{"artifact": k, "binary (KiB)": v["binary"] / 1024, "base64 (KiB)": v["base64"] / 1024} for k, v in sizes.items()],
                hide_index=True,
            )

    st.subheader("Activate")
    st.write("Encrypts an initial balance of 0 and registers this account's public context with the server.")
    if st.button("Activate account", type="primary"):
        with st.spinner("Uploading public context…"):
            result = call(api.activate, keyring)
        if result:
            payload, response = result
            st.success(f"Account activated with profile `{response['profile']}`.")
            value = decrypt_one(keyring, response["balance_ct"])
            show_cipher("Initial balance", response["balance_ct"], value, money(value))
            show_request(payload, response)


def balance_page():
    keyring = require_keyring()
    st.title("Balance")
    st.button("Refresh")
    response = call(api.check_balance, keyring.user_id)
    if response:
        value = decrypt_one(keyring, response["balance_ct"])
        show_cipher("Current balance", response["balance_ct"], value, money(value))
        if rounded_amount(value) < 0:
            st.error("Your balance is negative. The server cannot check balances on encrypted data, so it deducted the bill anyway.")
        show_request({"method": "GET", "path": f"/balance/{keyring.user_id}"}, response)


def topup_page():
    keyring = require_keyring()
    st.title("Top up")
    with st.form("topup"):
        amount = st.number_input("Amount (Rp)", min_value=0.01, value=100000.0, step=1000.0, format="%.2f")
        submitted = st.form_submit_button("Encrypt and top up", type="primary")
    if submitted:
        result = call(api.topup, keyring, amount)
        if result:
            payload, response = result
            st.success("Top-up added to the encrypted balance.")
            show_cipher("Amount sent", payload["amount_ct"], decrypt_one(keyring, payload["amount_ct"]), money(amount))
            value = decrypt_one(keyring, response["balance_ct"])
            show_cipher("New balance", response["balance_ct"], value, money(value))
            st.caption(f"Server evaluation time: {response['eval_ms']}")
            show_request(payload, response)


def shop_page():
    keyring = require_keyring()
    st.title("Shop")
    catalog = call(load_catalog)
    if not catalog:
        return
    products = {p["product_id"]: p for p in catalog["products"]}
    discounts = {d["discount_id"]: d for d in catalog["discounts"]}

    st.dataframe(
        [{"ID": p["product_id"], "Product": p["name"], "Price": money(p["price"])} for p in products.values()],
        hide_index=True,
    )

    with st.form("buy"):
        product_id = st.selectbox(
            "Product", list(products), format_func=lambda i: f"{products[i]['name']} ({money(products[i]['price'])})"
        )
        quantity = st.number_input("Quantity", min_value=1, max_value=1000, value=1, step=1)
        discount_id = st.selectbox("Discount code", list(discounts), format_func=lambda i: discount_label(discounts[i]))
        submitted = st.form_submit_button("Encrypt and buy", type="primary")

    if submitted:
        product, discount = products[product_id], discounts[discount_id]
        code = None if discount["code"] == "NONE" else discount["code"]
        # Plaintext reference computed on the client only, never sent to the server.
        expected = product["price"] * quantity * (1 - discount["percent"]) - discount["fixed_cut"]

        result = call(api.transact, keyring, product_id, int(quantity), discount_id, code)
        if result:
            payload, response = result
            bill = decrypt_one(keyring, response["bill_ct"])
            balance = decrypt_one(keyring, response["balance_ct"])
            st.success(f"Transaction `{response['tx_id']}` recorded.")
            m1, m2, m3 = st.columns(3)
            m1.metric("Reference bill (plaintext)", money(expected))
            m2.metric("Decrypted bill", money(bill))
            m3.metric("Absolute error", f"{abs(bill - expected):.2e}")
            show_cipher("Bill", response["bill_ct"], bill, money(bill))
            show_cipher("New balance", response["balance_ct"], balance, money(balance))
            if rounded_amount(balance) < 0:
                st.error("Insufficient balance. The server cannot compare encrypted values, so it deducted the bill anyway.")
            st.caption(f"Server evaluation time: {response['eval_ms']}")
            show_request(payload, response)


def history_page():
    keyring = require_keyring()
    st.title("Transaction history")
    st.button("Refresh")
    response = call(api.transactions, keyring.user_id)
    catalog = call(load_catalog)
    if not response or not catalog:
        return
    if not response["transactions"]:
        st.info("No transactions yet.")
        return

    names = {p["product_id"]: p["name"] for p in catalog["products"]}
    codes = {d["discount_id"]: d["code"] for d in catalog["discounts"]}
    rows = []
    for tx in response["transactions"]:
        raw_meta = keyring.decrypt(crypto.b64decode(tx["metadata_ct"]), 3)
        bill = decrypt_one(keyring, tx["bill_ct"])
        try:
            product_id, quantity, discount_id = crypto.decode_ids(raw_meta)
            product, code = names.get(product_id, f"#{product_id}"), codes.get(discount_id, f"#{discount_id}")
        except crypto.CryptoError:
            product, quantity, code = "Undecodable", None, None
        rows.append({
            "Product": product,
            "Qty": quantity,
            "Discount": code,
            "Bill": money(bill),
            "Raw bill": bill,
            "Raw metadata": ", ".join(f"{v:.6f}" for v in raw_meta),
            "Time (UTC)": tx["created_at"],
            "Transaction ID": tx["tx_id"],
        })
    st.dataframe(rows, hide_index=True)

    with st.expander("Ciphertexts per transaction"):
        for tx in response["transactions"]:
            st.markdown(f"**{tx['tx_id']}**")
            st.caption("metadata_ct")
            st.code(crypto.preview(tx["metadata_ct"], 120), language=None, wrap_lines=True)
            st.caption("bill_ct")
            st.code(crypto.preview(tx["bill_ct"], 120), language=None, wrap_lines=True)


# --- Navigation ------------------------------------------------------------------

sidebar()
st.navigation([
    st.Page(account_page, title="Account", icon=":material/key:", default=True),
    st.Page(balance_page, title="Balance", icon=":material/account_balance_wallet:"),
    st.Page(topup_page, title="Top up", icon=":material/add_card:"),
    st.Page(shop_page, title="Shop", icon=":material/shopping_cart:"),
    st.Page(history_page, title="History", icon=":material/receipt_long:"),
]).run()
