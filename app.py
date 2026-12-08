import os
import sys
import json
import secrets
import base64
import uuid
import urllib.request
import urllib.error
from functools import wraps
from datetime import datetime


from flask import (
    Flask, render_template, request, redirect, url_for,
    session, jsonify, flash
)
from flask_wtf.csrf import CSRFProtect, CSRFError, generate_csrf
from werkzeug.security import generate_password_hash, check_password_hash

import database as db

try:
    import stripe as stripe_lib
    STRIPE_AVAILABLE = True
except ImportError:
    STRIPE_AVAILABLE = False

_escpos_error: str = ""
try:
    from escpos import printer as escpos_printer
    ESCPOS_AVAILABLE = True
except ImportError:
    ESCPOS_AVAILABLE = False
    _escpos_error = "not_installed"
except FileNotFoundError as _e:
    ESCPOS_AVAILABLE = False
    _escpos_error = f"missing_data:{_e}"
except Exception as _e:
    ESCPOS_AVAILABLE = False
    _escpos_error = f"error:{_e}"

if getattr(sys, "frozen", False):
    BASE_DIR = os.path.join(
        os.environ.get("LOCALAPPDATA", os.path.dirname(sys.executable)),
        "BarPOS"
    )
    TEMPLATE_FOLDER = os.path.join(sys._MEIPASS, "templates")
    STATIC_FOLDER   = os.path.join(sys._MEIPASS, "static")
else:
    BASE_DIR        = os.path.dirname(os.path.abspath(__file__))
    TEMPLATE_FOLDER = "templates"
    STATIC_FOLDER   = "static"

SECRET_FILE = os.path.join(BASE_DIR, "instance", "secret.txt")

app = Flask(__name__, template_folder=TEMPLATE_FOLDER, static_folder=STATIC_FOLDER)

if os.path.exists(SECRET_FILE):
    with open(SECRET_FILE) as f:
        app.secret_key = f.read().strip()
else:
    key = secrets.token_hex(32)
    os.makedirs(os.path.dirname(SECRET_FILE), exist_ok=True)
    with open(SECRET_FILE, "w") as f:
        f.write(key)
    app.secret_key = key

# CSRF protection — all HTML forms are protected automatically.
# JSON API routes (fetch/XHR) send the token in the X-CSRFToken header instead.
app.config["WTF_CSRF_TIME_LIMIT"] = None   # tokens don't expire mid-shift
csrf = CSRFProtect(app)

@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    flash("Your session expired or the form was tampered with. Please try again.", "error")
    return redirect(request.referrer or url_for("pos"))

# Make the CSRF token available in every template automatically
@app.context_processor
def inject_csrf():
    return dict(csrf_token=generate_csrf)

db.init_db()

# ---------------------------------------------------------------- helpers --

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped

def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        if session.get("role") != "admin":
            flash("Admin access required.", "error")
            return redirect(url_for("pos"))
        return view(*args, **kwargs)
    return wrapped

def card_reader_active(conn):
    """Card reader is usable only if enabled AND the admin acknowledged it is experimental."""
    return (db.get_setting(conn, "card_reader_enabled", "0") == "1"
            and db.get_setting(conn, "card_reader_experimental_ack", "0") == "1")

# ---- API key protection at rest ----
# Stored value formats in settings.card_reader_api_key:
#   "dpapi:<b64>"   Windows: encrypted to the logged-in Windows account (DPAPI)
#   "fernet:<tok>"  other systems: key file outside instance/ (needs `pip install cryptography`)
#   anything else   legacy plain text (migrated on first read when encryption is available)
# An environment variable (see card_secret) is still the stronger option.
_SECRET_KEYFILE = os.path.join(os.path.expanduser("~"), ".barpos", "card_secret.key")
_SECRET_PREFIXES = ("dpapi:", "fernet:")

def _dpapi(data, protect):
    """Windows DPAPI via ctypes. NOTE: only runs on Windows."""
    import ctypes
    from ctypes import wintypes
    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in  = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = BLOB()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise OSError("DPAPI call failed (error %d)" % ctypes.GetLastError())
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))

def _fernet():
    from cryptography.fernet import Fernet
    os.makedirs(os.path.dirname(_SECRET_KEYFILE), exist_ok=True)
    if not os.path.exists(_SECRET_KEYFILE):
        fd = os.open(_SECRET_KEYFILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(Fernet.generate_key())
    with open(_SECRET_KEYFILE, "rb") as f:
        return Fernet(f.read().strip())

def _encrypt_secret(plain):
    """Encrypt for storage. Falls back to plain text if no encryption is available here."""
    if not plain:
        return plain
    try:
        if sys.platform == "win32":
            return "dpapi:" + base64.b64encode(_dpapi(plain.encode("utf-8"), True)).decode("ascii")
        return "fernet:" + _fernet().encrypt(plain.encode("utf-8")).decode("ascii")
    except Exception:
        return plain

def _decrypt_secret(stored):
    """Inverse of _encrypt_secret. Raises RuntimeError if it cannot be decrypted on this machine."""
    try:
        if stored.startswith("dpapi:"):
            return _dpapi(base64.b64decode(stored[6:]), False).decode("utf-8")
        if stored.startswith("fernet:"):
            return _fernet().decrypt(stored[7:].encode("ascii")).decode("utf-8")
    except Exception as e:
        raise RuntimeError("Saved API key cannot be decrypted on this PC/account — re-enter it in Admin → Card Reader.")
    return stored

def card_key_protection(conn):
    """For the settings page: none | encrypted | plain | unreadable"""
    raw = db.get_setting(conn, "card_reader_api_key", "")
    if not raw:
        return "none"
    if raw.startswith(_SECRET_PREFIXES):
        try:
            _decrypt_secret(raw)
            return "encrypted"
        except RuntimeError:
            return "unreadable"
    return "plain"

_CARD_SECRET_ENV = {"stripe": "STRIPE_SECRET_KEY", "square": "SQUARE_ACCESS_TOKEN"}

def card_secret(conn, provider=None):
    """Returns (secret, env_var_name). An environment variable wins over the database,
    so the secret never has to be written to instance/bar_pos.db (which gets backed up)."""
    provider = provider or db.get_setting(conn, "card_reader_type", "stripe")
    name = _CARD_SECRET_ENV.get(provider, "STRIPE_SECRET_KEY")
    val  = os.environ.get(name, "").strip()
    if val:
        return val, name
    raw = db.get_setting(conn, "card_reader_api_key", "")
    if not raw:
        return "", None
    try:
        plain = _decrypt_secret(raw)
    except RuntimeError:
        return "", None          # undecryptable counts as "no key saved"
    if not raw.startswith(_SECRET_PREFIXES):          # migrate legacy plain text
        enc = _encrypt_secret(plain)
        if enc != plain:
            db.set_setting(conn, "card_reader_api_key", enc)
            conn.commit()
    return plain, None

def card_reader_gate(view):
    """Server-side kill switch: payment routes refuse to run unless the flag is on."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        conn = db.get_db()
        active = card_reader_active(conn)
        conn.close()
        if not active:
            return jsonify({"error": "Card reader integration is disabled (experimental). "
                                     "An admin can enable it in Admin → Card Reader."}), 403
        return view(*args, **kwargs)
    return wrapped

def get_open_shift(conn):
    return conn.execute(
        "SELECT * FROM shifts WHERE status = 'open' ORDER BY id DESC LIMIT 1"
    ).fetchone()

def compute_shift_cash(conn, shift_id, starting_cash):
    """
    Returns (total_sales, cash_sales, expected_cash).

    For split orders the split amounts are stored per-method in order_splits.
    For non-split orders the full order total is attributed to payment_method.
    We only count cash portions toward the expected drawer amount.
    Cash refunds issued as cash (or 'original' on a cash order) reduce the drawer.
    """
    orders = conn.execute(
        "SELECT id, payment_method, total FROM orders WHERE shift_id = ? AND voided = 0",
        (shift_id,),
    ).fetchall()
    total_sales = sum(o["total"] for o in orders)

    cash_sales = 0.0
    for o in orders:
        # Check if this order has split rows
        splits = conn.execute(
            "SELECT method, amount FROM order_splits WHERE order_id = ?", (o["id"],)
        ).fetchall()
        if splits:
            # Use the explicit per-method amounts
            cash_sales += sum(s["amount"] for s in splits if s["method"] == "cash")
        else:
            # Non-split: full total goes to the one method
            if o["payment_method"] == "cash":
                cash_sales += o["total"]

    # Subtract cash refunds — money that left the drawer
    order_ids = [o["id"] for o in orders]
    cash_refunds = 0.0
    if order_ids:
        q_marks = ",".join("?" * len(order_ids))
        refund_rows = conn.execute(
            f"SELECT r.amount, r.method, o.payment_method "
            f"FROM refunds r JOIN orders o ON o.id = r.order_id "
            f"WHERE r.order_id IN ({q_marks})",
            order_ids,
        ).fetchall()
        for r in refund_rows:
            if r["method"] == "cash":
                cash_refunds += r["amount"]
            elif r["method"] == "original" and r["payment_method"] == "cash":
                cash_refunds += r["amount"]

    expected_cash = (starting_cash or 0) + cash_sales - cash_refunds
    return total_sales, cash_sales, expected_cash

@app.context_processor
def inject_now():
    return dict(now=datetime.now)

@app.context_processor
def inject_globals():
    conn = db.get_db()
    open_shift = get_open_shift(conn)
    unresolved_alerts = 0
    if session.get("role") == "admin":
        unresolved_alerts = conn.execute(
            "SELECT COUNT(*) as cnt FROM cash_discrepancies WHERE resolved = 0"
        ).fetchone()["cnt"]
    conn.close()
    return dict(
        current_user=session.get("username"),
        current_role=session.get("role"),
        open_shift=open_shift,
        unresolved_alerts=unresolved_alerts,
    )

# -------------------------------------------------------------------- auth --

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        conn = db.get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"]  = user["id"]
            session["username"] = user["username"]
            session["role"]     = user["role"]
            from urllib.parse import urlparse
            next_url = request.args.get("next") or ""
            # Reject anything with a host component (absolute or protocol-relative URLs)
            if not next_url or urlparse(next_url).netloc:
                # Admins go to dashboard on login; staff go to register
                next_url = url_for("admin_dashboard") if user["role"] == "admin" else url_for("pos")
            return redirect(next_url)
        flash("Invalid username or password.", "error")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new     = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        conn = db.get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()
        if not user or not check_password_hash(user["password_hash"], current):
            flash("Current password is incorrect.", "error")
        elif len(new) < 4:
            flash("New password must be at least 4 characters.", "error")
        elif new != confirm:
            flash("New passwords do not match.", "error")
        else:
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (generate_password_hash(new), user["id"]),
            )
            conn.commit()
            flash("Password updated successfully.", "success")
        conn.close()
    return render_template("change_password.html")

# --------------------------------------------------------------------- pos --

@app.route("/")
@login_required
def pos():
    conn = db.get_db()
    shift      = get_open_shift(conn)
    categories = conn.execute("SELECT * FROM categories ORDER BY name").fetchall()
    products   = conn.execute(
        "SELECT * FROM products WHERE active = 1 ORDER BY name"
    ).fetchall()
    modifiers  = conn.execute("SELECT * FROM modifiers").fetchall()

    open_tickets = []
    if shift:
        open_tickets = [
            dict(row) for row in conn.execute(
                "SELECT * FROM tickets WHERE shift_id = ? ORDER BY id",
                (shift["id"],),
            ).fetchall()
        ]

    expected_cash       = None
    expected_tips       = None
    expected_card_sales = None
    if shift:
        _, _, expected_cash = compute_shift_cash(conn, shift["id"], shift["starting_cash"])
        # Live tip and card totals for the close-shift bar
        orders_live = conn.execute(
            "SELECT id, payment_method, total, tip FROM orders WHERE shift_id = ? AND voided = 0",
            (shift["id"],),
        ).fetchall()
        expected_tips = sum(o["tip"] or 0 for o in orders_live)
        # card sales: use order_splits for split orders, fallback to payment_method
        card_total = 0.0
        for o in orders_live:
            splits = conn.execute(
                "SELECT method, amount FROM order_splits WHERE order_id = ?", (o["id"],)
            ).fetchall()
            if splits:
                card_total += sum(s["amount"] for s in splits if s["method"] in ("card", "card_reader"))
            elif o["payment_method"] in ("card", "card_reader"):
                card_total += o["total"]
        expected_card_sales = card_total

    cr_enabled       = db.get_setting(conn, "card_reader_enabled", "0") == "1"
    cr_type          = db.get_setting(conn, "card_reader_type", "stripe")
    cr_key, _        = card_secret(conn)
    card_reader_live = card_reader_active(conn) and bool(cr_key)
    pos_tax_rate     = float(db.get_setting(conn, "tax_rate", "0") or "0")
    conn.close()

    mods_by_product = {}
    for m in modifiers:
        mods_by_product.setdefault(m["product_id"], []).append(
            {"id": m["id"], "name": m["name"], "price_delta": m["price_delta"]}
        )

    products_json = [
        {
            "id": p["id"],
            "name": p["name"],
            "price": p["price"],
            "category_id": p["category_id"],
            "modifiers": mods_by_product.get(p["id"], []),
        }
        for p in products
    ]

    return render_template(
        "pos.html",
        shift=shift,
        categories=categories,
        products_json=json.dumps(products_json),
        expected_cash=expected_cash,
        expected_tips=expected_tips,
        expected_card_sales=expected_card_sales,
        open_tickets=open_tickets,
        card_reader_live=card_reader_live,
        card_reader_type=cr_type,
        tax_rate=pos_tax_rate,
    )

@app.route("/api/order", methods=["POST"])
@csrf.exempt
@login_required
def api_create_order():
    conn  = db.get_db()
    shift = get_open_shift(conn)
    if not shift:
        conn.close()
        return jsonify({"error": "No open shift. Please open a shift first."}), 400

    data           = request.get_json(force=True)
    items          = data.get("items", [])
    payment_method = data.get("payment_method", "cash")
    note           = data.get("note", "")
    splits         = data.get("splits", [])   # [{method, amount}]

    try:
        tip = float(data.get("tip") or 0)
    except (TypeError, ValueError):
        tip = 0.0
    if tip < 0:
        tip = 0.0

    try:
        discount = float(data.get("discount") or 0)
    except (TypeError, ValueError):
        discount = 0.0
    discount = max(0.0, discount)

    if not items:
        conn.close()
        return jsonify({"error": "Cart is empty."}), 400

    subtotal  = sum(it["line_total"] for it in items)
    tax_rate  = float(db.get_setting(conn, "tax_rate", "0") or "0") / 100.0
    taxable   = max(0.0, subtotal - discount)
    tax       = round(taxable * tax_rate, 2)
    total     = max(0.0, taxable + tax + tip)

    cur = conn.cursor()

    card_checkout_id = (data.get("card_checkout_id") or "").strip()
    payment_ref = None
    if card_checkout_id and not splits:
        payment_ref, card_warn, card_err = _verify_card_checkout(conn, card_checkout_id, total)
        if card_err:
            conn.close()
            return jsonify({"error": card_err + " If the customer was charged, see Admin → Card Charges."}), 400
        if card_warn:
            note = (note + " | " + card_warn).strip(" |") if note else card_warn

    if splits:
        # Validate split totals match order total (within a cent)
        split_sum = sum(float(s.get("amount", 0)) for s in splits)
        if abs(split_sum - total) > 0.02:
            conn.close()
            return jsonify({"error": f"Split amounts (${split_sum:.2f}) don't match total (${total:.2f})."}), 400
        # Primary method = first split (for display); also store in note for humans
        payment_method = splits[0]["method"] if splits else payment_method
        split_note = "SPLIT: " + " + ".join(
            f"${float(s['amount']):.2f} {s['method']}" for s in splits
        )
        note = (note + " | " + split_note).strip(" |") if note else split_note
    else:
        splits = []

    cur.execute(
        "INSERT INTO orders (shift_id, created_at, created_by, total, payment_method, note, tip, discount, tax, payment_ref) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (shift["id"], db.now_iso(), session.get("username"), total, payment_method, note, tip, discount, tax, payment_ref),
    )
    order_id = cur.lastrowid
    if card_checkout_id and payment_ref is not None:
        cur.execute("UPDATE card_charges SET order_id = ? WHERE checkout_id = ?", (order_id, card_checkout_id))

    # Persist split amounts so compute_shift_cash can correctly attribute cash vs card
    for s in splits:
        cur.execute(
            "INSERT INTO order_splits (order_id, method, amount) VALUES (?, ?, ?)",
            (order_id, s["method"], float(s["amount"])),
        )

    for it in items:
        cur.execute(
            "INSERT INTO order_items "
            "(order_id, product_id, product_name, base_price, quantity, modifiers_json, line_total) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                order_id,
                it.get("product_id"),
                it["product_name"],
                it["base_price"],
                it["quantity"],
                json.dumps(it.get("modifiers", [])),
                it["line_total"],
            ),
        )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "order_id": order_id, "total": total, "tip": tip})

# ----------------------------------------------------------------- tickets --

@app.route("/api/ticket/create", methods=["POST"])
@csrf.exempt
@login_required
def api_create_ticket():
    conn  = db.get_db()
    shift = get_open_shift(conn)
    if not shift:
        conn.close()
        return jsonify({"error": "No open shift."}), 400
    data  = request.get_json(force=True)
    label = (data.get("label") or "Tab").strip()[:40]
    cur   = conn.cursor()
    cur.execute(
        "INSERT INTO tickets (shift_id, label, created_at, created_by) VALUES (?, ?, ?, ?)",
        (shift["id"], label, db.now_iso(), session.get("username")),
    )
    ticket_id = cur.lastrowid
    conn.commit()
    conn.close()
    return jsonify({"success": True, "ticket_id": ticket_id, "label": label})

@app.route("/api/ticket/<int:ticket_id>", methods=["GET"])
@csrf.exempt
@login_required
def api_get_ticket(ticket_id):
    conn   = db.get_db()
    ticket = conn.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    if not ticket:
        conn.close()
        return jsonify({"error": "Ticket not found."}), 404
    items = conn.execute(
        "SELECT * FROM ticket_items WHERE ticket_id = ?", (ticket_id,)
    ).fetchall()
    conn.close()
    parsed_items = []
    for it in items:
        parsed_items.append({
            "id":           it["id"],
            "product_id":   it["product_id"],
            "product_name": it["product_name"],
            "base_price":   it["base_price"],
            "quantity":     it["quantity"],
            "modifiers":    json.loads(it["modifiers_json"] or "[]"),
            "line_total":   it["line_total"],
        })
    return jsonify({
        "id":    ticket["id"],
        "label": ticket["label"],
        "note":  ticket["note"] or "",
        "color": ticket["color"] or "",
        "items": parsed_items,
    })

@app.route("/api/ticket/<int:ticket_id>/items", methods=["POST"])
@csrf.exempt
@login_required
def api_ticket_add_item(ticket_id):
    conn   = db.get_db()
    ticket = conn.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    if not ticket:
        conn.close()
        return jsonify({"error": "Ticket not found."}), 404
    data  = request.get_json(force=True)
    items = data.get("items", [])
    cur   = conn.cursor()
    for it in items:
        cur.execute(
            "INSERT INTO ticket_items "
            "(ticket_id, product_id, product_name, base_price, quantity, modifiers_json, line_total) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                ticket_id,
                it.get("product_id"),
                it["product_name"],
                it["base_price"],
                it["quantity"],
                json.dumps(it.get("modifiers", [])),
                it["line_total"],
            ),
        )
    conn.commit()
    conn.close()
    return jsonify({"success": True})

@app.route("/api/ticket/<int:ticket_id>/item/<int:item_id>/remove", methods=["POST"])
@csrf.exempt
@login_required
def api_ticket_remove_item(ticket_id, item_id):
    conn = db.get_db()
    conn.execute(
        "DELETE FROM ticket_items WHERE id = ? AND ticket_id = ?", (item_id, ticket_id)
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True})

@app.route("/api/ticket/<int:ticket_id>/rename", methods=["POST"])
@csrf.exempt
@login_required
def api_ticket_rename(ticket_id):
    """Rename a tab."""
    conn   = db.get_db()
    ticket = conn.execute("SELECT id FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    if not ticket:
        conn.close()
        return jsonify({"error": "Ticket not found."}), 404
    data  = request.get_json(force=True)
    label = (data.get("label") or "Tab").strip()[:40]
    conn.execute("UPDATE tickets SET label = ? WHERE id = ?", (label, ticket_id))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "label": label})

@app.route("/api/ticket/<int:ticket_id>/note", methods=["POST"])
@csrf.exempt
@login_required
def api_ticket_note(ticket_id):
    """Save a note on a tab."""
    conn   = db.get_db()
    ticket = conn.execute("SELECT id FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    if not ticket:
        conn.close()
        return jsonify({"error": "Ticket not found."}), 404
    data = request.get_json(force=True)
    note = (data.get("note") or "").strip()[:500]
    conn.execute("UPDATE tickets SET note = ? WHERE id = ?", (note, ticket_id))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "note": note})

@app.route("/api/ticket/<int:ticket_id>/checkout", methods=["POST"])
@csrf.exempt
@login_required
def api_ticket_checkout(ticket_id):
    """Convert an open ticket into a paid order and delete the ticket."""
    conn  = db.get_db()
    shift = get_open_shift(conn)
    if not shift:
        conn.close()
        return jsonify({"error": "No open shift."}), 400
    ticket = conn.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    if not ticket:
        conn.close()
        return jsonify({"error": "Ticket not found."}), 404
    data           = request.get_json(force=True)
    payment_method = data.get("payment_method", "cash")
    splits         = data.get("splits", [])
    order_note     = data.get("note", ticket["note"] or "")

    try:
        tip = float(data.get("tip") or 0)
    except (TypeError, ValueError):
        tip = 0.0

    try:
        discount = float(data.get("discount") or 0)
    except (TypeError, ValueError):
        discount = 0.0
    discount = max(0.0, discount)

    items = conn.execute(
        "SELECT * FROM ticket_items WHERE ticket_id = ?", (ticket_id,)
    ).fetchall()
    if not items:
        conn.close()
        return jsonify({"error": "Ticket is empty."}), 400

    subtotal  = sum(it["line_total"] for it in items)
    tax_rate  = float(db.get_setting(conn, "tax_rate", "0") or "0") / 100.0
    taxable   = max(0.0, subtotal - discount)
    tax       = round(taxable * tax_rate, 2)
    total     = max(0.0, taxable + tax + max(0, tip))

    # Build note
    base_note = f"Tab: {ticket['label']}"
    if order_note:
        base_note = base_note + " | " + order_note

    card_checkout_id = (data.get("card_checkout_id") or "").strip()
    payment_ref = None
    if card_checkout_id and not splits:
        payment_ref, card_warn, card_err = _verify_card_checkout(conn, card_checkout_id, total)
        if card_err:
            conn.close()
            return jsonify({"error": card_err + " If the customer was charged, see Admin → Card Charges."}), 400
        if card_warn:
            base_note = base_note + " | " + card_warn

    if splits:
        split_sum = sum(float(s.get("amount", 0)) for s in splits)
        if abs(split_sum - total) > 0.02:
            conn.close()
            return jsonify({"error": f"Split amounts (${split_sum:.2f}) don't match total (${total:.2f})."}), 400
        payment_method = splits[0]["method"] if splits else payment_method
        split_note = "SPLIT: " + " + ".join(
            f"${float(s['amount']):.2f} {s['method']}" for s in splits
        )
        base_note = base_note + " | " + split_note

    cur = conn.cursor()
    cur.execute(
        "INSERT INTO orders (shift_id, created_at, created_by, total, payment_method, note, tip, discount, tax, payment_ref) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (shift["id"], db.now_iso(), session.get("username"), total, payment_method, base_note, tip, discount, tax, payment_ref),
    )
    order_id = cur.lastrowid
    if card_checkout_id and payment_ref is not None:
        cur.execute("UPDATE card_charges SET order_id = ? WHERE checkout_id = ?", (order_id, card_checkout_id))

    # Persist split amounts for accurate cash accounting
    for s in splits:
        cur.execute(
            "INSERT INTO order_splits (order_id, method, amount) VALUES (?, ?, ?)",
            (order_id, s["method"], float(s["amount"])),
        )

    for it in items:
        cur.execute(
            "INSERT INTO order_items "
            "(order_id, product_id, product_name, base_price, quantity, modifiers_json, line_total) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (order_id, it["product_id"], it["product_name"], it["base_price"],
             it["quantity"], it["modifiers_json"], it["line_total"]),
        )
    cur.execute("DELETE FROM ticket_items WHERE ticket_id = ?", (ticket_id,))
    cur.execute("DELETE FROM tickets WHERE id = ?", (ticket_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "order_id": order_id, "total": total})

@app.route("/api/ticket/<int:ticket_id>/delete", methods=["POST"])
@csrf.exempt
@login_required
def api_ticket_delete(ticket_id):
    conn = db.get_db()
    conn.execute("DELETE FROM ticket_items WHERE ticket_id = ?", (ticket_id,))
    conn.execute("DELETE FROM tickets WHERE id = ?", (ticket_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True})

# ------------------------------------------------------------------ shifts --

@app.route("/shift/open", methods=["POST"])
@login_required
def open_shift():
    conn     = db.get_db()
    existing = get_open_shift(conn)
    if existing:
        flash("A shift is already open.", "error")
        conn.close()
        return redirect(url_for("pos"))
    try:
        starting_cash = float(request.form.get("starting_cash") or 0)
    except ValueError:
        starting_cash = 0.0
    conn.execute(
        "INSERT INTO shifts (opened_at, opened_by, starting_cash, status) VALUES (?, ?, ?, 'open')",
        (db.now_iso(), session.get("username"), starting_cash),
    )
    conn.commit()
    conn.close()
    flash("Shift opened.", "success")
    return redirect(url_for("pos"))

@app.route("/shift/close", methods=["POST"])
@login_required
def close_shift():
    conn  = db.get_db()
    shift = get_open_shift(conn)
    if not shift:
        flash("No open shift to close.", "error")
        conn.close()
        return redirect(url_for("pos"))

    ending_cash_raw = request.form.get("ending_cash", "").strip()
    if not ending_cash_raw:
        flash("Counted cash is required to close the shift.", "error")
        conn.close()
        return redirect(url_for("pos"))

    try:
        ending_cash = float(ending_cash_raw)
    except ValueError:
        flash("Counted cash must be a number.", "error")
        conn.close()
        return redirect(url_for("pos"))

    is_admin = session.get("role") == "admin"
    force    = bool(request.form.get("force")) and is_admin

    # --- Check for open tabs (ignore empty tickets like the default "Quick Order") ---
    open_tabs = conn.execute(
        """SELECT t.id, t.label FROM tickets t
           WHERE t.shift_id = ?
             AND EXISTS (SELECT 1 FROM ticket_items ti WHERE ti.ticket_id = t.id)""",
        (shift["id"],)
    ).fetchall()

    if open_tabs and not force:
        tab_list = ", ".join(f'"{t["label"]}"' for t in open_tabs)
        flash(
            f"There are {len(open_tabs)} open tab(s) that haven't been checked out: {tab_list}. "
            f"Close them out first, or delete them before closing the shift. "
            + ("Admins can use 'Force close' to override." if is_admin else ""),
            "error",
        )
        conn.close()
        return redirect(url_for("pos"))

    _, _, expected_cash = compute_shift_cash(conn, shift["id"], shift["starting_cash"])
    diff      = ending_cash - expected_cash
    mismatched = round(abs(diff), 2) > 0.01

    if mismatched and not force:
        conn.execute(
            "INSERT INTO cash_discrepancies "
            "(shift_id, attempted_by, expected_cash, counted_cash, diff, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (shift["id"], session.get("username"), expected_cash, ending_cash, diff, db.now_iso()),
        )
        conn.commit()
        flash(
            f"Cash doesn't match — expected ${expected_cash:.2f} in the drawer but "
            f"${ending_cash:.2f} was counted (difference {'+' if diff >= 0 else ''}${diff:.2f}). "
            f"Recount the drawer or review today's orders, then try closing again. "
            f"Admins have been flagged about this discrepancy."
            + (" Admins can use 'Force close' to override." if is_admin else ""),
            "error",
        )
        conn.close()
        return redirect(url_for("pos"))

    # If force-closing with open tabs, delete them so they don't appear next shift
    if open_tabs and force:
        for t in open_tabs:
            conn.execute("DELETE FROM ticket_items WHERE ticket_id = ?", (t["id"],))
            conn.execute("DELETE FROM tickets WHERE id = ?", (t["id"],))

    # Log mismatch even on force-close so it appears in alerts
    if mismatched and force:
        conn.execute(
            "INSERT INTO cash_discrepancies "
            "(shift_id, attempted_by, expected_cash, counted_cash, diff, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (shift["id"], session.get("username"), expected_cash, ending_cash, diff, db.now_iso()),
        )

    conn.execute(
        "UPDATE shifts SET closed_at = ?, closed_by = ?, ending_cash = ?, status = 'closed' WHERE id = ?",
        (db.now_iso(), session.get("username"), ending_cash, shift["id"]),
    )
    conn.commit()
    conn.close()

    if mismatched and force:
        flash(
            f"Shift force-closed by admin. Cash discrepancy of "
            f"{'+' if diff >= 0 else ''}${diff:.2f} has been logged in Alerts.",
            "error",
        )
    return redirect(url_for("shift_report", shift_id=shift["id"]))

@app.route("/shifts")
@login_required
def shifts_list():
    conn   = db.get_db()
    shifts = conn.execute("SELECT * FROM shifts ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("shifts.html", shifts=shifts)

@app.route("/shift/<int:shift_id>/report")
@login_required
def shift_report(shift_id):
    conn  = db.get_db()
    shift = conn.execute("SELECT * FROM shifts WHERE id = ?", (shift_id,)).fetchone()
    if not shift:
        conn.close()
        flash("Shift not found.", "error")
        return redirect(url_for("shifts_list"))

    orders        = conn.execute(
        "SELECT * FROM orders WHERE shift_id = ? AND voided = 0 ORDER BY id", (shift_id,)
    ).fetchall()
    voided_orders = conn.execute(
        "SELECT * FROM orders WHERE shift_id = ? AND voided = 1 ORDER BY id", (shift_id,)
    ).fetchall()

    order_ids = [o["id"] for o in orders]
    items = []
    if order_ids:
        q_marks = ",".join("?" * len(order_ids))
        items = conn.execute(
            f"SELECT * FROM order_items WHERE order_id IN ({q_marks})", order_ids
        ).fetchall()
    # Pull split rows for this shift's orders in one query
    splits_rows = []
    if order_ids:
        q_marks = ",".join("?" * len(order_ids))
        splits_rows = conn.execute(
            f"SELECT order_id, method, amount FROM order_splits WHERE order_id IN ({q_marks})",
            order_ids,
        ).fetchall()
    conn.close()

    # Build a map: order_id -> [(method, amount)]
    splits_by_order = {}
    for s in splits_rows:
        splits_by_order.setdefault(s["order_id"], []).append((s["method"], s["amount"]))

    total_sales   = sum(o["total"] for o in orders)
    total_tips    = sum(o["tip"] or 0 for o in orders)

    # Accurate per-method subtotals using order_splits where available,
    # falling back to the order's single payment_method for non-split orders.
    # We strip tip from card/cash so these figures represent drink sales only.
    by_payment_sales   = {}   # method -> drink sales (excl tip)
    by_payment_tips    = {}   # method -> tips attributed to that method
    cash_sales         = 0.0
    card_sales         = 0.0  # card + card_reader combined

    for o in orders:
        order_tip = o["tip"] or 0
        subtotal  = o["total"] - order_tip   # drink portion
        sp        = splits_by_order.get(o["id"])
        if sp:
            # Split order — attribute tip proportionally to each leg
            split_total = sum(amt for _, amt in sp)
            for method, amount in sp:
                tip_share = order_tip * (amount / split_total) if split_total else 0
                drink_share = amount - tip_share
                by_payment_sales[method] = by_payment_sales.get(method, 0) + drink_share
                by_payment_tips[method]  = by_payment_tips.get(method, 0)  + tip_share
                if method == "cash":
                    cash_sales += amount   # full amount (drink + tip share) goes in drawer
                elif method in ("card", "card_reader"):
                    card_sales += drink_share + tip_share
        else:
            method = o["payment_method"]
            by_payment_sales[method] = by_payment_sales.get(method, 0) + subtotal
            by_payment_tips[method]  = by_payment_tips.get(method, 0)  + order_tip
            if method == "cash":
                cash_sales += o["total"]
            elif method in ("card", "card_reader"):
                card_sales += o["total"]

    expected_cash = (shift["starting_cash"] or 0) + cash_sales

    product_breakdown = {}
    for it in items:
        key   = it["product_name"]
        entry = product_breakdown.setdefault(key, {"qty": 0, "total": 0.0})
        entry["qty"]   += it["quantity"]
        entry["total"] += it["line_total"]

    product_breakdown_sorted = sorted(
        product_breakdown.items(), key=lambda kv: kv[1]["total"], reverse=True
    )

    # Per-server breakdown: {server: {orders, sales, tips, sold: [(name, {qty, total})]}}
    by_server = {}
    for o in orders:
        srv = o["created_by"] or "Unknown"
        if srv not in by_server:
            by_server[srv] = {"orders": 0, "sales": 0.0, "tips": 0.0, "_items": {}}
        by_server[srv]["orders"] += 1
        by_server[srv]["sales"]  += o["total"]
        by_server[srv]["tips"]   += o["tip"] or 0

    # Map order_id → server for item attribution
    order_server = {o["id"]: (o["created_by"] or "Unknown") for o in orders}
    for it in items:
        srv   = order_server.get(it["order_id"], "Unknown")
        key   = it["product_name"]
        entry = by_server[srv]["_items"].setdefault(key, {"qty": 0, "total": 0.0})
        entry["qty"]   += it["quantity"]
        entry["total"] += it["line_total"]

    # Sort each server's items by total descending, store as list under "sold"
    for srv in by_server:
        by_server[srv]["sold"] = sorted(
            by_server[srv]["_items"].items(), key=lambda kv: kv[1]["total"], reverse=True
        )
        del by_server[srv]["_items"]

    return render_template(
        "shift_report.html",
        shift=shift,
        orders=orders,
        voided_orders=voided_orders,
        total_sales=total_sales,
        total_tips=total_tips,
        by_payment_sales=by_payment_sales,
        by_payment_tips=by_payment_tips,
        card_sales=card_sales,
        by_server=by_server,
        product_breakdown=product_breakdown_sorted,
        expected_cash=expected_cash,
        order_count=len(orders),
    )

# ----------------------------------------------------------------- history --

@app.route("/history")
@login_required
def history():
    date_filter    = request.args.get("date", "")
    server_filter  = request.args.get("server", "")
    payment_filter = request.args.get("payment", "")
    search_query   = request.args.get("q", "").strip()
    conn = db.get_db()

    if search_query:
        # Search across product names in order_items, plus order notes
        like = f"%{search_query}%"
        orders = conn.execute(
            """
            SELECT DISTINCT o.*
            FROM orders o
            LEFT JOIN order_items oi ON oi.order_id = o.id
            WHERE (oi.product_name LIKE ? OR o.note LIKE ?)
            ORDER BY o.id DESC LIMIT 200
            """,
            (like, like),
        ).fetchall()
    else:
        conditions = []
        params     = []
        if date_filter:
            conditions.append("created_at LIKE ?")
            params.append(f"{date_filter}%")
        if server_filter:
            conditions.append("created_by = ?")
            params.append(server_filter)
        if payment_filter:
            conditions.append("payment_method = ?")
            params.append(payment_filter)

        where  = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        orders = conn.execute(
            f"SELECT * FROM orders {where} ORDER BY id DESC LIMIT 200", params
        ).fetchall()

    # Lists for filter dropdowns
    servers  = [r["created_by"] for r in conn.execute(
        "SELECT DISTINCT created_by FROM orders WHERE created_by IS NOT NULL ORDER BY created_by"
    ).fetchall()]
    payments = [r["payment_method"] for r in conn.execute(
        "SELECT DISTINCT payment_method FROM orders ORDER BY payment_method"
    ).fetchall()]

    conn.close()
    return render_template(
        "history.html",
        orders=orders,
        date_filter=date_filter,
        server_filter=server_filter,
        payment_filter=payment_filter,
        search_query=search_query,
        servers=servers,
        payments=payments,
    )

@app.route("/history/<int:order_id>")
@login_required
def order_detail(order_id):
    conn  = db.get_db()
    order = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    items = conn.execute(
        "SELECT * FROM order_items WHERE order_id = ?", (order_id,)
    ).fetchall()
    refunds = conn.execute(
        "SELECT * FROM refunds WHERE order_id = ? ORDER BY id", (order_id,)
    ).fetchall()
    conn.close()
    if not order:
        flash("Order not found.", "error")
        return redirect(url_for("history"))

    parsed_items = []
    for it in items:
        mods = json.loads(it["modifiers_json"] or "[]")
        parsed_items.append({**dict(it), "modifiers": mods})

    total_refunded = sum(r["amount"] for r in refunds)
    return render_template("order_detail.html", order=order, items=parsed_items,
                           refunds=refunds, total_refunded=total_refunded)

@app.route("/history/<int:order_id>/void", methods=["POST"])
@admin_required
def void_order(order_id):
    conn  = db.get_db()
    order = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if not order:
        conn.close()
        flash("Order not found.", "error")
        return redirect(url_for("history"))
    if order["voided"]:
        conn.close()
        flash("This order is already voided.", "error")
        return redirect(url_for("order_detail", order_id=order_id))

    reason = request.form.get("reason", "").strip()
    conn.execute(
        "UPDATE orders SET voided = 1, voided_at = ?, voided_by = ?, void_reason = ? WHERE id = ?",
        (db.now_iso(), session.get("username"), reason, order_id),
    )
    db.log_audit(conn, session.get("username"), "void_order",
                 f"order#{order_id}", reason or "no reason given")
    conn.commit()
    conn.close()
    flash(f"Order #{order_id} voided.", "success")
    return redirect(url_for("order_detail", order_id=order_id))

# ------------------------------------------------------------------- admin --

@app.route("/admin/products")
@admin_required
def admin_products():
    conn = db.get_db()
    categories = conn.execute("SELECT * FROM categories ORDER BY name").fetchall()
    products   = conn.execute(
        "SELECT p.*, c.name as category_name FROM products p "
        "LEFT JOIN categories c ON p.category_id = c.id ORDER BY p.name"
    ).fetchall()
    modifiers  = conn.execute("SELECT * FROM modifiers ORDER BY id").fetchall()
    conn.close()

    mods_by_product = {}
    for m in modifiers:
        mods_by_product.setdefault(m["product_id"], []).append(m)

    return render_template(
        "products.html",
        categories=categories,
        products=products,
        mods_by_product=mods_by_product,
    )

@app.route("/admin/category/add", methods=["POST"])
@admin_required
def add_category():
    name = request.form.get("name", "").strip()
    if name:
        conn = db.get_db()
        conn.execute("INSERT OR IGNORE INTO categories (name) VALUES (?)", (name,))
        conn.commit()
        conn.close()
    return redirect(url_for("admin_products"))

@app.route("/admin/product/add", methods=["POST"])
@admin_required
def add_product():
    name        = request.form.get("name", "").strip()
    try:
        price = float(request.form.get("price") or 0)
    except ValueError:
        flash("Price must be a number.", "error")
        return redirect(url_for("admin_products"))
    category_id = request.form.get("category_id") or None
    if name:
        conn = db.get_db()
        conn.execute(
            "INSERT INTO products (name, category_id, price, active) VALUES (?, ?, ?, 1)",
            (name, category_id, price),
        )
        conn.commit()
        conn.close()
        flash(f"Product '{name}' added.", "success")
    return redirect(url_for("admin_products"))

@app.route("/admin/product/<int:product_id>/edit", methods=["POST"])
@admin_required
def edit_product(product_id):
    name        = request.form.get("name", "").strip()
    price       = request.form.get("price")
    category_id = request.form.get("category_id") or None
    if not name:
        flash("Product name cannot be empty.", "error")
        return redirect(url_for("admin_products"))
    try:
        price = float(price)
    except (TypeError, ValueError):
        flash("Price must be a number.", "error")
        return redirect(url_for("admin_products"))
    conn = db.get_db()
    conn.execute(
        "UPDATE products SET name = ?, price = ?, category_id = ? WHERE id = ?",
        (name, price, category_id, product_id),
    )
    conn.commit()
    conn.close()
    flash(f"'{name}' updated.", "success")
    return redirect(url_for("admin_products"))

@app.route("/admin/product/<int:product_id>/toggle", methods=["POST"])
@admin_required
def toggle_product(product_id):
    conn = db.get_db()
    p    = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if p:
        conn.execute(
            "UPDATE products SET active = ? WHERE id = ?", (0 if p["active"] else 1, product_id)
        )
        conn.commit()
    conn.close()
    return redirect(url_for("admin_products"))

@app.route("/admin/product/<int:product_id>/delete", methods=["POST"])
@admin_required
def delete_product(product_id):
    conn = db.get_db()
    conn.execute("DELETE FROM products WHERE id = ?", (product_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("admin_products"))

@app.route("/admin/product/<int:product_id>/modifier/add", methods=["POST"])
@admin_required
def add_modifier(product_id):
    name = request.form.get("name", "").strip()
    try:
        price_delta = float(request.form.get("price_delta") or 0)
    except ValueError:
        price_delta = 0.0
    if name:
        conn = db.get_db()
        conn.execute(
            "INSERT INTO modifiers (product_id, name, price_delta) VALUES (?, ?, ?)",
            (product_id, name, price_delta),
        )
        conn.commit()
        conn.close()
    return redirect(url_for("admin_products"))

@app.route("/admin/modifier/<int:modifier_id>/delete", methods=["POST"])
@admin_required
def delete_modifier(modifier_id):
    conn = db.get_db()
    conn.execute("DELETE FROM modifiers WHERE id = ?", (modifier_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("admin_products"))

@app.route("/alerts")
@admin_required
def alerts_page():
    conn = db.get_db()
    cash_alerts = conn.execute(
        "SELECT * FROM cash_discrepancies ORDER BY resolved ASC, id DESC"
    ).fetchall()
    conn.close()
    return render_template("alerts.html", cash_alerts=cash_alerts)

@app.route("/admin/alerts/<int:alert_id>/resolve", methods=["POST"])
@admin_required
def resolve_alert(alert_id):
    conn = db.get_db()
    conn.execute(
        "UPDATE cash_discrepancies SET resolved = 1, resolved_by = ?, resolved_at = ? WHERE id = ?",
        (session.get("username"), db.now_iso(), alert_id),
    )
    conn.commit()
    conn.close()
    flash("Alert marked as resolved.", "success")
    return redirect(url_for("alerts_page"))

@app.route("/admin/users")
@admin_required
def admin_users():
    conn  = db.get_db()
    users = conn.execute("SELECT id, username, role FROM users ORDER BY id").fetchall()
    conn.close()
    return render_template("users.html", users=users)

@app.route("/admin/users/add", methods=["POST"])
@admin_required
def add_user():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role     = request.form.get("role", "staff")
    if role not in ("admin", "staff"):
        role = "staff"
    if username and password:
        conn = db.get_db()
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), role),
            )
            conn.commit()
            flash(f"User '{username}' created.", "success")
        except Exception:
            flash("Username already exists.", "error")
        conn.close()
    return redirect(url_for("admin_users"))

@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id):
    if user_id == session.get("user_id"):
        flash("You cannot delete your own account.", "error")
        return redirect(url_for("admin_users"))
    conn = db.get_db()
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("admin_users"))

@app.route("/admin/users/<int:user_id>/reset-password", methods=["POST"])
@admin_required
def admin_reset_password(user_id):
    new_password = request.form.get("new_password", "").strip()
    if len(new_password) < 4:
        flash("Password must be at least 4 characters.", "error")
        return redirect(url_for("admin_users"))
    conn = db.get_db()
    user = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        flash("User not found.", "error")
        conn.close()
        return redirect(url_for("admin_users"))
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_password), user_id),
    )
    conn.commit()
    conn.close()
    flash(f"Password for '{user['username']}' has been reset.", "success")
    return redirect(url_for("admin_users"))

@app.route("/admin/users/<int:user_id>/change-role", methods=["POST"])
@admin_required
def change_user_role(user_id):
    if user_id == session.get("user_id"):
        flash("You cannot change your own role.", "error")
        return redirect(url_for("admin_users"))
    conn = db.get_db()
    user = conn.execute("SELECT username, role FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        flash("User not found.", "error")
        conn.close()
        return redirect(url_for("admin_users"))
    new_role = "admin" if user["role"] == "staff" else "staff"
    conn.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
    conn.commit()
    conn.close()
    flash(f"'{user['username']}' is now {new_role}.", "success")
    return redirect(url_for("admin_users"))

# ---- Card reader settings ----
_API_KEY_PLACEHOLDER = "••••••••"   # sentinel — never stored, never a real key

@app.route("/admin/card-reader", methods=["GET", "POST"])
@admin_required
def admin_card_reader():
    conn = db.get_db()
    if request.method == "POST":
        wants_enabled = bool(request.form.get("enabled"))
        # once acknowledged it stays acknowledged: the tick-box is only shown until then
        ack           = bool(request.form.get("experimental_ack")) or \
                        db.get_setting(conn, "card_reader_experimental_ack", "0") == "1"
        if wants_enabled and not ack:
            wants_enabled = False
            flash("Card reader NOT enabled: you must tick the experimental-feature acknowledgement.", "error")
        db.set_setting(conn, "card_reader_experimental_ack", "1" if ack else "0")
        db.set_setting(conn, "card_reader_enabled",   "1" if wants_enabled else "0")
        db.set_setting(conn, "card_reader_type",      request.form.get("reader_type", "stripe"))
        db.set_setting(conn, "card_reader_reader_id", request.form.get("reader_id", "").strip())
        db.set_setting(conn, "card_reader_square_env",
                       "sandbox" if request.form.get("square_env") == "sandbox" else "production")
        # Only overwrite the stored key if the user typed a real new one,
        # or explicitly cleared it
        submitted_key = request.form.get("api_key", "").strip()
        clear_key     = request.form.get("clear_api_key") == "1"
        _, env_name   = card_secret(conn, request.form.get("reader_type", "stripe"))
        if env_name:
            # Secret comes from the environment: ignore the typed value and wipe any copy on disk
            db.set_setting(conn, "card_reader_api_key", "")
            flash("Card reader settings saved. Using the key from the %s environment variable; "
                  "no key is stored in the database." % env_name, "success")
        else:
            if clear_key:
                db.set_setting(conn, "card_reader_api_key", "")
            elif submitted_key and submitted_key != _API_KEY_PLACEHOLDER:
                db.set_setting(conn, "card_reader_api_key", _encrypt_secret(submitted_key))
            flash("Card reader settings saved.", "success")
        conn.close()
        return redirect(url_for("admin_card_reader"))

    raw_key, key_env = card_secret(conn)
    settings = {
        "key_env":      key_env,
        "key_protection": card_key_protection(conn),
        "enabled":      db.get_setting(conn, "card_reader_enabled", "0"),
        "type":         db.get_setting(conn, "card_reader_type", "stripe"),
        # Never send the real key to the browser — send a placeholder if one is saved
        "api_key":      _API_KEY_PLACEHOLDER if (raw_key and not key_env) else "",
        "api_key_saved": bool(raw_key) and not key_env,
        "reader_id":    db.get_setting(conn, "card_reader_reader_id", ""),
        "square_env":   db.get_setting(conn, "card_reader_square_env", "production"),
        "ack":          db.get_setting(conn, "card_reader_experimental_ack", "0"),
    }
    conn.close()
    return render_template("card_reader.html", settings=settings)

# ---- Stripe Terminal API ----

def _get_stripe():
    """Return configured stripe module, or raise a clear error if unavailable."""
    if not STRIPE_AVAILABLE:
        raise RuntimeError("stripe package not installed — run: pip install stripe")
    conn = db.get_db()
    key, _ = card_secret(conn, "stripe")
    conn.close()
    if not key:
        raise RuntimeError("No Stripe API key — set STRIPE_SECRET_KEY or save one in Admin → Card Reader.")
    stripe_lib.api_key = key
    return stripe_lib

@app.route("/api/stripe/create-payment-intent", methods=["POST"])
@login_required
@card_reader_gate
@csrf.exempt
def stripe_create_payment_intent():
    """Create a PaymentIntent and send it to the Stripe Terminal reader."""
    if not STRIPE_AVAILABLE:
        return jsonify({"error": "stripe package not installed"}), 500
    data = request.get_json(force=True)
    amount = data.get("amount")          # dollars (float)
    if not amount or float(amount) <= 0:
        return jsonify({"error": "Invalid amount"}), 400

    try:
        s = _get_stripe()
        conn = db.get_db()
        reader_id = db.get_setting(conn, "card_reader_reader_id", "")
        conn.close()
        if not reader_id:
            return jsonify({"error": "No reader ID saved — go to Admin → Card Reader."}), 400

        amount_cents = int(round(float(amount) * 100))
        intent = s.PaymentIntent.create(
            amount=amount_cents,
            currency="usd",
            payment_method_types=["card_present"],
            capture_method="automatic",
        )
        try:
            reader_obj = s.terminal.Reader.retrieve(reader_id)
            reader_obj.process_payment_intent(payment_intent=intent.id)
        except Exception:
            try: s.PaymentIntent.cancel(intent.id)    # don't leave an orphan intent behind
            except Exception: pass
            raise
        conn = db.get_db()
        conn.execute(
            "INSERT OR IGNORE INTO card_charges (checkout_id, provider, amount_cents, status, created_at, created_by) "
            "VALUES (?, 'stripe', ?, 'PENDING', ?, ?)",
            (intent.id, amount_cents, db.now_iso(), session.get("username")),
        )
        conn.commit()
        conn.close()
        return jsonify({
            "payment_intent_id": intent.id,
            "client_secret":     intent.client_secret,
            "reader_status":     "processing",
            "test_mode":         str(getattr(s, "api_key", "") or "").startswith(("sk_test_", "rk_test_")),
        })
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/stripe/simulate-present", methods=["POST"])
@login_required
@card_reader_gate
@csrf.exempt
def stripe_simulate_present():
    """
    Simulated reader only — triggers the virtual card tap.
    Never call this in production; it will no-op on a real reader.
    """
    if not STRIPE_AVAILABLE:
        return jsonify({"error": "stripe package not installed"}), 500
    data = request.get_json(force=True) if request.content_length else {}
    card_number = data.get("card_number")   # optional — omit for a successful Visa

    try:
        s = _get_stripe()
        conn = db.get_db()
        reader_id = db.get_setting(conn, "card_reader_reader_id", "")
        conn.close()
        if not reader_id:
            return jsonify({"error": "No reader ID configured."}), 400

        reader_obj = s.terminal.Reader.retrieve(reader_id)
        kwargs = {}
        if card_number:
            kwargs["card"] = {"number": card_number}
        reader_obj.test_helpers.present_payment_method(**kwargs)
        return jsonify({"status": "ok", "reader": reader_id})
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/stripe/payment-status/<pi_id>", methods=["GET"])
@login_required
@card_reader_gate
def stripe_payment_status(pi_id):
    """Poll a PaymentIntent. status: PENDING | IN_PROGRESS | COMPLETED | CANCELED"""
    try:
        co = _fetch_stripe_charge(pi_id)
        _record_charge_status(pi_id, co)
        return jsonify({"status": co["status"], "payment_ids": co["payment_ids"],
                        "last_error": co.get("last_error")})
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 400

@app.route("/api/stripe/cancel-payment/<pi_id>", methods=["POST"])
@login_required
@card_reader_gate
def stripe_cancel_payment(pi_id):
    try:
        s = _get_stripe()
        conn = db.get_db()
        reader_id = db.get_setting(conn, "card_reader_reader_id", "")
        conn.close()
        try:
            if reader_id:
                s.terminal.Reader.cancel_action(reader_id)
        except Exception:
            pass
        try:
            s.PaymentIntent.cancel(pi_id)     # fails harmlessly if it already succeeded
        except Exception:
            pass
        co = _fetch_stripe_charge(pi_id)
        _record_charge_status(pi_id, co)
        return jsonify({"status": co["status"]})
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 400

@app.route("/api/stripe/reader-status", methods=["GET"])
@login_required
@card_reader_gate
def stripe_reader_status():
    """Check whether the configured reader is reachable and online."""
    if not STRIPE_AVAILABLE:
        return jsonify({"available": False, "error": "stripe package not installed"})
    try:
        s = _get_stripe()
        conn = db.get_db()
        reader_id = db.get_setting(conn, "card_reader_reader_id", "")
        conn.close()
        if not reader_id:
            return jsonify({"available": False, "error": "No reader ID configured."})
        reader_obj = s.terminal.Reader.retrieve(reader_id)
        return jsonify({
            "available": True,
            "status":    reader_obj.status,
            "label":     reader_obj.label or "",
        })
    except RuntimeError as e:
        return jsonify({"available": False, "error": str(e)})
    except Exception as e:
        return jsonify({"available": False, "error": str(e)})

# ---- Square Terminal API ----
# Uses plain HTTPS (urllib) so no extra dependency is needed.
# Docs: https://developer.squareup.com/docs/terminal-api/square-terminal-payments

_SQUARE_VERSION = "2024-12-18"

def _square_request(method, path, body=None):
    """Call the Square REST API with the saved token. Returns parsed JSON.
    Raises RuntimeError with a human-readable message on any failure."""
    conn  = db.get_db()
    token, _ = card_secret(conn, "square")
    env   = db.get_setting(conn, "card_reader_square_env", "production")
    conn.close()
    if not token:
        raise RuntimeError("No Square access token — set SQUARE_ACCESS_TOKEN or save one in Admin → Card Reader.")
    base = ("https://connect.squareupsandbox.com" if env == "sandbox"
            else "https://connect.squareup.com")
    req = urllib.request.Request(
        base + path,
        data=json.dumps(body).encode("utf-8") if body is not None else None,
        method=method,
        headers={
            "Authorization":  "Bearer " + token,
            "Square-Version": _SQUARE_VERSION,
            "Content-Type":   "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        try:
            errs = json.loads(e.read().decode("utf-8")).get("errors", [])
            msg = "; ".join(x.get("detail") or x.get("code", "") for x in errs)
        except Exception:
            msg = ""
        raise RuntimeError("Square error (%s): %s" % (e.code, msg or e.reason))
    except urllib.error.URLError as e:
        raise RuntimeError("Could not reach Square: %s" % e.reason)

def _record_charge_status(checkout_id, co):
    """Keep the local card_charges row in step with what Square reports."""
    if not co or not co.get("status"):
        return
    conn = db.get_db()
    conn.execute(
        "UPDATE card_charges SET status = ?, payment_ids = ? WHERE checkout_id = ?",
        (co["status"], ",".join(co.get("payment_ids") or []), checkout_id),
    )
    conn.commit()
    conn.close()

def _fetch_stripe_charge(pi_id):
    """Normalise a Stripe PaymentIntent to the same shape as a Square checkout."""
    s = _get_stripe()
    try:
        pi = s.PaymentIntent.retrieve(pi_id)
    except Exception as e:
        raise RuntimeError("Stripe error: %s" % e)
    status = {"succeeded": "COMPLETED", "canceled": "CANCELED", "processing": "IN_PROGRESS"}.get(pi.status, "PENDING")
    err = getattr(pi, "last_payment_error", None)
    return {"status": status, "payment_ids": [pi.id], "cancel_reason": None,
            "last_error": (getattr(err, "message", None) if err else None)}

def _fetch_charge(provider, charge_id):
    """Ask the payment provider what really happened. Raises RuntimeError if unreachable."""
    if provider == "stripe":
        return _fetch_stripe_charge(charge_id)
    return _square_request("GET", "/v2/terminals/checkouts/" + urllib.request.quote(charge_id, safe="")).get("checkout", {})

def _verify_card_checkout(conn, checkout_id, total):
    """Server-side proof that a card payment really happened before an order is saved.
    Returns (payment_ref, warning, error). Never trust the browser's word for it."""
    row = conn.execute("SELECT * FROM card_charges WHERE checkout_id = ?", (checkout_id,)).fetchone()
    if not row:
        return None, "", "Unknown card payment — it was not created by this POS."
    if row["order_id"]:
        return None, "", "That card payment is already attached to order #%s." % row["order_id"]
    status, pids = row["status"], row["payment_ids"]
    try:
        co = _fetch_charge(row["provider"], checkout_id)
        if co.get("status"):
            status, pids = co["status"], ",".join(co.get("payment_ids") or [])
            conn.execute("UPDATE card_charges SET status = ?, payment_ids = ? WHERE checkout_id = ?",
                         (status, pids, checkout_id))
    except RuntimeError:
        pass   # provider unreachable right now — fall back to the last status we polled
    if status != "COMPLETED":
        return None, "", "Card payment is not completed (status: %s)." % status
    warn = ""
    if abs(row["amount_cents"] - int(round(total * 100))) > 1:
        warn = "CARD AMOUNT MISMATCH: charged $%.2f, order total $%.2f" % (row["amount_cents"] / 100.0, total)
    return pids, warn, None

@app.route("/api/square/create-checkout", methods=["POST"])
@login_required
@card_reader_gate
def square_create_checkout():
    """Send a Terminal Checkout to the configured Square Terminal."""
    data = request.get_json(force=True)
    try:
        amount = float(data.get("amount") or 0)
    except (TypeError, ValueError):
        amount = 0
    if amount <= 0:
        return jsonify({"error": "Invalid amount"}), 400
    try:
        conn = db.get_db()
        device_id = db.get_setting(conn, "card_reader_reader_id", "")
        conn.close()
        if not device_id:
            return jsonify({"error": "No Square Device ID saved — go to Admin → Card Reader."}), 400
        res = _square_request("POST", "/v2/terminals/checkouts", {
            "idempotency_key": str(uuid.uuid4()),
            "checkout": {
                "amount_money": {"amount": int(round(amount * 100)), "currency": "USD"},
                "device_options": {"device_id": device_id, "skip_receipt_screen": False},
                "reference_id": "barpos-" + datetime.now().strftime("%Y%m%d%H%M%S"),
            },
        })
        co = res.get("checkout", {})
        if co.get("id"):
            conn = db.get_db()
            conn.execute(
                "INSERT OR IGNORE INTO card_charges (checkout_id, provider, amount_cents, status, created_at, created_by) "
                "VALUES (?, 'square', ?, ?, ?, ?)",
                (co["id"], int(round(amount * 100)), co.get("status") or "PENDING",
                 db.now_iso(), session.get("username")),
            )
            conn.commit()
            conn.close()
        return jsonify({"checkout_id": co.get("id"), "status": co.get("status")})
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 400

@app.route("/api/square/checkout-status/<checkout_id>", methods=["GET"])
@login_required
@card_reader_gate
def square_checkout_status(checkout_id):
    """Poll a checkout. status: PENDING | IN_PROGRESS | CANCEL_REQUESTED | CANCELED | COMPLETED"""
    try:
        res = _square_request("GET", "/v2/terminals/checkouts/" + urllib.request.quote(checkout_id, safe=""))
        co = res.get("checkout", {})
        _record_charge_status(checkout_id, co)
        return jsonify({
            "status":        co.get("status"),
            "cancel_reason": co.get("cancel_reason"),
            "payment_ids":   co.get("payment_ids", []),
        })
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 400

@app.route("/api/square/cancel-checkout/<checkout_id>", methods=["POST"])
@login_required
@card_reader_gate
def square_cancel_checkout(checkout_id):
    try:
        res = _square_request("POST", "/v2/terminals/checkouts/" + urllib.request.quote(checkout_id, safe="") + "/cancel")
        _record_charge_status(checkout_id, res.get("checkout", {}))
        return jsonify({"status": res.get("checkout", {}).get("status")})
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 400

@app.route("/api/square/reader-status", methods=["GET"])
@login_required
@card_reader_gate
def square_reader_status():
    """Validates the token (lists locations). Square has no cheap per-device ping,
    so 'online' here means: credentials work and a Device ID is saved."""
    try:
        conn = db.get_db()
        device_id = db.get_setting(conn, "card_reader_reader_id", "")
        conn.close()
        if not device_id:
            return jsonify({"available": False, "error": "No Device ID configured."})
        res = _square_request("GET", "/v2/locations")
        locs = res.get("locations", [])
        return jsonify({"available": True, "status": "online",
                        "label": locs[0].get("name", "") if locs else ""})
    except RuntimeError as e:
        return jsonify({"available": False, "error": str(e)})

# ---- Card charges (recovery: card charged but no order saved) ----

@app.route("/admin/card-charges")
@admin_required
def admin_card_charges():
    conn = db.get_db()
    rows = conn.execute(
        "SELECT * FROM card_charges ORDER BY created_at DESC LIMIT 200"
    ).fetchall()
    conn.close()
    unmatched = [r for r in rows if r["status"] == "COMPLETED" and not r["order_id"]]
    unknown   = [r for r in rows if r["status"] in ("PENDING", "IN_PROGRESS", "CANCEL_REQUESTED") and not r["order_id"]]
    return render_template("card_charges.html", rows=rows, unmatched=unmatched, unknown=unknown)

@app.route("/admin/card-charges/refresh/<checkout_id>", methods=["POST"])
@admin_required
def admin_card_charge_refresh(checkout_id):
    """Ask Square what really happened to a checkout we never saw finish."""
    conn = db.get_db()
    row = conn.execute("SELECT provider FROM card_charges WHERE checkout_id = ?", (checkout_id,)).fetchone()
    conn.close()
    try:
        co = _fetch_charge(row["provider"] if row else "square", checkout_id)
        _record_charge_status(checkout_id, co)
        flash("%s reports: %s" % ((row["provider"] if row else "square").title(), co.get("status", "unknown")), "success")
    except RuntimeError as e:
        flash(str(e), "error")
    return redirect(url_for("admin_card_charges"))

# ---- Saved card names (names on file) ----

@app.route("/api/card-names", methods=["GET"])
@csrf.exempt
@login_required
def api_card_names():
    """Return list of saved card holder names."""
    conn  = db.get_db()
    names_json = db.get_setting(conn, "saved_card_names", "[]")
    conn.close()
    try:
        names = json.loads(names_json)
    except Exception:
        names = []
    return jsonify(names)

@app.route("/api/card-names", methods=["POST"])
@csrf.exempt
@login_required
def api_card_names_save():
    """Save (or delete) a card holder name."""
    data   = request.get_json(force=True)
    action = data.get("action", "add")   # "add" | "remove"
    name   = (data.get("name") or "").strip()[:60]
    if not name:
        return jsonify({"error": "Name required."}), 400

    conn       = db.get_db()
    names_json = db.get_setting(conn, "saved_card_names", "[]")
    try:
        names = json.loads(names_json)
    except Exception:
        names = []

    if action == "remove":
        names = [n for n in names if n != name]
    else:
        if name not in names:
            names.append(name)
        names.sort()

    db.set_setting(conn, "saved_card_names", json.dumps(names))
    conn.close()
    return jsonify({"success": True, "names": names})

# ---- Receipt printing ----

@app.route("/api/print-receipt/<int:order_id>", methods=["POST"])
@csrf.exempt
@login_required
def print_receipt(order_id):
    """
    Print a receipt to a configured ESC/POS thermal printer.
    Printer connection is read from settings:
      receipt_printer_type  : 'network' | 'usb' | 'file' (default 'file' = OS default)
      receipt_printer_host  : IP address (network mode)
      receipt_printer_port  : port, default 9100 (network mode)
      receipt_printer_vendor: USB vendor id hex e.g. '04b8' (usb mode)
      receipt_printer_product: USB product id hex e.g. '0202' (usb mode)
    """
    conn  = db.get_db()
    order = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    items = conn.execute(
        "SELECT * FROM order_items WHERE order_id = ?", (order_id,)
    ).fetchall()
    printer_type = db.get_setting(conn, "receipt_printer_type", "file")
    printer_host = db.get_setting(conn, "receipt_printer_host", "")
    printer_port = int(db.get_setting(conn, "receipt_printer_port", "9100") or 9100)
    printer_vendor  = db.get_setting(conn, "receipt_printer_vendor", "")
    printer_product = db.get_setting(conn, "receipt_printer_product", "")
    conn.close()

    if not order:
        return jsonify({"error": "Order not found."}), 404

    if not ESCPOS_AVAILABLE:
        if _escpos_error == "not_installed":
            msg = "python-escpos is not installed. Run: pip install python-escpos  then restart."
        elif _escpos_error.startswith("missing_data"):
            msg = ("python-escpos is installed but its capabilities.json data file is missing "
                   "from the bundle. Re-run build_exe.bat to rebuild with the data file included.")
        else:
            msg = f"python-escpos failed to load ({_escpos_error}). Reinstall and restart."
        return jsonify({"error": msg}), 500

    try:
        if printer_type == "network":
            if not printer_host:
                return jsonify({"error": "No printer IP configured. Go to Admin → Receipt Printer."}), 400
            p = escpos_printer.Network(printer_host, port=printer_port)
        elif printer_type == "usb":
            if not printer_vendor or not printer_product:
                return jsonify({"error": "USB vendor/product IDs not configured. Go to Admin → Receipt Printer."}), 400
            p = escpos_printer.Usb(int(printer_vendor, 16), int(printer_product, 16))
        else:
            # 'file' mode — prints to OS default printer via lp/print
            p = escpos_printer.File("/dev/usb/lp0")

        # --- Format receipt ---
        conn2 = db.get_db()
        bar_name    = db.get_setting(conn2, "receipt_bar_name", "THE BAR")
        bar_address = db.get_setting(conn2, "receipt_address", "")
        bar_phone   = db.get_setting(conn2, "receipt_phone", "")
        bar_footer  = db.get_setting(conn2, "receipt_footer", "Thank you!")
        show_tax    = db.get_setting(conn2, "receipt_show_tax", "1") == "1"
        conn2.close()
        p.set(align="center", bold=True, double_height=True, double_width=True)
        p.text(bar_name + "\n")
        p.set(align="center", bold=False, double_height=False, double_width=False)
        if bar_address:
            p.text(bar_address + "\n")
        if bar_phone:
            p.text(bar_phone + "\n")
        p.text("-" * 32 + "\n")
        p.set(align="left")
        p.text(f"Order #{order['id']}\n")
        p.text(f"{order['created_at']}\n")
        p.text(f"Server: {order['created_by'] or 'unknown'}\n")
        p.text("-" * 32 + "\n")

        for it in items:
            name  = it["product_name"]
            qty   = it["quantity"]
            total = it["line_total"]
            line  = f"{qty}x {name}"
            price = f"${total:.2f}"
            pad   = 32 - len(line) - len(price)
            p.text(line + (" " * max(1, pad)) + price + "\n")
            mods = json.loads(it["modifiers_json"] or "[]")
            for m in mods:
                p.text(f"   + {m['name']}\n")

        p.text("-" * 32 + "\n")
        subtotal = order["total"] - (order["tip"] or 0) + (order["discount"] or 0)
        if order.get("discount"):
            p.text(f"{'Subtotal':20}${subtotal:.2f}\n")
            p.text(f"{'Discount':20}-${order['discount']:.2f}\n")
        if order.get("tip"):
            p.text(f"{'Tip':20}${order['tip']:.2f}\n")
        p.set(bold=True)
        p.text(f"{'TOTAL':20}${order['total']:.2f}\n")
        p.set(bold=False)
        p.text(f"Payment: {order['payment_method']}\n")
        if order.get("note"):
            p.text(f"Note: {order['note']}\n")
        if show_tax and order.get("tax"):
            p.text(f"{'Tax':20}${order['tax']:.2f}\n")
        p.text("\n")
        p.set(align="center")
        p.text((bar_footer or "Thank you!") + "\n\n\n")
        p.cut()
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/admin/receipt-printer", methods=["GET", "POST"])
@admin_required
def admin_receipt_printer():
    conn = db.get_db()
    if request.method == "POST":
        db.set_setting(conn, "receipt_printer_type",    request.form.get("printer_type", "file"))
        db.set_setting(conn, "receipt_printer_host",    request.form.get("printer_host", "").strip())
        db.set_setting(conn, "receipt_printer_port",    request.form.get("printer_port", "9100").strip())
        db.set_setting(conn, "receipt_printer_vendor",  request.form.get("printer_vendor", "").strip())
        db.set_setting(conn, "receipt_printer_product", request.form.get("printer_product", "").strip())
        flash("Receipt printer settings saved.", "success")
        conn.close()
        return redirect(url_for("admin_receipt_printer"))
    settings = {
        "type":    db.get_setting(conn, "receipt_printer_type", "file"),
        "host":    db.get_setting(conn, "receipt_printer_host", ""),
        "port":    db.get_setting(conn, "receipt_printer_port", "9100"),
        "vendor":  db.get_setting(conn, "receipt_printer_vendor", ""),
        "product": db.get_setting(conn, "receipt_printer_product", ""),
        "escpos_available": ESCPOS_AVAILABLE,
    }
    conn.close()
    return render_template("receipt_printer.html", settings=settings)

# ================================================================ ANALYTICS DASHBOARD ==

@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():
    conn  = db.get_db()
    today = datetime.now().strftime("%Y-%m-%d")

    # ---- Today's headline numbers ----
    today_orders = conn.execute(
        "SELECT * FROM orders WHERE created_at LIKE ? AND voided = 0",
        (today + "%",)
    ).fetchall()

    today_sales   = sum(o["total"] for o in today_orders)
    today_count   = len(today_orders)
    today_avg     = (today_sales / today_count) if today_count else 0

    today_cash = 0.0
    today_card = 0.0
    for o in today_orders:
        splits = conn.execute(
            "SELECT method, amount FROM order_splits WHERE order_id = ?", (o["id"],)
        ).fetchall()
        if splits:
            today_cash += sum(s["amount"] for s in splits if s["method"] == "cash")
            today_card += sum(s["amount"] for s in splits if s["method"] in ("card", "card_reader"))
        elif o["payment_method"] == "cash":
            today_cash += o["total"]
        elif o["payment_method"] in ("card", "card_reader"):
            today_card += o["total"]

    # ---- Top 5 drinks today ----
    top_drinks_today = conn.execute(
        """
        SELECT oi.product_name, SUM(oi.quantity) as qty, SUM(oi.line_total) as revenue
        FROM order_items oi
        JOIN orders o ON o.id = oi.order_id
        WHERE o.created_at LIKE ? AND o.voided = 0
        GROUP BY oi.product_name
        ORDER BY qty DESC
        LIMIT 5
        """,
        (today + "%",)
    ).fetchall()

    # ---- Top 5 drinks all-time ----
    top_drinks_alltime = conn.execute(
        """
        SELECT oi.product_name, SUM(oi.quantity) as qty, SUM(oi.line_total) as revenue
        FROM order_items oi
        JOIN orders o ON o.id = oi.order_id
        WHERE o.voided = 0
        GROUP BY oi.product_name
        ORDER BY qty DESC
        LIMIT 5
        """
    ).fetchall()

    # ---- Hourly sales today (for mini chart) ----
    hourly_rows = conn.execute(
        """
        SELECT strftime('%H', created_at) as hour, SUM(total) as sales
        FROM orders
        WHERE created_at LIKE ? AND voided = 0
        GROUP BY hour
        ORDER BY hour
        """,
        (today + "%",)
    ).fetchall()
    hourly = {int(r["hour"]): r["sales"] for r in hourly_rows}
    # Fill all hours 0-23
    hourly_data = [{"hour": h, "sales": hourly.get(h, 0)} for h in range(24)]

    # ---- 7-day trend ----
    trend_rows = conn.execute(
        """
        SELECT strftime('%Y-%m-%d', created_at) as day, SUM(total) as sales, COUNT(*) as cnt
        FROM orders
        WHERE voided = 0
          AND created_at >= date('now', '-6 days')
        GROUP BY day
        ORDER BY day
        """
    ).fetchall()
    trend = [{"day": r["day"], "sales": r["sales"], "cnt": r["cnt"]} for r in trend_rows]

    # ---- Recent activity ----
    recent_orders = conn.execute(
        "SELECT * FROM orders WHERE voided = 0 ORDER BY id DESC LIMIT 8"
    ).fetchall()

    conn.close()
    return render_template(
        "dashboard.html",
        today_sales=today_sales,
        today_count=today_count,
        today_avg=today_avg,
        today_cash=today_cash,
        today_card=today_card,
        top_drinks_today=top_drinks_today,
        top_drinks_alltime=top_drinks_alltime,
        hourly_data=json.dumps(hourly_data),
        trend=json.dumps(trend),
        recent_orders=recent_orders,
    )

# ================================================================ REFUNDS ==

@app.route("/history/<int:order_id>/refund", methods=["POST"])
@admin_required
def refund_order(order_id):
    conn  = db.get_db()
    order = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if not order:
        conn.close()
        flash("Order not found.", "error")
        return redirect(url_for("history"))
    if order["voided"]:
        conn.close()
        flash("Cannot refund a voided order.", "error")
        return redirect(url_for("order_detail", order_id=order_id))

    # Check total already refunded
    already = conn.execute(
        "SELECT COALESCE(SUM(amount),0) as total FROM refunds WHERE order_id = ?",
        (order_id,)
    ).fetchone()["total"]

    max_refundable = round(order["total"] - already, 2)
    if max_refundable <= 0:
        conn.close()
        flash("This order has already been fully refunded.", "error")
        return redirect(url_for("order_detail", order_id=order_id))

    try:
        amount = round(float(request.form.get("amount") or 0), 2)
    except (TypeError, ValueError):
        conn.close()
        flash("Invalid refund amount.", "error")
        return redirect(url_for("order_detail", order_id=order_id))

    if amount <= 0 or amount > max_refundable:
        conn.close()
        flash(f"Refund amount must be between $0.01 and ${max_refundable:.2f}.", "error")
        return redirect(url_for("order_detail", order_id=order_id))

    reason = request.form.get("reason", "").strip()
    method = request.form.get("method", "original")

    conn.execute(
        "INSERT INTO refunds (order_id, amount, reason, method, refunded_by, refunded_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (order_id, amount, reason, method, session.get("username"), db.now_iso()),
    )
    db.log_audit(conn, session.get("username"), "refund",
                 f"order#{order_id}", f"${amount:.2f} via {method} — {reason}")
    conn.commit()
    conn.close()
    flash(f"Refund of ${amount:.2f} recorded for Order #{order_id}.", "success")
    return redirect(url_for("order_detail", order_id=order_id))

# ================================================================ TAX SETTINGS ==

@app.route("/admin/tax", methods=["GET", "POST"])
@admin_required
def admin_tax():
    conn = db.get_db()
    if request.method == "POST":
        try:
            rate = float(request.form.get("tax_rate") or 0)
            rate = max(0.0, min(rate, 100.0))
        except (TypeError, ValueError):
            flash("Tax rate must be a number between 0 and 100.", "error")
            conn.close()
            return redirect(url_for("admin_tax"))
        db.set_setting(conn, "tax_rate", str(round(rate, 4)))
        db.log_audit(conn, session.get("username"), "tax_rate_change", detail=f"{rate}%")
        flash(f"Tax rate set to {rate:.2f}%.", "success")
        conn.close()
        return redirect(url_for("admin_tax"))

    tax_rate = float(db.get_setting(conn, "tax_rate", "0") or "0")
    conn.close()
    return render_template("tax_settings.html", tax_rate=tax_rate)

# ================================================================ RECEIPT SETTINGS ==

@app.route("/admin/receipt-settings", methods=["GET", "POST"])
@admin_required
def admin_receipt_settings():
    conn = db.get_db()
    if request.method == "POST":
        db.set_setting(conn, "receipt_bar_name",    request.form.get("bar_name", "THE BAR").strip()[:40])
        db.set_setting(conn, "receipt_address",     request.form.get("address", "").strip()[:80])
        db.set_setting(conn, "receipt_phone",       request.form.get("phone", "").strip()[:30])
        db.set_setting(conn, "receipt_footer",      request.form.get("footer", "").strip()[:120])
        db.set_setting(conn, "receipt_show_tax",    "1" if request.form.get("show_tax") else "0")
        flash("Receipt settings saved.", "success")
        conn.close()
        return redirect(url_for("admin_receipt_settings"))

    settings = {
        "bar_name": db.get_setting(conn, "receipt_bar_name", "THE BAR"),
        "address":  db.get_setting(conn, "receipt_address", ""),
        "phone":    db.get_setting(conn, "receipt_phone", ""),
        "footer":   db.get_setting(conn, "receipt_footer", "Thank you!"),
        "show_tax": db.get_setting(conn, "receipt_show_tax", "1") == "1",
    }
    conn.close()
    return render_template("receipt_settings.html", settings=settings)

# ================================================================ AUDIT LOG ==

@app.route("/admin/audit-log")
@admin_required
def admin_audit_log():
    conn = db.get_db()
    rows = conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT 300"
    ).fetchall()
    conn.close()
    return render_template("audit_log.html", rows=rows)

# ================================================================ TICKET COLOR ==

@app.route("/api/ticket/<int:ticket_id>/color", methods=["POST"])
@csrf.exempt
@login_required
def api_ticket_color(ticket_id):
    conn   = db.get_db()
    ticket = conn.execute("SELECT id FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    if not ticket:
        conn.close()
        return jsonify({"error": "Ticket not found."}), 404
    data  = request.get_json(force=True)
    color = (data.get("color") or "").strip()
    # Allowed palette only
    allowed = {"", "red", "blue", "green", "purple", "orange", "pink"}
    if color not in allowed:
        color = ""
    conn.execute("UPDATE tickets SET color = ? WHERE id = ?", (color or None, ticket_id))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "color": color})


if __name__ == "__main__":
    import socket
    import threading
    import time
    import webbrowser

    port = int(os.environ.get("PORT", 5000))

    def local_ip():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        except Exception:
            return "127.0.0.1"
        finally:
            s.close()

    def open_browser():
        time.sleep(1.5)
        webbrowser.open(f"http://127.0.0.1:{port}")

    try:
        from waitress import serve
    except ImportError:
        # fallback: waitress not installed, use Flask dev server
        print("WARNING: waitress not installed — using Flask dev server.")
        print("Run:  pip install waitress")
        app.run(host="0.0.0.0", port=port, debug=False)
        input("Press Enter to close...")
    else:
        threading.Thread(target=open_browser, daemon=True).start()
        print("=" * 60)
        print("  Bar POS is running.")
        print(f"  This computer:      http://127.0.0.1:{port}")
        print(f"  Other WiFi devices: http://{local_ip()}:{port}")
        print("  Keep this window open while the register is in use.")
        print("  Close this window (or press Ctrl+C) to stop.")
        print("=" * 60)
        try:
            serve(app, host="0.0.0.0", port=port)
        except OSError as e:
            if "10048" in str(e) or "address already in use" in str(e).lower():
                print(f"\nERROR: Port {port} is already in use.")
                print("The app may already be running — check your taskbar.")
                print(f"To use a different port:  set PORT=8080  then run again.")
            else:
                print(f"\nERROR: {e}")
            input("\nPress Enter to close...")
        except Exception as e:
            print(f"\nUnexpected error: {e}")
            input("\nPress Enter to close...")
