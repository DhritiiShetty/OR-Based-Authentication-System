"""

QR Code Authentication System (Flask + MySQL)

============================================



## Setup



1) Create & activate a virtual environment (recommended)

   - Windows PowerShell:

     python -m venv .venv

     .\\.venv\\Scripts\\Activate.ps1



2) Install dependencies

   pip install -r requirements.txt



3) Start MySQL and create the database/tables

   - Make sure MySQL server is running on localhost:3306

   - Open MySQL client and run:

     SOURCE database.sql;



4) Configure secrets (do not commit real passwords to Git)

   - Copy `.env.example` to `.env` and fill in `MYSQL_PASSWORD` (and optionally `FLASK_SECRET_KEY`).

   - Or set environment variables in PowerShell before `python app.py`.



5) Run the Flask app

   python app.py



Then open:

  http://127.0.0.1:5000



Flow:

  Register → Login → Generate QR → Scan QR → Dashboard → Logout

  Optional: /scan for mobile camera scanner

Phone scanning: QR codes must use your PC's LAN address (e.g. http://192.168.1.10:5000), not
127.0.0.1 — on a phone, 127.0.0.1 means the phone itself. Set optional "Phone / QR base URL"
on the login form, or set environment variable QR_BASE_URL. Run the app with host 0.0.0.0
so other devices on Wi‑Fi can connect.

"""



from __future__ import annotations



import os

import uuid

try:

    from dotenv import load_dotenv

    load_dotenv()

except ImportError:

    pass


from datetime import datetime, timedelta, timezone

from urllib.parse import urlparse

import pymysql

import qrcode

from cryptography.fernet import Fernet, InvalidToken

from flask import (

    Flask,

    flash,

    redirect,

    render_template,

    request,

    session,

    url_for,

)

from werkzeug.security import check_password_hash, generate_password_hash





APP_DIR = os.path.dirname(os.path.abspath(__file__))

STATIC_DIR = os.path.join(APP_DIR, "static")





DB_CONFIG = {

    "host": os.environ.get("MYSQL_HOST", "localhost"),

    "user": os.environ.get("MYSQL_USER", "root"),

    "password": os.environ.get("MYSQL_PASSWORD", ""),

    "database": os.environ.get("MYSQL_DATABASE", "qr_auth"),

    "cursorclass": pymysql.cursors.DictCursor,

    "autocommit": True,

}





def get_db():

    return pymysql.connect(**DB_CONFIG)





def get_fernet() -> Fernet:

    """

    Uses env var FERNET_KEY if present; otherwise generates a runtime-only key.

    For stable keys across restarts, set:

      - Windows PowerShell: $env:FERNET_KEY = "<paste key>"

      - (Generate once in Python): from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())

    """

    key = os.environ.get("FERNET_KEY", "").strip()

    if not key:

        key = Fernet.generate_key().decode()

        print("WARNING: FERNET_KEY not set. Using a runtime-only key for this session.")

    return Fernet(key.encode())





FERNET = get_fernet()





def utcnow() -> datetime:

    return datetime.now(timezone.utc)





def ensure_static_dir():

    if not os.path.isdir(STATIC_DIR):

        os.makedirs(STATIC_DIR, exist_ok=True)





def _normalize_public_base(url: str) -> str:

    u = url.strip().rstrip("/")

    if not u.startswith(("http://", "https://")):

        raise ValueError("URL must start with http:// or https://")

    parsed = urlparse(u)

    if parsed.scheme not in ("http", "https"):

        raise ValueError("Invalid URL scheme")

    return u





def get_public_base_url() -> str:

    """Base URL phones/other devices use to reach this app (no trailing slash)."""

    if request.method == "POST":

        raw = (request.form.get("qr_base_url") or "").strip()

        if raw:

            return _normalize_public_base(raw)

    env = os.environ.get("QR_BASE_URL", "").strip()

    if env:

        return _normalize_public_base(env)

    return request.host_url.rstrip("/")





def build_verify_url(token: str) -> str:

    """Full verify link embedded in QR (must be reachable from the scanner device)."""

    path = url_for("verify_qr", token=token)

    base = get_public_base_url()

    return base + path





def current_user():

    uid = session.get("user_id")

    if not uid:

        return None

    return {

        "user_id": uid,

        "username": session.get("username"),

        "email": session.get("email"),

    }





app = Flask(__name__)

app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-change-me")





@app.route("/", methods=["GET"])

def index():

    return redirect(url_for("login"))





@app.route("/login", methods=["GET"])

def login():

    if request.args.get("expired") == "1":

        flash("QR expired.", "error")

    return render_template("login.html", logged_in=current_user())





@app.route("/register", methods=["GET", "POST"])

def register():

    if request.method == "GET":

        return render_template("register.html")



    username = (request.form.get("username") or "").strip()

    email = (request.form.get("email") or "").strip().lower()

    password = request.form.get("password") or ""



    if not username or not email or not password:

        flash("Registration error: all fields are required.", "error")

        return redirect(url_for("register"))



    pw_hash = generate_password_hash(password)



    try:

        with get_db() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    "INSERT INTO users (username, email, password) VALUES (%s, %s, %s)",

                    (username, email, pw_hash),

                )

        flash("Registration successful. Please login to generate your QR code.", "success")

        return redirect(url_for("login"))

    except pymysql.err.IntegrityError:

        flash("Registration error: username or email already exists.", "error")

        return redirect(url_for("register"))

    except Exception as e:

        flash(f"Registration error: {e}", "error")

        return redirect(url_for("register"))





@app.route("/generate_qr", methods=["POST"])

def generate_qr():

    # Allow "new QR" from dashboard: clear session so this device can start a fresh login flow.

    session.clear()



    identifier = (request.form.get("identifier") or "").strip()

    password = request.form.get("password") or ""



    if not identifier:

        flash("Login error: please enter your username or email.", "error")

        return redirect(url_for("login"))



    try:

        with get_db() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    "SELECT id, username, email, password FROM users WHERE username=%s OR email=%s LIMIT 1",

                    (identifier, identifier.lower()),

                )

                user = cur.fetchone()



        if not user:

            flash("Login error: user not found. Please register first.", "error")

            return redirect(url_for("login"))



        if password:

            if not check_password_hash(user["password"], password):

                flash("Login error: invalid password.", "error")

                return redirect(url_for("login"))



        expires_at = utcnow() + timedelta(seconds=30)

        nonce = uuid.uuid4().hex

        payload = f'{user["id"]}|{nonce}|{int(expires_at.timestamp())}'

        encrypted_token = FERNET.encrypt(payload.encode()).decode()



        with get_db() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    "UPDATE users SET qr_token=%s, token_expiry=%s WHERE id=%s",

                    (encrypted_token, expires_at.astimezone(timezone.utc).replace(tzinfo=None), user["id"]),

                )



        try:

            verify_url = build_verify_url(encrypted_token)

        except ValueError as e:

            flash(f"Invalid QR base URL: {e}", "error")

            return redirect(url_for("login"))



        ensure_static_dir()

        qr_path = os.path.join(STATIC_DIR, "qr.png")

        img = qrcode.make(verify_url)

        img.save(qr_path)



        return render_template(

            "qr.html",

            username=user["username"],

            qr_image="qr.png",

            verify_url=verify_url,

            expires_in=30,

        )

    except Exception as e:

        flash(f"Could not generate QR code: {e}", "error")

        return redirect(url_for("login"))





@app.route("/verify_qr", methods=["GET", "POST"])

def verify_qr():

    token = ""

    if request.method == "POST":

        token = (request.form.get("token") or "").strip()

        if not token:

            body = request.get_json(silent=True) or {}

            token = (body.get("token") or "").strip()

    else:

        token = (request.args.get("token") or "").strip()



    if not token:

        flash("Invalid QR.", "error")

        return redirect(url_for("login"))



    try:

        decrypted = FERNET.decrypt(token.encode(), ttl=90).decode()

        parts = decrypted.split("|")

        if len(parts) != 3:

            raise ValueError("Invalid token format.")

        user_id_str, _nonce, exp_ts_str = parts

        user_id = int(user_id_str)

        exp_ts = int(exp_ts_str)

    except InvalidToken:

        flash("Invalid QR.", "error")

        return redirect(url_for("login"))

    except Exception:

        flash("Invalid QR.", "error")

        return redirect(url_for("login"))



    try:

        now_ts = int(utcnow().timestamp())

        if now_ts > exp_ts:

            flash("QR expired.", "error")

            return redirect(url_for("login"))



        with get_db() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    "SELECT id, username, email, qr_token, token_expiry FROM users WHERE id=%s LIMIT 1",

                    (user_id,),

                )

                user = cur.fetchone()



        if not user:

            flash("Login error: user not found.", "error")

            return redirect(url_for("login"))



        if not user.get("qr_token") or user["qr_token"] != token:

            flash("QR already used or expired.", "error")

            return redirect(url_for("login"))



        if not user.get("token_expiry"):

            flash("QR already used or expired.", "error")

            return redirect(url_for("login"))



        expiry_db = user["token_expiry"].replace(tzinfo=timezone.utc)

        if utcnow() > expiry_db:

            flash("QR expired.", "error")

            return redirect(url_for("login"))



        session["user_id"] = user["id"]

        session["username"] = user["username"]

        session["email"] = user["email"]



        with get_db() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    "UPDATE users SET qr_token=NULL, token_expiry=NULL WHERE id=%s",

                    (user["id"],),

                )

                cur.execute(

                    "INSERT INTO login_logs (username) VALUES (%s)",

                    (user["username"],),

                )



        flash("Login successful.", "success")

        return redirect(url_for("dashboard"))

    except Exception as e:

        flash(f"Could not verify QR token: {e}", "error")

        return redirect(url_for("login"))





@app.route("/dashboard", methods=["GET"])

def dashboard():

    user = current_user()

    if not user:

        flash("Please login first.", "error")

        return redirect(url_for("login"))



    username = user["username"]

    email = user.get("email")

    last_login = None

    history = []



    try:

        with get_db() as conn:

            with conn.cursor() as cur:

                if not email:

                    cur.execute("SELECT email FROM users WHERE id=%s LIMIT 1", (user["user_id"],))

                    row = cur.fetchone()

                    if row:

                        email = row["email"]

                        session["email"] = email



                cur.execute(

                    "SELECT MAX(login_time) AS last_login FROM login_logs WHERE username=%s",

                    (username,),

                )

                lr = cur.fetchone()

                if lr and lr.get("last_login"):

                    last_login = lr["last_login"]



                cur.execute(

                    "SELECT id, username, login_time FROM login_logs WHERE username=%s ORDER BY login_time DESC",

                    (username,),

                )

                history = cur.fetchall() or []

    except Exception as e:

        flash(f"Could not load dashboard: {e}", "error")



    return render_template(

        "dashboard.html",

        username=username,

        email=email or "—",

        last_login=last_login,

        history=history,

    )





@app.route("/scan", methods=["GET"])

def scan():

    # Same host as current page so /scan on phone uses phone-reachable URL

    verify_path = url_for("verify_qr")

    verify_base = get_public_base_url() + verify_path

    return render_template(

        "scan.html",

        verify_base=verify_base,

        logged_in=current_user(),

    )





@app.route("/logout", methods=["GET"])

def logout():

    session.clear()

    flash("Logged out.", "success")

    return redirect(url_for("login"))





if __name__ == "__main__":

    ensure_static_dir()

    # 0.0.0.0 = listen on all network interfaces (required for phone on Wi‑Fi).

    # If you still see "site can't be reached" from the phone:

    # 1) Stop this app (Ctrl+C), start again: python app.py

    # 2) In Command Prompt: netstat -an | findstr ":5000"

    #    You should see 0.0.0.0:5000 LISTENING (not only 127.0.0.1:5000).

    # 3) Windows Firewall: allow Python / port 5000 for Private networks.

    print("\n" + "=" * 56)

    print("  Open on THIS PC:     http://127.0.0.1:5000")

    print("  Open on PHONE (Wi‑Fi): http://<your IPv4>:5000  (run: ipconfig)")

    print("  Listening on:        0.0.0.0:5000 (all interfaces)")

    print("=" * 56 + "\n")

    # use_reloader=False avoids a second process on Windows (clearer for LAN testing).

    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)
