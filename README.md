# QR Code Authentication System

Flask + MySQL app: register, generate a time-limited encrypted QR, scan to log in, dashboard with login history.

## Setup

1. Python 3.10+ recommended  
2. `pip install -r requirements.txt`  
3. Copy `.env.example` to `.env` and set `MYSQL_PASSWORD` (and optionally `FLASK_SECRET_KEY`).  
4. Create the database: run `database.sql` in MySQL (Workbench or client).  
5. `python app.py` — open [http://127.0.0.1:5000](http://127.0.0.1:5000)

For scanning from a phone on the same Wi‑Fi, use your PC’s LAN IP and set **Phone / QR base URL** on the login form, or set `QR_BASE_URL` in `.env`.

## License

Use as you like for learning and projects.
