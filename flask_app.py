import os
import secrets
import sqlite3
import string
from urllib.parse import urlparse

from flask import Flask, abort, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "links.db")
ALPHABET = string.ascii_letters + string.digits
RESERVED = {"logout"}


def secret_key():
    """Create a private key once and reuse it, so logins survive restarts."""
    path = os.path.join(os.path.dirname(DB), "secret.key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read()


app.config.update(SECRET_KEY=secret_key(), SESSION_COOKIE_SAMESITE="Lax")

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>URL Shortener</title>
<style>
body{font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;color:#0b1324}
form{display:flex;flex-wrap:wrap;gap:8px}
input{flex:1 1 280px;padding:12px;border:1px solid #aab;font-size:16px}
button{padding:12px 24px;background:#0b1324;color:#fff;border:0;font-size:16px}
table{width:100%;border-collapse:collapse;margin-top:32px}
td,th{text-align:left;padding:10px;border-bottom:1px solid #dde;overflow-wrap:anywhere}
</style></head><body>
<h1>URL Shortener</h1>
{% if error %}<p style="color:#b00020">{{ error }}</p>{% endif %}
{% if not user %}
<p>Log in, or create an account to start shortening links.</p>
<form method="post">
<input type="hidden" name="token" value="{{ session.token }}">
<input name="username" placeholder="Username" required maxlength="30">
<input name="password" type="password" placeholder="Password (8+ characters)" required minlength="8">
<button name="action" value="login">Log in</button>
<button name="action" value="register">Create account</button>
</form>
{% else %}
<form method="post" action="{{ url_for('logout') }}">
<input type="hidden" name="token" value="{{ session.token }}">
<p>Signed in as <b>{{ user }}</b></p><button>Log out</button>
</form>
<form method="post">
<input type="hidden" name="token" value="{{ session.token }}">
<input name="url" type="url" placeholder="https://example.com/a/very/long/link" required>
<button name="action" value="shorten">Shorten</button>
</form>
{% if short %}<p>Your short link: <a href="{{ short }}">{{ short }}</a></p>{% endif %}
<table><tr><th>Short link</th><th>Original</th><th>Clicks</th><th></th></tr>
{% for code, target, clicks in links %}
<tr><td><a href="{{ url_for('follow', code=code) }}">{{ code }}</a></td><td>{{ target }}</td><td>{{ clicks }}</td>
<td><form method="post"><input type="hidden" name="token" value="{{ session.token }}"><input type="hidden" name="code" value="{{ code }}"><button name="action" value="delete">Delete</button></form></td></tr>
{% endfor %}
</table>
{% endif %}
</body></html>"""


def query(sql, args=()):
    """Run one SQL statement, save changes and return any rows."""
    con = sqlite3.connect(DB)
    try:
        with con:
            return con.execute(sql, args).fetchall()
    finally:
        con.close()


query("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT NOT NULL)")
query("CREATE TABLE IF NOT EXISTS links (code TEXT PRIMARY KEY, target TEXT NOT NULL, "
      "owner TEXT NOT NULL, clicks INTEGER NOT NULL DEFAULT 0)")


def new_code():
    while True:
        code = "".join(secrets.choice(ALPHABET) for _ in range(6))
        if code not in RESERVED and not query("SELECT 1 FROM links WHERE code = ?", (code,)):
            return code


def check_token():
    """Reject forms that did not come from this site."""
    sent = request.form.get("token", "")
    if not secrets.compare_digest(sent.encode(), session.get("token", "").encode()) or not sent:
        abort(400)


def log_in(username):
    session.clear()
    session["user"] = username
    session["token"] = secrets.token_hex(16)


@app.route("/", methods=["GET", "POST"])
def home():
    short = error = None
    session.setdefault("token", secrets.token_hex(16))
    if request.method == "POST":
        check_token()
        action = request.form.get("action")
        user = session.get("user")
        if action in ("login", "register"):
            name = request.form.get("username", "").strip().lower()
            password = request.form.get("password", "")
            row = query("SELECT password FROM users WHERE username = ?", (name,))
            if action == "register":
                if row or not name or len(name) > 30 or len(password) < 8:
                    error = "Choose an unused username and a password of 8 or more characters."
                else:
                    query("INSERT INTO users VALUES (?, ?)", (name, generate_password_hash(password)))
                    log_in(name)
            elif row and check_password_hash(row[0][0], password):
                log_in(name)
            else:
                error = "Wrong username or password."
        elif not user:
            abort(403)
        elif action == "shorten":
            target = request.form.get("url", "").strip()
            if target.startswith(("http://", "https://")) and urlparse(target).netloc:
                code = new_code()
                query("INSERT INTO links (code, target, owner) VALUES (?, ?, ?)", (code, target, user))
                short = url_for("follow", code=code, _external=True)
            else:
                error = "Enter a full link starting with http:// or https://"
        elif action == "delete":
            query("DELETE FROM links WHERE code = ? AND owner = ?", (request.form.get("code"), user))
    user = session.get("user")
    links = query("SELECT code, target, clicks FROM links WHERE owner = ? ORDER BY rowid DESC", (user,))
    return render_template_string(PAGE, user=user, short=short, error=error, links=links)


@app.route("/logout", methods=["POST"])
def logout():
    check_token()
    session.clear()
    return redirect(url_for("home"))


@app.route("/<code>")
def follow(code):
    row = query("SELECT target FROM links WHERE code = ?", (code,))
    if not row:
        abort(404)
    query("UPDATE links SET clicks = clicks + 1 WHERE code = ?", (code,))
    return redirect(row[0][0])


if __name__ == "__main__":
    app.run()
