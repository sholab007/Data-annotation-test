# Flask Login

A minimal Flask application demonstrating email + password authentication:
registration, login, logout, hashed passwords, signed-cookie sessions, a
protected page, and password changes.

## Project layout

```
flask-login/
├── app.py              # routes, DB helpers, auth logic
├── requirements.txt
├── templates/
│   ├── base.html       # shared layout + nav + flash messages
│   ├── index.html
│   ├── register.html
│   ├── login.html
│   ├── dashboard.html  # protected by @login_required
│   └── change_password.html
└── users.db            # SQLite store (created on first run, git-ignored)
```

## Setup & run

```bash
# from the flask-login/ directory
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# set a real secret key (optional in dev; required in prod)
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

flask --app app run        # or: python app.py
```

Then open http://127.0.0.1:5000/ and click **Sign up**.

## How it works

- **Passwords** are hashed with Werkzeug's `generate_password_hash`
  (scrypt by default) and verified with `check_password_hash` — plaintext is
  never stored.
- **Sessions** use Flask's signed cookies; `SECRET_KEY` signs them.
- **`@login_required`** guards protected routes and redirects anonymous users
  to the login page, preserving the originally requested path via `?next=`.
- **Change password** (`/change-password`, login required) re-verifies the
  current password before updating, and rejects a new password equal to the old.
- **Login errors are generic** ("Invalid email or password") so the app does
  not reveal which emails are registered.
- The `?next=` redirect only follows **local** paths, to avoid open-redirect
  attacks.

## Notes for production

- Always provide a strong `SECRET_KEY` via the environment.
- Serve over HTTPS and set `SESSION_COOKIE_SECURE=True`.
- Add CSRF protection (e.g. Flask-WTF) before exposing forms publicly.
- Consider rate-limiting login attempts.
