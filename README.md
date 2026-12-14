# SecureGate — Secure Authentication and Access Control System

A self-contained university cybersecurity demonstration. Python 3.10+ and SQLite; no pip dependencies. All pages are served locally. No default credentials.

## Run on Windows, macOS or Linux
1. Extract this ZIP and open a terminal in the SecureGate folder.
2. Run `python app.py create-admin` and enter an email and a strong password (12+ characters). On systems where Python is called `python3`, substitute that command. Password typing is intentionally invisible.
3. Run `python app.py`.
4. Open http://127.0.0.1:8000 in your browser. Sign in with your administrator account. Keep the terminal open; Ctrl+C stops the server.
5. Register another account from the sign-in page for role testing. Use an authenticator app for MFA, choosing manual entry, time-based, six digits, 30 seconds, SHA-1. Copy the displayed setup key, then enter your password and current code. Wait for a fresh code before testing another login.

## Demonstration sequence
- Register a regular user and sign in. Open `/users` or `/audit` directly: access denied.
- Sign out; sign in as administrator. Open User management and change the regular account to manager. The old session is revoked.
- Sign in as manager; audit access is allowed, user administration is denied.
- Enable MFA in Account security. Sign out and back in: password alone no longer grants access. Provide a new authenticator code.
- Try five incorrect passwords on a test account; correct credentials are temporarily blocked for five minutes. Inspect audit trail as admin.
- Run `python test_app.py` for automated HTTP and cryptographic checks. Tests use a temporary database, not your real accounts.

## Architecture
Browser → Python HTTP handler → authentication/session checks → authorization policy → SQLite. The application uses parameterized SQL, escaped HTML, strict security headers, CSRF tokens, scrypt with per-password random salts, hashed random session tokens, fixed 30-minute authenticated session lifetime, TOTP replay protection and rate limits. Registration always creates a User. Admin creation is a local CLI operation. Database is initialized automatically.

| Permission | User | Manager | Admin |
|---|---|---|---|
| Account security | Yes | Yes | Yes |
| Audit logs | No | Yes | Yes |
| Manage user roles/status | No | No | Yes |

## Scope and limitations
This is a local academic prototype, not a production identity provider. Python's built-in HTTP server is not production-grade. Local HTTP does not provide TLS; secure cookies are optional via SECUREGATE_HTTPS=1 only when a TLS reverse proxy is correctly configured. TOTP secrets are stored in SQLite without application-level encryption. Protect the database file and never share it. MFA is optional, email ownership is not verified, there is no recovery flow, distributed rate limiting, tamper-evident audit storage, or independent penetration test. A production version needs those controls, managed secrets, HTTPS, a hardened server, and a professional security review. Audit logs are visible to managers by design. The included tests verify selected controls, not all possible attacks. Browser appearance has not been visually tested.
