# Project explanation and viva
**Objective:** demonstrate authentication (who you are) and authorization (what you can do), using layered security controls.

**Why hash passwords?** A password hash is a one-way verifier. Scrypt increases the computational and memory cost of password guessing; a random salt prevents equal passwords from producing equal hashes.

**How does MFA work?** TOTP derives a six-digit code from a shared secret and a 30-second time counter using HMAC. Password-verified sessions remain restricted until the second factor is verified. Previously accepted counters cannot be reused.

**What is RBAC?** Permissions depend on the current server-side role, not the appearance of navigation links. A user cannot access admin routes simply by typing a URL.

**How is CSRF prevented?** POST requests must include the session-specific unpredictable token. SameSite cookies add another barrier.

**How is SQL injection reduced?** User input is passed as bound SQL parameters instead of concatenated into SQL statements.

**How is XSS reduced?** Dynamic text is HTML-escaped and a restrictive Content Security Policy blocks scripts.

**What happens when a role changes?** The target user's sessions are deleted; the next login uses the updated role.

**What happens after repeated failures?** The account temporarily locks after five failures; an additional IP-based limit restricts repeated requests. MFA requests have their own account-based limit.

**What are the limitations?** Local HTTP, unencrypted TOTP database secrets, optional MFA and no account recovery. Explain these openly rather than describing the prototype as production-ready.
