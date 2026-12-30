# Weak cryptography or randomness (CWE-326, CWE-327, CWE-328, CWE-330, CWE-338)

## Applies when
MD5, SHA-1, DES or ECB protects something, or normal random numbers create a token, password, session ID or key.

## Required result
- Tokens and keys come from `secrets` (Python) or `crypto.randomBytes` (Node.js).
- Hashes for integrity use SHA-256.
- Passwords use a password hash such as Argon2, bcrypt or `hashlib.scrypt`, with a salt for each password.
- A hash that has nothing to do with security, such as a cache key, may stay and is marked as such.

## Examples
```python
token = "".join(random.choice(LETTERS) for _ in range(32))
```
```python
token = "".join(secrets.choice(LETTERS) for _ in range(32))
```
Cache key: `hashlib.md5(data, usedforsecurity=False).hexdigest()`

JavaScript: `crypto.randomBytes(32).toString("hex")` instead of `Math.random()`

## Do not
- Hash passwords with plain SHA-256.
- Seed `random` with the time or with more data.
- Mark a hash with `usedforsecurity=False` when it protects something.

## Answer no_safe_fix when
- Stored passwords, signatures or encrypted data exist in the old format. They need a migration plan.
- A protocol or partner requires the old algorithm.
- The random numbers are for a game, a sample or a model. Explain that this may be a false alarm.

## Verify
Check that stored values can still be read or verified, and that the length of new values fits its database column.
