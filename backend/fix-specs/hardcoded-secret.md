# Hardcoded secret (CWE-798, CWE-259)

## Applies when
A password, key or token is written in source code. You see a placeholder such as `__AISHIELD_SECRET_1__` instead of the value.

## Required result
- The value is read from an environment variable, or from the settings object that the file already uses.
- The variable name is clear and in capitals, such as `PAYMENT_API_KEY`.
- The program stops with a clear message when the variable is missing. There is no default value.
- `risk` names the new variable and says that the old credential must be replaced at its provider.

## Examples
Before (Python):
```python
API_KEY = "__AISHIELD_SECRET_1__"
```
After:
```python
API_KEY = os.environ["PAYMENT_API_KEY"]
```
Add `import os` when it is missing. JavaScript:
```javascript
const apiKey = process.env.PAYMENT_API_KEY;
if (!apiKey) throw new Error("PAYMENT_API_KEY is not set");
```

## Do not
- Keep the old value as a default, as in `os.getenv("KEY", "old value")`.
- Encode the value, move it to another variable or leave it in a comment.
- Print or log the value.

## Answer no_safe_fix when
- The value is clearly an example, a label or a test value and not a credential. Explain why.
- The code runs in a browser. An environment variable would still be public there, so the call must move to a server.

## Verify
Start the program with and without the variable. Replace the exposed credential: it is still in the Git history.
