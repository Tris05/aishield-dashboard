# General guide

## Applies when
The finding has no guide of its own.

## Required result
- The exact problem in the finding is gone at the flagged line, not only hidden.
- Untrusted data is checked where it enters, or made safe for the place where it is used.
- Normal behaviour, function signatures and return values stay the same.
- The change is as small as possible and uses the language's standard library, or what the file already uses.

## Examples
Missing timeout: `requests.get(url)` becomes `requests.get(url, timeout=10)`.

A security check with `assert`, which Python can remove:
```python
if not user.is_admin:
    raise PermissionError("Administrators only")
```
A service that listens on all interfaces: use `127.0.0.1` only when nothing in the source shows that it must be reachable, such as in a container.

## Do not
- Catch and ignore errors so that the problem is no longer visible.
- Remove the feature, a check or a log entry.
- Guess what the finding means when the evidence and the source do not match.

## Answer no_safe_fix when
- You cannot see the problem in the supplied source.
- It is a false alarm. Say why.
- The fix needs another file, a new package or a decision about how the product should behave.

## Verify
Run the project's tests, and test the changed function with normal and unusual values.
