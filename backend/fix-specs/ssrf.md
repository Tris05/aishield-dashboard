# Server-side request forgery (CWE-918)

## Applies when
The server requests a URL that a user or a model chose, completely or in part.

## Required result
- The scheme is HTTPS and the host is in a fixed list of allowed hosts. The host is compared after parsing, as a whole.
- Redirects are not followed, or each target is checked again.
- The request has a timeout.

## Examples
Before (Python):
```python
data = requests.get(url).text
```
After:
```python
ALLOWED_HOSTS = {"api.example.com"}

parts = urlparse(url)
if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
    raise ValueError("Address is not allowed")
data = requests.get(url, timeout=10, allow_redirects=False).text
```
When only a part of the path is variable, keep the host fixed and encode the part with `quote(value, safe="")`.

## Do not
- Check with `in`, `startswith` or a regular expression on the whole URL. `https://api.example.com.evil.test` would pass.
- Block only `localhost` and `127.0.0.1`. Many other spellings and addresses reach internal services.
- Turn off certificate checks.

## Answer no_safe_fix when
- Users may enter any address, such as for webhooks or link previews. This needs a check of the resolved IP address at connection time, or a separate proxy.
- The source does not show which hosts are needed. Do not invent them.

## Verify
Test an allowed address, `http://169.254.169.254/`, `https://allowed.host.evil.test/`, and an allowed host that redirects.
