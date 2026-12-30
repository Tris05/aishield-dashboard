# TLS certificate checks turned off (CWE-295)

## Applies when
A client accepts any certificate, such as with `verify=False`, `rejectUnauthorized: false` or an unverified SSL context.

## Required result
- Certificates and host names are checked, using the library's default.
- For a server with a private certificate authority, the client is given that authority's certificate file from a setting.
- The code that hides certificate warnings is removed as well, if it is in this file.

## Examples
Before (Python):
```python
requests.get(url, verify=False, timeout=10)
```
After:
```python
requests.get(url, timeout=10)
```
With a private certificate authority: `requests.get(url, verify=os.environ["INTERNAL_CA_FILE"], timeout=10)`

JavaScript: remove `rejectUnauthorized: false`. For a private authority, pass `ca: fs.readFileSync(process.env.INTERNAL_CA_FILE)`.

## Do not
- Make the check depend on a setting that is off by default.
- Catch the certificate error and repeat the request without the check.
- Switch the address from HTTPS to HTTP.

## Answer no_safe_fix when
- The address is a device or service that clearly has a self-signed certificate and no authority file is available. Explain how to add one.

## Verify
Call the real server. If it now fails, its certificate is the problem and must be corrected, not the check. `https://self-signed.badssl.com/` must fail.
