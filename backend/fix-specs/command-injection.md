# Command injection (CWE-78)

## Applies when
A command line contains a value that is not fixed in the code, or runs through a shell.

## Required result
- The program is started with a list of arguments and without a shell.
- The program name is fixed in the code.
- An untrusted value that could be read as an option comes after `--`, or is checked against a strict pattern.
- Existing handling of output, errors and exit codes stays the same.

## Examples
Before (Python):
```python
os.system("ping -c 1 " + host)
```
After:
```python
if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host) or host.startswith("-"):
    raise ValueError("Invalid host name")
subprocess.run(["ping", "-c", "1", host], check=False, timeout=15)
```
Before (JavaScript): ``exec(`convert ${file} out.png`)``. After: `execFile("convert", ["--", file, "out.png"], callback)`

A built-in function is better than a command when one exists, such as `shutil.copy` instead of `cp`.

## Do not
- Keep the shell and quote or filter the value.
- Split a command that contains untrusted text with `shlex.split`.
- Remove `shell=True` and leave the command as one string.

## Answer no_safe_fix when
- The command uses pipes, redirection or wildcards that cannot be expressed safely with a few lines.
- The command text comes from a model. Then the action must be picked from a fixed list.
- The command is fixed and no outside value reaches it. Explain that this may be a false alarm.

## Verify
Test with normal values, a value with spaces, and `x; echo test`.
