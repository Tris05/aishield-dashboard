# Path traversal (CWE-22)

## Applies when
A file or folder path contains a value from a user, a request, an archive or a model.

## Required result
- The path is resolved first, and then checked to be inside one fixed folder.
- A path outside it is refused before the file is opened.
- Files in allowed subfolders still work if they worked before.

## Examples
Before (Python):
```python
return open(os.path.join("uploads", name)).read()
```
After:
```python
BASE = Path("uploads").resolve()

target = (BASE / name).resolve()
if not target.is_relative_to(BASE):
    raise ValueError("Invalid file name")
return target.read_text()
```
JavaScript:
```javascript
const base = path.resolve("uploads");
const target = path.resolve(base, name);
if (!target.startsWith(base + path.sep)) throw new Error("Invalid file name");
```
Archives in Python 3.12: `tar.extractall(folder, filter="data")`.

## Do not
- Remove `../` from the text. `....//` gets past that.
- Check with `startswith` without the separator. `/uploads-old` would pass for `/uploads`.
- Check the path before it is resolved.

## Answer no_safe_fix when
- The folder that files should stay in cannot be seen.
- The program is a local tool, and its user chooses files on purpose. Explain that this may be a false alarm.

## Verify
Test a normal file, a file in a subfolder, `../secret.txt`, and an absolute path.
