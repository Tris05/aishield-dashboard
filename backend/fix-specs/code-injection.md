# Code injection (CWE-94, CWE-95)

## Applies when
`eval`, `exec`, `new Function` or a similar feature runs text that is not fixed in the code.

## Required result
Text from outside is never run as code. Use the parser that fits the data:
- Python literals such as lists or numbers: `ast.literal_eval`
- JSON: `json.loads` or `JSON.parse`
- A choice between functions: a dictionary of allowed functions
- A template: a fixed template that receives the value as data

## Examples
Before (Python):
```python
settings = eval(request.form["settings"])
```
After:
```python
settings = ast.literal_eval(request.form["settings"])
```
Before: `eval(f"handle_{kind}(data)")`. After:
```python
HANDLERS = {"csv": handle_csv, "json": handle_json}
if kind not in HANDLERS:
    raise ValueError("Unsupported type")
HANDLERS[kind](data)
```

## Do not
- Pass `{"__builtins__": {}}` to `eval`. It can be bypassed.
- Check the text with a regular expression and then evaluate it.
- Replace `eval` with `exec`, `compile` or a dynamic import.

## Answer no_safe_fix when
- Users are meant to write formulas or scripts. Recommend an expression library or a sandbox.
- It is not clear which data format is expected.

## Verify
Test the usual input, wrong input, and `__import__("os").getcwd()`. The last one must raise an error.
