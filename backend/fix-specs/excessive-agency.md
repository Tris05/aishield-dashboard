# Excessive agency (LLM06, CWE-470)

## Applies when
The model chooses which function runs, or calls a tool that changes data, spends money, sends messages or deletes something, without a limit in code.

## Required result
- Tools are looked up in a fixed dictionary. Unknown names are refused.
- Arguments are parsed and validated before the call: types, allowed values, lengths.
- The code checks that the signed-in user may do this. The user's identity comes from the session, never from the model's arguments.
- An action that changes data needs an approval that the model cannot give itself.

## Examples
Before (Python):
```python
result = globals()[call.function.name](**json.loads(call.function.arguments))
```
After:
```python
TOOLS = {"get_opening_hours": get_opening_hours, "find_branch": find_branch}

tool = TOOLS.get(call.function.name)
if tool is None:
    raise ValueError("Tool is not allowed")
result = tool(**json.loads(call.function.arguments))
```
Before (JavaScript): `handlers[name](args)`. After:
```javascript
const TOOLS = new Map([["getOpeningHours", getOpeningHours]]);
const tool = TOOLS.get(name);
if (!tool) throw new Error("Tool is not allowed");
```

## Do not
- Use `getattr`, `globals()`, `eval` or a dynamic import with a name from the model, even with a prefix check.
- Let an argument such as `confirmed=true` from the model count as approval.
- Add a tool to the list that you cannot see being used or registered in the source.

## Answer no_safe_fix when
- The source does not show which tools are meant to be available.
- The fix needs a new approval screen or a permission model. Describe it in the explanation.

## Verify
Ask the model to call a function that is not in the list, and to act on another user's data. Both must be refused in code, not only by the model.
