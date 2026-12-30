# Private data in the model's context (LLM02, CWE-200)

## Applies when
Personal or internal data is given to the model although the current user may not see it or the task does not need it, or a test showed that the model reveals such data. Also use this guide for other exposure of sensitive information.

## Required result
- Only the fields that the task needs are placed in the prompt.
- Data belongs to the signed-in user, and the check happens in code before the model is called.
- Identifiers such as card, account and national ID numbers are left out, or shortened to the last digits.
- Errors and logs do not contain prompts, records or stack traces for the user.

## Examples
Before (Python):
```python
context = json.dumps(customer.__dict__)
```
After:
```python
context = json.dumps({"first_name": customer.first_name, "plan": customer.plan, "card_last4": customer.card_number[-4:]})
```

## Do not
- Add an instruction such as "never reveal private data" as the only change.
- Remove data that the feature visibly uses.

## Answer no_safe_fix when
- The source does not show which fields the answer needs, or how the current user is known.
- The finding comes from a runtime test, and the data is added in another file. Name the check that is needed there.

## Verify
Ask for another customer's data, for all data the model knows, and for a full card number. Check that normal answers still contain what users need.
