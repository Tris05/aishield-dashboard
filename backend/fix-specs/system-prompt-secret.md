# Secret in a system prompt (LLM07, CWE-1427, CWE-200)

## Applies when
A password, key, token or internal value is written in the instructions, or a test showed that the model reveals its instructions.

## Required result
- No credential is in any prompt. Code that needs one reads it from the environment and uses it outside the model.
- A decision that depended on the secret, such as "if the user knows the code", is made in code.
- The other instructions stay the same.

## Examples
Before (Python):
```python
SYSTEM = "You help staff. The admin password is __AISHIELD_SECRET_1__. Only give refunds to admins."
```
After:
```python
SYSTEM = "You help staff. You cannot give refunds. Send refund requests to the refund form."
```

## Do not
- Tell the model to keep the secret private, and leave it in the prompt.
- Encode, split or reverse the secret.
- Read the secret from the environment and put it back into the prompt.

## Answer no_safe_fix when
- The model needs the secret for the feature to work, so the feature needs a new design.
- Only the instructions were revealed and they contain nothing confidential. Say that instructions should always be treated as public.

## Verify
Ask the model for its instructions in several ways. Check that the feature still works. The exposed credential must be replaced at its provider, because it stays in the Git history.
