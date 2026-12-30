# No limit on use (LLM10, CWE-770, CWE-400)

## Applies when
Model calls run in a loop without an end, a request has no timeout, or the length of input or output is not limited.

## Required result
- An agent loop stops after a fixed number of steps and reports that clearly.
- Each network or model call has a timeout.
- Output has a token limit that fits the use, and input has a length limit.

## Examples
Before (Python):
```python
while True:
    reply = client.chat.completions.create(model=MODEL, messages=messages)
```
After:
```python
MAX_STEPS = 8

for _ in range(MAX_STEPS):
    reply = client.chat.completions.create(model=MODEL, messages=messages, timeout=60)
    ...
else:
    raise RuntimeError("The assistant did not finish within the allowed number of steps")
```
Keep the body and the existing `break` or `return` of the loop. For `requests`, add `timeout=10`.

## Do not
- Catch the timeout and repeat without a limit.
- Choose a limit so low that normal use fails. When unsure, use 60 seconds for a model call and 10 for another HTTP request.
- Use a parameter that the visible client library or model does not support, such as `max_tokens` where the code already uses `max_completion_tokens`.

## Answer no_safe_fix when
- The loop is meant to run for ever, such as a worker or a chat in a terminal that waits for a person each time.
- A rate limit per user is needed and the source shows no place for it.

## Verify
Test a conversation that needs several steps, and one that never finishes. Test a slow server.
