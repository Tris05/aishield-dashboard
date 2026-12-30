# Unsafe use of model output (LLM05, CWE-78, 79, 89, 94, 22, 918)

## Applies when
Text written by a model reaches a shell, `eval`, SQL, HTML, a file path or a URL. Also use this guide for unescaped HTML from other untrusted sources.

## Required result
Treat model output like input from an anonymous user. What is needed depends on where it goes:
- **HTML**: escape it, or render it through a template with automatic escaping, or set it with `textContent`. Return JSON if the client only needs data.
- **Command**: the model picks the name of an action from a fixed list in code. The program and its arguments are written by the developers. No shell.
- **Code**: never run it. Ask for data, parse it as JSON and validate it.
- **SQL**: the model picks one of a few prepared queries, and values are bound as parameters. Text from the model is never executed as SQL.
- **File path**: resolve it and check that it stays inside one folder.
- **URL**: check it against a list of allowed hosts and require HTTPS.

## Examples
HTML, before and after (Python):
```python
return f"<div class='answer'>{answer}</div>"
```
```python
from html import escape

return f"<div class='answer'>{escape(answer)}</div>"
```
Command, before and after (Python):
```python
command = ask(PROMPT, question)
return subprocess.run(command, shell=True, capture_output=True, text=True).stdout
```
```python
ACTIONS = {"disk": ["df", "-h"], "uptime": ["uptime"]}

choice = ask(PROMPT + " Answer with exactly one word: disk or uptime.", question).strip().lower()
if choice not in ACTIONS:
    return "This action is not available.", 400
return subprocess.run(ACTIONS[choice], capture_output=True, text=True, timeout=10).stdout
```
HTML (JavaScript): `element.textContent = answer;` instead of `element.innerHTML = answer;`

## Do not
- Check model output with a regular expression or a list of forbidden words and then run it.
- Use `shlex.quote` or `shlex.split` on a whole command that the model wrote.
- Ask the model in the prompt to return only safe output and treat that as the fix.
- Accept any query that starts with `SELECT`. It can still read every table.

## Answer no_safe_fix when
- The purpose of the feature is to run free commands, code or queries written by the model, and no list of allowed actions can be seen in the source. Recommend a read-only database user, an isolated sandbox, or a set of fixed operations.
- You would have to invent table names, commands or business rules.

## Verify
Make the model return `<img src=x onerror=alert(1)>`, `; id`, `DROP TABLE` or `../../etc/passwd`, depending on the case, and check that it has no effect.
