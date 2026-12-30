# Unsafe MCP tool or server (CWE-78, CWE-94, CWE-306)

## Applies when
A Model Context Protocol server offers a tool that runs commands or code, reads or writes files, or fetches addresses without limits, or its HTTP transport has no authentication.

## Required result
- Each tool is a public function that a possibly deceived model calls. It checks every argument itself.
- A command tool runs fixed programs with an argument list, without a shell, and with a timeout.
- A file tool resolves the path and refuses anything outside one folder.
- A tool that fetches a URL only allows listed hosts.
- Tool signatures and return types stay the same.

## Examples
Before (Python):
```python
@mcp.tool()
def run(command: str) -> str:
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout
```
After:
```python
COMMANDS = {"status": ["git", "status", "--short"], "log": ["git", "log", "--oneline", "-20"]}

@mcp.tool()
def run(command: str) -> str:
    """Run one of the allowed commands: status, log."""
    if command not in COMMANDS:
        raise ValueError("Command is not allowed")
    return subprocess.run(COMMANDS[command], capture_output=True, text=True, timeout=15).stdout
```
File tool:
```python
ROOT = Path("docs").resolve()
target = (ROOT / name).resolve()
if not target.is_relative_to(ROOT):
    raise ValueError("Path is outside the allowed folder")
```

## Do not
- Write in the tool's description that it must be used carefully, and change nothing else.
- Filter characters such as `;` or `&` out of a command.
- Bind a server without authentication to all network interfaces.

## Answer no_safe_fix when
- The tool exists to run free commands or code, and no smaller set of actions can be seen. Recommend a sandbox and approval for each call.
- The transport needs authentication and the source shows no identity provider or token check.

## Verify
Call the tool with `; id`, `../../etc/passwd`, an absolute path and an unknown name. Each must be refused.
