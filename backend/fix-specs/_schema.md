# How fix guides work

One file per weakness. The scanner names the guide in a finding's `fix_spec`; older reports fall back to the CWE map in `app/services/gemini.py`. Gemini receives the rules in `policies/`, the matching guide, the finding and the source.

Every guide has these sections, in this order. `tests/test_fix_specs.py` checks them.

- `## Applies when`
- `## Required result` - what must be true after the fix. The most important section.
- `## Examples` - short before and after code
- `## Do not` - shortcuts that look like a fix
- `## Answer no_safe_fix when`
- `## Verify` - what the reviewer should test

Keep a guide under 6,000 characters. The code in "After" blocks must be safe to copy.
