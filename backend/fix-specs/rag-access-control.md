# Missing access filter in retrieval (LLM08, CWE-862)

## Applies when
Documents are searched or loaded for a prompt without a filter for the current user, team or tenant, or an operation has no authorization check.

## Required result
- The search itself is limited to what the user may read, using the vector store's own filter argument.
- The user or tenant ID comes from the verified session or token, never from the request body or the model.
- When there is no ID, nothing is returned.

## Examples
Before (Python):
```python
docs = store.similarity_search(question, k=5)
```
After, when the function already receives the signed-in user and the documents carry `tenant_id`:
```python
if not user.tenant_id:
    raise PermissionError("No tenant for this user")
docs = store.similarity_search(question, k=5, filter={"tenant_id": user.tenant_id})
```

## Do not
- Fetch everything and tell the model to use only the user's documents.
- Filter after the search when the store supports a filter. Too few results may remain, and other tenants' data has already been loaded.
- Invent a metadata field or a user object that the source does not show.

## Answer no_safe_fix when
- The source does not show where the user's identity is, or which field marks the owner of a document. This is common. Say which two things are missing.
- The documents are public on purpose.

## Verify
Sign in as two users of different tenants and ask for a document of the other one. Test a user with no tenant as well.
