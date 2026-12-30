# Unsafe deserialization (CWE-502)

## Applies when
`pickle`, `joblib`, `dill`, `marshal`, `yaml.load`, `torch.load` or a similar loader reads data that somebody else could have changed. Loading can run code.

## Required result
- The data is loaded with a format or a mode that cannot run code.
- The code that writes the data changes to the same format, if it is in this file.

## Examples
- YAML: `yaml.safe_load(stream)` instead of `yaml.load(stream)`
- PyTorch weights: `torch.load(path, map_location="cpu", weights_only=True)`
- NumPy: `np.load(path, allow_pickle=False)`
- Hugging Face: remove `trust_remote_code=True` for a model that the library supports itself
- Simple data (Python): `json.load(file)` instead of `pickle.load(file)`, when the same file also writes the data and it consists of plain dictionaries, lists, text and numbers

## Do not
- Put `try` and `except` around the unsafe loader.
- Replace `pickle` with `joblib`, `dill` or `cloudpickle`. They have the same problem.
- Change only the reading side, so that existing files can no longer be read, without saying so in `risk`.

## Answer no_safe_fix when
- Existing model files or caches must be converted first, or the writer is in another file. Recommend `safetensors` for weights.
- The object is a class or a trained scikit-learn model. Recommend `skops`, or a check of a known file hash before loading.

## Verify
Load an existing, real file. Files written in the old format may need to be created again.
