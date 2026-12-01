# Code X-Ray

A static malware scanner for Python packages that detects credential stealers, obfuscated droppers, and malicious `setup.py` install hooks without executing the code.

Basic scanners look for suspicious text patterns (like `os.environ` or `requests.post`), which are easy to bypass by renaming variables or aliasing imports. Code X-Ray parses Python source files into an Abstract Syntax Tree (AST), strips identifier names to inspect the underlying code structure, scores risk with XGBoost, and uses SHAP to point out the exact lines and patterns behind each alert.

![Live Scanner](assets/scanner.png)

## How It Works

1. **Static AST Parsing (`src/ast_parser.py`):** Parses code via Python's built-in `ast` module without running anything. Resolves import aliases (e.g., `import os as _m0` maps back to `os`) and walks trees iteratively so deeply nested files don't trigger recursion errors.
2. **Feature Extraction (`src/feature_extractor.py`):**
   - Extracts name-agnostic AST node bigrams and trigrams (TF-IDF weighted) so variable renaming doesn't alter the structural fingerprint.
   - Measures Shannon entropy on string literals to catch Base64/hex payloads alongside `eval`/`exec` calls.
   - Calculates the shortest Lowest Common Ancestor (LCA) tree distance between sensitive sources (`os.environ`, `.ssh`, `id_rsa`) and outbound sinks (`requests`, `urllib`, `socket`, `subprocess`).
   - Flags `setup.py` install hooks (`cmdclass` overrides and install-time network/shell calls).
3. **Classification & Explainability (`src/train.py`, `src/explainer.py`):** Uses an XGBoost classifier trained with `GroupShuffleSplit` (grouped by script family to prevent template leakage) and SHAP `TreeExplainer` to translate feature contributions into line-level explanations.
4. **Local Web Dashboard (`server.py`, `web/`):** Flask + vanilla HTML/CSS/JS interface with three modes:
   - **Scan Code:** Interactive scanner with line highlights, SHAP impact bars, and a collapsible AST tree view.
   - **Disguise Test:** Scrambles variable and import names on a sample script to compare a basic regex scanner against Code X-Ray side by side.
   - **Auto Checks:** Runs 6 verification scenarios covering benign code, hard-benign API/config code, malware, obfuscation, and malformed files.

![Disguise Test](assets/disguise.png)

## Setup & Usage

```bash
git clone [https://github.com/yourusername/code-xray.git](https://github.com/yourusername/code-xray.git)
cd code-xray

python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

Start the local web interface:

```bash
python server.py
```

Open `http://127.0.0.1:5000` in your browser.

### CLI & Tests

```bash
# Scan a single file or package directory from the terminal
python scan.py path/to/target.py

# Regenerate synthetic dataset and retrain the model
python data/generate_dataset.py
python src/train.py

# Run unit tests and end-to-end verification
pytest -v
python tests/verify_simulation.py
```

*(Note: The default model is trained on a synthetic dataset of benign, hard-benign, and malicious patterns so the repo stays safe to clone. You can train on external `.py` samples via `python src/train.py --external-dir <path>`.)*

## Project Layout

```text
code-xray/
├── data/               # Synthetic dataset generator and external folder loader
├── models/             # Trained XGBoost model, vectorizer, and feature schema
├── src/                # AST parser, feature extractor, trainer, explainer, scanner
├── web/                # Vanilla HTML/CSS/JS frontend (textContent-only rendering)
├── tests/              # Edge-case unit tests and 6-scenario verification script
├── server.py           # Flask app and JSON API
└── scan.py             # Terminal CLI scanner
```