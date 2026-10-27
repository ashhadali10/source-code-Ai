# secscanner/constants.py
"""Constants and severity mappings."""

ALLOWED_EXTENSIONS = {'.java', '.js', '.vue', '.esql', '.cs'}   # ← .cs add
ALLOWED_FILENAMES = {'dockerfile'}
EXCLUDED_DIRS = {
    'node_modules', 'target', 'build', 'dist', 'coverage',
    'vendor', 'venv', '.git', '__pycache__', '.scanner_cache',
    'bin', 'obj', 'packages'   # ← C# ke build dirs
}

SEMGREP_SEV_MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
HADOLINT_SEV_MAP = {"error": "HIGH", "warning": "MEDIUM", "info": "LOW", "style": "INFO"}

SEMGREP_LANGS = {
    "apex", "bash", "c", "c++", "csharp", "dart", "dockerfile",
    "elixir", "go", "hack", "html", "java", "javascript", "json",
    "julia", "kotlin", "lua", "ocaml", "php", "promql", "protobuf",
    "python", "r", "ruby", "rust", "scala", "sh", "solidity",
    "swift", "terraform", "tsx", "typescript", "yaml", "generic", "regex"
}

# ← Naya: extension → semgrep language mapping
EXT_TO_LANG = {
    '.java': 'java',
    '.js':   'javascript',
    '.jsx':  'javascript',
    '.ts':   'typescript',
    '.tsx':  'typescript',
    '.vue':  'vue',
    '.cs':   'csharp',      # ← NAYA
    '.esql': 'generic',
}

# ← Naya: sirf in extensions ko semgrep scan karega
SEMGREP_EXTENSIONS = {'.java', '.js', '.jsx', '.ts', '.tsx', '.vue', '.cs'}
