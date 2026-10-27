# secscanner/ai_file_reviewer.py
"""AI File Reviewer - finds issues static tools missed, then hands them to the strict validator.

What changed compared with the first version
  * AI-found issues are NO LONGER auto-marked TRUE_POSITIVE. They start as NEEDS_REVIEW and go through the
    same evidence-gated validation as Semgrep findings (see commands/scan.py).
  * Every AI finding must quote a real line of the file (checked in ai_validator.review_whole_file);
    hallucinated findings are dropped and the line number is taken from the quote, not from the model.
  * Evidence is a small numbered snippet around the line (">>>" marks the line), not the whole file.
  * Whole-file reviews are cached by file content, so unchanged files cost nothing on the next scan.
  * `only_files_with_findings` is honoured (pass the paths Semgrep flagged to select_files()).
"""

import hashlib
import json
import logging
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from ai_validator import AIValidator, PROMPT_VERSION

logger = logging.getLogger(__name__)


PRIORITY_KEYWORDS = [
    (r'(?i)\bdockerfile\b', 100),
    (r'(?i)(auth|authentication|login|jwt|session|token|password|credential)', 90),
    (r'(?i)\b(server|app|main|index)\b', 80),
    (r'(?i)(route|routes|controller|controllers|api|endpoint)', 70),
    (r'(?i)(middleware|middlewares)', 60),
    (r'(?i)(db|database|query|model|models|repository)', 50),
    (r'(?i)(config|settings|env|dotenv)', 40),
    (r'(?i)(upload|file|attachment)', 40),
    (r'(?i)(exec|spawn|child_process|system)', 30),
    (r'(?i)(util|utils|helper|helpers|common)', 10),
]


def calculate_priority(file_path: str) -> int:
    score = 0
    name = Path(file_path).name
    for pattern, pts in PRIORITY_KEYWORDS:
        if re.search(pattern, name):
            score += pts
    parent = Path(file_path).parent.name
    for pattern, pts in PRIORITY_KEYWORDS:
        if re.search(pattern, parent):
            score += pts // 2
    return score


def count_lines(file_path: str) -> int:
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            return sum(1 for _ in f)
    except Exception:
        return 9999


def _snippet(content: str, line: int, radius: int = 5) -> str:
    """Numbered snippet in the scanner's evidence format ('>>>' marks the flagged line)."""
    lines = content.splitlines()
    if not lines:
        return ""
    lo, hi = max(1, line - radius), min(len(lines), line + radius)
    out = []
    for n in range(lo, hi + 1):
        mark = ">>>" if n == line else "   "
        out.append(f"{mark}{n:>5} | {lines[n - 1][:300]}")
    return "\n".join(out)


class AIFileReviewer:
    """Holistic AI review of small, high-priority files."""

    def __init__(self, config: Dict):
        ai_cfg = config.get("ai_code_review", {}) or {}
        self.config = ai_cfg
        self.enabled = ai_cfg.get("enabled", False)
        self.max_file_lines = int(ai_cfg.get("max_file_lines", 150))
        self.max_total_lines = int(ai_cfg.get("max_total_lines", 600))
        self.only_flagged = bool(ai_cfg.get("only_files_with_findings", False))
        self.ai_validator = AIValidator(config.get("llm", {}))

        cache_dir = Path(((config.get("cache") or {}).get("dir")) or ".scanner_cache")
        self.cache_file = cache_dir / "file_review_cache.json"
        self.cache_enabled = bool((config.get("cache") or {}).get("enabled", True)) and not os.environ.get("SCANNER_NO_CACHE")
        self.cache = self._load_cache() if self.cache_enabled else {}
        self.stats = {"files": 0, "cached": 0, "found": 0}

    # ------------------------------------------------------------------ cache
    def _load_cache(self) -> Dict:
        try:
            return json.loads(self.cache_file.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_cache(self) -> None:
        if not self.cache_enabled:
            return
        try:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(self.cache_file.parent), suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.cache, fh)
            os.replace(tmp, self.cache_file)
        except Exception as exc:
            logger.debug(f"file review cache save failed: {exc}")

    def _key(self, content: str) -> str:
        raw = f"{PROMPT_VERSION}|{self.ai_validator.analyzer}|{content}"
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()

    # ------------------------------------------------------------------ selection
    @staticmethod
    def count_lines(file_path: str) -> int:
        return count_lines(file_path)

    def select_files(self, files: List[Path], flagged_paths: Optional[Iterable[str]] = None) -> List[Tuple[Path, int, int]]:
        """Pick files <= max_file_lines, best priority first, within the max_total_lines budget."""
        if not self.enabled:
            return []

        flagged = None
        if self.only_flagged and flagged_paths is not None:
            flagged = {str(Path(p).resolve()) for p in flagged_paths}

        candidates = []
        for f in files:
            if flagged is not None and str(Path(f).resolve()) not in flagged:
                continue
            lines = count_lines(str(f))
            if lines <= self.max_file_lines:
                candidates.append((f, lines, calculate_priority(str(f))))

        candidates.sort(key=lambda x: x[2], reverse=True)

        selected, current_total = [], 0
        for f, lines, score in candidates:
            if current_total + lines <= self.max_total_lines:
                selected.append((f, lines, score))
                current_total += lines
        return selected

    # ------------------------------------------------------------------ review
    def review_files(self, selected_files: List[Tuple[Path, int, int]]) -> List[Dict]:
        """Run holistic AI review. Results are LEADS (NEEDS_REVIEW) that the validator must confirm."""
        findings: List[Dict] = []
        t0 = time.time()
        for idx, (f, lines, score) in enumerate(selected_files, 1):
            try:
                with open(f, 'r', encoding='utf-8', errors='ignore') as fh:
                    content = fh.read()

                key = self._key(content)
                cached = self.cache.get(key)
                if cached is not None:
                    raw = cached
                    self.stats["cached"] += 1
                else:
                    logger.info(f"AI reviewing [{idx}/{len(selected_files)}]: {Path(f).name} ({lines} lines, priority {score})")
                    raw = (self.ai_validator.review_whole_file(str(f), content) or {}).get("findings", [])
                    self.cache[key] = raw
                self.stats["files"] += 1

                for item in raw:
                    line = int(item.get("line", 1) or 1)
                    findings.append({
                        "tool": "ai_file_review",
                        "language": "unknown",
                        "relative_path": str(f),
                        "absolute_path": str(Path(f).resolve()),
                        "line": line,
                        "column": 0,
                        "rule_id": item.get("rule_id", "ai-whole-file"),
                        "severity": str(item.get("severity", "MEDIUM")).upper(),
                        "message": item.get("message", "AI detected potential issue"),
                        "cwe": item.get("cwe", "Unknown"),
                        "owasp": item.get("owasp", "Unknown"),
                        "evidence": _snippet(content, line),
                        # a lead, not a verdict: the strict validator decides TRUE/FALSE positive
                        "ai_verdict": "NEEDS_REVIEW",
                        "ai_confidence": str(item.get("confidence", "MEDIUM")).upper(),
                        "ai_reason": "Found by AI whole-file review (quote verified in file; not yet validated): "
                                     + str(item.get("reason", "")),
                        "ai_remediation": item.get("remediation", ""),
                        "ai_origin": "ai_finder",
                        "review_priority_score": score,
                        "review_lines": lines,
                    })
            except Exception as e:
                logger.error(f"Failed to review {f}: {e}")

        self._save_cache()
        self.stats["found"] = len(findings)
        logger.info(f"AI file review: {self.stats['files']} files ({self.stats['cached']} from cache), "
                    f"{len(findings)} verified lead(s) in {time.time() - t0:.0f}s")
        return findings
