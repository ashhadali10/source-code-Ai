# secscanner/resource_governor.py
"""Keeps a laptop cool and responsive during long scans.

What it does
  * Reads GPU temperature / VRAM (nvidia-smi), CPU temperature, free RAM and load.
  * Pauses LLM work when the GPU or CPU is too hot (or RAM is nearly full) and resumes when it has cooled down
    (hysteresis: pause at `*_temp_pause`, resume at `*_temp_resume`).
  * Lowers the number of parallel LLM requests when the machine is getting warm or short on RAM.
  * Records peak temperatures, number of pauses and paused time for the scan summary.

Everything is optional: no nvidia-smi / psutil / sensors -> that reading is simply skipped.
All thresholds are configurable under `resource_governor:` in config.yaml.
"""

import contextlib
import logging
import os
import shutil
import subprocess
import threading
import time
from typing import Callable, Dict, Optional

try:                                    # optional dependency
    import psutil  # type: ignore
except Exception:                       # pragma: no cover
    psutil = None

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────── sensors
def _num(text: str) -> Optional[float]:
    try:
        return float(str(text).strip())
    except (TypeError, ValueError):
        return None


def read_gpu() -> Dict[str, Optional[float]]:
    """NVIDIA GPU via nvidia-smi (no Python dependency). Returns {} when unavailable."""
    exe = shutil.which("nvidia-smi")
    if not exe:
        return {}
    try:
        out = subprocess.run(
            [exe, "--query-gpu=temperature.gpu,memory.used,memory.total,utilization.gpu,power.draw,power.limit",
             "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=4).stdout.strip().splitlines()
        if not out:
            return {}
        t, used, total, util, pw, pl = (out[0].split(",") + [""] * 6)[:6]
        return {"gpu_temp": _num(t), "gpu_mem_used": _num(used), "gpu_mem_total": _num(total),
                "gpu_util": _num(util), "gpu_power": _num(pw), "gpu_power_limit": _num(pl)}
    except Exception:
        return {}


def read_cpu_temp() -> Optional[float]:
    """Hottest CPU package/core reading, in Celsius."""
    try:
        if psutil is not None and hasattr(psutil, "sensors_temperatures"):
            temps = psutil.sensors_temperatures() or {}
            best = None
            for name in ("coretemp", "k10temp", "zenpower", "cpu_thermal", "acpitz"):
                for entry in temps.get(name, []):
                    if entry.current is not None and (best is None or entry.current > best):
                        best = entry.current
                if best is not None:
                    return float(best)
    except Exception:
        pass
    try:                                                      # fallback: thermal zones
        best = None
        base = "/sys/class/thermal"
        for zone in os.listdir(base):
            if not zone.startswith("thermal_zone"):
                continue
            try:
                ztype = open(f"{base}/{zone}/type").read().strip()
                if ztype not in ("x86_pkg_temp", "cpu-thermal", "acpitz", "soc_thermal"):
                    continue
                val = float(open(f"{base}/{zone}/temp").read().strip()) / 1000.0
                best = val if best is None or val > best else best
            except Exception:
                continue
        return best
    except Exception:
        return None


def read_ram_free_mb() -> Optional[float]:
    try:
        if psutil is not None:
            return psutil.virtual_memory().available / 1048576.0
        for line in open("/proc/meminfo"):
            if line.startswith("MemAvailable:"):
                return float(line.split()[1]) / 1024.0
    except Exception:
        pass
    return None


def read_all() -> Dict[str, Optional[float]]:
    s: Dict[str, Optional[float]] = dict(read_gpu())
    s["cpu_temp"] = read_cpu_temp()
    s["ram_free_mb"] = read_ram_free_mb()
    try:
        s["load"] = os.getloadavg()[0] / max(1, os.cpu_count() or 1)
    except Exception:
        s["load"] = None
    return s


# ─────────────────────────────────────────────────────────── governor
class ResourceGovernor:
    def __init__(self, cfg: Optional[Dict] = None, max_workers: int = 2,
                 reader: Optional[Callable[[], Dict]] = None,
                 sleeper: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.time):
        c = cfg or {}
        self.enabled = bool(c.get("enabled", True))
        self.gpu_pause = float(c.get("gpu_temp_pause", 82))
        self.gpu_resume = float(c.get("gpu_temp_resume", 75))
        self.cpu_pause = float(c.get("cpu_temp_pause", 92))
        self.cpu_resume = float(c.get("cpu_temp_resume", 82))
        self.min_free_ram_mb = float(c.get("min_free_ram_mb", 2500))
        self.max_pause = float(c.get("max_pause_seconds", 900))
        self.poll = max(0.5, float(c.get("poll_seconds", 3)))
        self.max_workers = max(1, int(max_workers))
        self._reader = reader or read_all
        self._sleep = sleeper
        self._clock = clock

        self._cond = threading.Condition()
        self._pause_lock = threading.Lock()
        self._active = 0
        self._limit = self.max_workers
        self._last_t = -1e9
        self._last: Dict = {}
        self._warned_at = -1e9
        self.stats = {"pauses": 0, "paused_seconds": 0.0, "peak_gpu_temp": None, "peak_cpu_temp": None,
                      "min_ram_free_mb": None, "throttled_calls": 0}

    # ---- readings
    def sample(self, force: bool = False) -> Dict:
        now = self._clock()
        with self._cond:
            if not force and now - self._last_t < self.poll:
                return self._last
        s = self._reader() or {}
        with self._cond:
            self._last, self._last_t = s, now
            for key, stat in (("gpu_temp", "peak_gpu_temp"), ("cpu_temp", "peak_cpu_temp")):
                v = s.get(key)
                if v is not None and (self.stats[stat] is None or v > self.stats[stat]):
                    self.stats[stat] = v
            r = s.get("ram_free_mb")
            if r is not None and (self.stats["min_ram_free_mb"] is None or r < self.stats["min_ram_free_mb"]):
                self.stats["min_ram_free_mb"] = r
        return s

    def _hot_reason(self, s: Dict) -> Optional[str]:
        g, c, r = s.get("gpu_temp"), s.get("cpu_temp"), s.get("ram_free_mb")
        if g is not None and g >= self.gpu_pause:
            return f"GPU {g:.0f}°C >= {self.gpu_pause:.0f}°C"
        if c is not None and c >= self.cpu_pause:
            return f"CPU {c:.0f}°C >= {self.cpu_pause:.0f}°C"
        if r is not None and r < self.min_free_ram_mb * 0.6:
            return f"free RAM {r:.0f} MB is critically low"
        return None

    def _cooled(self, s: Dict) -> bool:
        g, c, r = s.get("gpu_temp"), s.get("cpu_temp"), s.get("ram_free_mb")
        if g is not None and g > self.gpu_resume:
            return False
        if c is not None and c > self.cpu_resume:
            return False
        if r is not None and r < self.min_free_ram_mb:
            return False
        return True

    def _compute_limit(self, s: Dict) -> int:
        """Fewer parallel LLM requests when the machine is getting warm or RAM is tight."""
        g, c, r = s.get("gpu_temp"), s.get("cpu_temp"), s.get("ram_free_mb")
        if (g is not None and g >= self.gpu_pause - 6) or (c is not None and c >= self.cpu_pause - 8) \
                or (r is not None and r < self.min_free_ram_mb * 1.5):
            return 1
        return self.max_workers

    # ---- public API
    def wait_until_cool(self, label: str = "") -> float:
        """Block while the machine is too hot. Returns seconds waited."""
        if not self.enabled:
            return 0.0
        with self._pause_lock:                          # one thread polls, the others wait here
            s = self.sample(force=True)
            reason = self._hot_reason(s)
            if not reason:
                return 0.0
            start = self._clock()
            self.stats["pauses"] += 1
            logger.warning(f"⏸  Pausing{(' ' + label) if label else ''}: {reason}. Resuming when GPU <= {self.gpu_resume:.0f}°C "
                           f"and CPU <= {self.cpu_resume:.0f}°C...")
            while True:
                self._sleep(self.poll)
                s = self.sample(force=True)
                if self._cooled(s):
                    break
                if self._clock() - start > self.max_pause:
                    logger.warning(f"Still hot after {self.max_pause:.0f}s - continuing anyway (check cooling / power mode).")
                    break
            waited = self._clock() - start
            self.stats["paused_seconds"] += waited
            logger.info(f"▶  Resumed after {waited:.0f}s (GPU {s.get('gpu_temp')}°C, CPU {s.get('cpu_temp')}°C)")
            return waited

    @contextlib.contextmanager
    def slot(self):
        """Use around every LLM request: waits while hot, and enforces the current concurrency limit."""
        if not self.enabled:
            yield
            return
        self.wait_until_cool("LLM work")
        with self._cond:
            while True:
                self._limit = self._compute_limit(self.sample())
                if self._active < self._limit:
                    break
                self.stats["throttled_calls"] += 1
                self._cond.wait(timeout=self.poll)
            self._active += 1
        try:
            yield
        finally:
            with self._cond:
                self._active -= 1
                self._cond.notify_all()

    # ---- reporting
    def describe(self) -> str:
        s = self.sample(force=True)
        bits = []
        if s.get("gpu_temp") is not None:
            used, total = s.get("gpu_mem_used"), s.get("gpu_mem_total")
            vram = f", VRAM {used / 1024:.1f}/{total / 1024:.1f} GB" if used is not None and total else ""
            bits.append(f"GPU {s['gpu_temp']:.0f}°C{vram}")
        if s.get("cpu_temp") is not None:
            bits.append(f"CPU {s['cpu_temp']:.0f}°C")
        if s.get("ram_free_mb") is not None:
            bits.append(f"RAM free {s['ram_free_mb'] / 1024:.1f} GB")
        return " | ".join(bits) or "no sensors available"

    def summary(self) -> Dict:
        out = dict(self.stats)
        out["paused_seconds"] = round(out["paused_seconds"], 1)
        return out
