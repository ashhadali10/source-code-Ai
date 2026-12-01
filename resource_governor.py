# secscanner/resource_governor.py
"""Keeps the laptop GPU from overheating during long AI reviews.

Before each LLM request: if the GPU is at/above `gpu_temp_pause` (default 82°C), wait until it is back at
`gpu_temp_resume` (default 75°C), at most `max_pause_seconds` (default 900). The reading is cached for
`sample_seconds` (default 15) so nvidia-smi is not started for every request.
No nvidia-smi -> no pausing. Configurable under `resource_governor:` in config.yaml.

The sensor helpers below (GPU, CPU temperature, free RAM) are also used by `python main.py doctor`.
"""

import logging
import os
import shutil
import subprocess
import threading
import time
import contextlib
from typing import Callable, Dict, Optional

try:                                    # optional dependency (doctor's CPU/RAM readings)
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


# ─────────────────────────────────────────────────────────── governor
class ResourceGovernor:
    def __init__(self, cfg: Optional[Dict] = None, max_workers: int = 1,
                 reader: Optional[Callable[[], Dict]] = None,
                 sleeper: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.time):
        c = cfg or {}
        self.enabled = bool(c.get("enabled", True))
        self.gpu_pause = float(c.get("gpu_temp_pause", 82))
        self.gpu_resume = float(c.get("gpu_temp_resume", 75))
        self.max_pause = float(c.get("max_pause_seconds", 900))
        self.poll = max(0.5, float(c.get("poll_seconds", 3)))              # while paused
        self.sample_every = max(1.0, float(c.get("sample_seconds", 15)))   # while running
        self._reader = reader or read_gpu
        self._sleep, self._clock = sleeper, clock
        self._lock = threading.Lock()                                       # one thread polls, the others wait
        self._last: Dict = {}
        self._last_t = -1e9
        self.stats = {"pauses": 0, "paused_seconds": 0.0, "peak_gpu_temp": None}

    def _temp(self, force: bool = False) -> Optional[float]:
        now = self._clock()
        if force or now - self._last_t >= self.sample_every:
            self._last, self._last_t = (self._reader() or {}), now
        t = self._last.get("gpu_temp")
        if t is not None and (self.stats["peak_gpu_temp"] is None or t > self.stats["peak_gpu_temp"]):
            self.stats["peak_gpu_temp"] = t
        return t

    def wait_until_cool(self, label: str = "") -> float:
        """Block while the GPU is too hot. Returns seconds waited."""
        if not self.enabled:
            return 0.0
        with self._lock:
            t = self._temp()
            if t is None or t < self.gpu_pause:
                return 0.0
            start = self._clock()
            self.stats["pauses"] += 1
            logger.warning(f"⏸  Pausing{(' ' + label) if label else ''}: GPU {t:.0f}°C >= {self.gpu_pause:.0f}°C. "
                           f"Resuming at <= {self.gpu_resume:.0f}°C...")
            while True:
                self._sleep(self.poll)
                t = self._temp(force=True)
                if t is None or t <= self.gpu_resume:
                    break
                if self._clock() - start > self.max_pause:
                    logger.warning(f"Still hot after {self.max_pause:.0f}s - continuing anyway (check cooling / power mode).")
                    break
            waited = self._clock() - start
            self.stats["paused_seconds"] += waited
            logger.info(f"▶  Resumed after {waited:.0f}s (GPU {t}°C)")
            return waited

    @contextlib.contextmanager
    def slot(self):
        """Use around every LLM request (concurrency is already limited by llm.max_workers)."""
        self.wait_until_cool("LLM work")
        yield

    def describe(self) -> str:
        g = self._reader() or {}
        if g.get("gpu_temp") is None:
            return "no GPU sensor (nvidia-smi) - heat pausing is off"
        used, total = g.get("gpu_mem_used"), g.get("gpu_mem_total")
        vram = f", VRAM {used / 1024:.1f}/{total / 1024:.1f} GB" if used is not None and total else ""
        return f"GPU {g['gpu_temp']:.0f}°C{vram}"

    def summary(self) -> Dict:
        out = dict(self.stats)
        out["paused_seconds"] = round(out["paused_seconds"], 1)
        return out
