"""Live progress tracker for scans (M5: Scan Progress and Log Console)."""
import time
import threading

STAGES = [
    ("upload", "Upload and parse"),
    ("detect", "Vulnerability detection"),
    ("highlight", "Risk highlights"),
    ("validate", "Exploit validation (KLEE)"),
    ("patch", "Patch generation (LLM)"),
    ("save", "Saving results"),
]
WEIGHTS = {
    "fast": {"upload": 10, "detect": 55, "highlight": 25, "validate": 0, "patch": 0, "save": 10},
    "standard": {"upload": 5, "detect": 25, "highlight": 10, "validate": 50, "patch": 0, "save": 10},
    "deep": {"upload": 4, "detect": 10, "highlight": 4, "validate": 22, "patch": 55, "save": 5},
}
BASE_SECONDS = {"fast": 6, "standard": 45, "deep": 240}
TERMINAL = ("completed", "failed", "cancelled")


class ScanCancelled(Exception):
    pass


class _Job:
    def __init__(self, job_id, owner, file_name, mode):
        self.job_id = job_id
        self.owner = owner
        self.file_name = file_name
        self.mode = mode if mode in WEIGHTS else "fast"
        self.size_bytes = 0
        self.status = "running"
        self.started = time.time()
        self.ended = None
        self.paused = False
        self.pause_started = None
        self.paused_total = 0.0
        self.cancel = False
        self.stages = {k: {"key": k, "label": l, "status": "pending", "frac": 0.0, "detail": ""} for k, l in STAGES}
        if self.mode == "fast":
            self.stages["validate"].update(status="skipped", detail="Not run in Fast mode")
        if self.mode in ("fast", "standard"):
            self.stages["patch"].update(status="skipped", detail="Deep mode only")
        self.logs = []
        self.scan_id = None
        self.error = None
        self.partial = False

    def elapsed(self):
        end = self.ended or (self.pause_started if self.paused and self.pause_started else time.time())
        return max(0.0, end - self.started - self.paused_total)

    def progress(self):
        if self.status == "completed":
            return 100.0
        w = WEIGHTS[self.mode]
        total = float(sum(w.values()))
        acc = 0.0
        for k, st in self.stages.items():
            if st["status"] in ("done", "skipped"):
                f = 1.0
            elif st["status"] == "running":
                f = st["frac"]
            else:
                f = 0.0
            acc += w[k] * f
        return round(100.0 * acc / total, 1)

    def eta(self):
        if self.status in TERMINAL:
            return None
        p = self.progress()
        el = self.elapsed()
        if p >= 10:
            return round(el * (100.0 - p) / p, 1)
        est = BASE_SECONDS.get(self.mode, 30) + (self.size_bytes / 1024.0) * 0.02
        return round(max(est - el, 3.0), 1)


class ProgressTracker:
    def __init__(self):
        self.jobs = {}
        self.lock = threading.RLock()

    def _get(self, job_id):
        return self.jobs.get(job_id)

    def start(self, job_id, owner, file_name, mode):
        with self.lock:
            job = _Job(job_id, owner, file_name, mode)
            self.jobs[job_id] = job
            if len(self.jobs) > 25:
                oldest = sorted(self.jobs.values(), key=lambda j: j.started)[: len(self.jobs) - 25]
                for j in oldest:
                    self.jobs.pop(j.job_id, None)
        self.log(job_id, "Scan job created (mode: %s)" % job.mode)

    def set_size(self, job_id, size_bytes):
        job = self._get(job_id)
        if job:
            job.size_bytes = size_bytes

    def log(self, job_id, msg, level="INFO"):
        job = self._get(job_id)
        if job:
            with self.lock:
                job.logs.append({"i": len(job.logs), "t": round(time.time() - job.started, 1), "level": level, "msg": msg})

    def begin(self, job_id, key, detail=""):
        job = self._get(job_id)
        if job:
            with self.lock:
                job.stages[key].update(status="running", frac=0.0, detail=detail)

    def update(self, job_id, key, frac, detail=None):
        job = self._get(job_id)
        if job:
            with self.lock:
                job.stages[key]["frac"] = max(0.0, min(1.0, frac))
                if detail is not None:
                    job.stages[key]["detail"] = detail

    def finish(self, job_id, key, detail="", status="done"):
        job = self._get(job_id)
        if job:
            with self.lock:
                job.stages[key].update(status=status, frac=1.0, detail=detail)

    def checkpoint(self, job_id):
        """Called between steps: stops the scan if cancelled, waits while paused."""
        job = self._get(job_id)
        if not job:
            return
        while True:
            with self.lock:
                if job.cancel:
                    raise ScanCancelled()
                paused = job.paused
            if not paused:
                return
            time.sleep(0.3)

    def complete(self, job_id, scan_id, partial=False):
        job = self._get(job_id)
        if job:
            with self.lock:
                job.status = "completed"
                job.ended = time.time()
                job.scan_id = scan_id
                job.partial = bool(partial)
            self.log(job_id, "Scan finished" + (" (partial results saved)" if partial else ""))

    def cancelled(self, job_id):
        job = self._get(job_id)
        if job:
            with self.lock:
                job.status = "cancelled"
                job.ended = time.time()
                for st in job.stages.values():
                    if st["status"] == "running":
                        st["status"] = "cancelled"
            self.log(job_id, "Scan stopped by the user", "WARN")

    def fail(self, job_id, error):
        job = self._get(job_id)
        if job:
            with self.lock:
                job.status = "failed"
                job.ended = time.time()
                job.error = str(error)
                for st in job.stages.values():
                    if st["status"] == "running":
                        st["status"] = "failed"
            self.log(job_id, "Scan failed: %s" % error, "ERROR")

    def control(self, job_id, owner, action):
        job = self._get(job_id)
        if not job or (owner and job.owner and job.owner != owner):
            return False, "Unknown scan job"
        if job.status in TERMINAL:
            return False, "The scan has already ended"
        now = time.time()
        if action == "pause":
            if job.mode != "deep":
                return False, "Pause is available for Deep scans only"
            with self.lock:
                if job.paused:
                    return False, "Already paused"
                job.paused = True
                job.pause_started = now
                job.status = "paused"
            self.log(job_id, "Pause requested - the scan waits after the current step", "WARN")
            return True, "Paused"
        if action == "resume":
            with self.lock:
                if not job.paused:
                    return False, "The scan is not paused"
                job.paused = False
                job.paused_total += now - (job.pause_started or now)
                job.pause_started = None
                job.status = "running"
            self.log(job_id, "Scan resumed")
            return True, "Resumed"
        if action == "cancel":
            with self.lock:
                if job.paused:
                    job.paused = False
                    job.paused_total += now - (job.pause_started or now)
                    job.pause_started = None
                    job.status = "running"
                job.cancel = True
            self.log(job_id, "Stop requested - the scan ends after the current step", "WARN")
            return True, "Stop requested"
        return False, "Unknown action"

    def snapshot(self, job_id, owner, since=0):
        job = self._get(job_id)
        if not job or (owner and job.owner and job.owner != owner):
            return None
        with self.lock:
            since = max(0, int(since or 0))
            return {
                "job_id": job.job_id,
                "status": job.status,
                "mode": job.mode,
                "file_name": job.file_name,
                "progress": job.progress(),
                "elapsed_seconds": round(job.elapsed(), 1),
                "eta_seconds": job.eta(),
                "stages": [dict(job.stages[k]) for k, _ in STAGES],
                "logs": job.logs[since:],
                "next": len(job.logs),
                "scan_id": job.scan_id,
                "partial": job.partial,
                "error": job.error,
                "cancel_requested": job.cancel,
            }


tracker = ProgressTracker()
