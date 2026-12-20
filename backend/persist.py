"""
persist.py - tiny disk persistence for X-VISER's in-memory stores.

PersistentDict behaves like a normal dict (nested changes included), but it is restored
from a SQLite file at start-up and saved to disk every ~2 seconds, on exit, and whenever
flush_all() is called. Pickle keeps int keys and types exactly as they were.
"""
import atexit
import hashlib
import pickle
import sqlite3
import threading
import time
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "data" / "xviser_state.db"
_AUTOSAVE_SECONDS = 2.0

_db_lock = threading.RLock()
_registry = []
_started = False
_conn = None


def _connection():
    global _conn
    if _conn is None:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        _conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
        _conn.execute("CREATE TABLE IF NOT EXISTS kv ("
                      "ns TEXT NOT NULL, k BLOB NOT NULL, v BLOB NOT NULL, PRIMARY KEY (ns, k))")
        _conn.commit()
    return _conn


class PersistentDict(dict):
    def __init__(self, name: str):
        super().__init__()
        self.name = name
        self._saved = {}  # pickled key -> md5 of pickled value (= what is on disk)
        with _db_lock:
            rows = _connection().execute("SELECT k, v FROM kv WHERE ns=?", (name,)).fetchall()
            for kb, vb in rows:
                try:
                    k, v = pickle.loads(kb), pickle.loads(vb)
                    dict.__setitem__(self, k, v)
                    self._saved[pickle.dumps(k)] = hashlib.md5(pickle.dumps(v)).digest()
                except Exception as e:
                    print(f"[persist] {name}: skipped one unreadable row ({e})")
            _registry.append(self)
        if len(self):
            print(f"[persist] {name}: restored {len(self)} item(s) from disk")
        _start_autosave()

    def flush(self):
        with _db_lock:
            current = {}
            try:
                for k, v in list(self.items()):
                    vb = pickle.dumps(v)
                    current[pickle.dumps(k)] = (vb, hashlib.md5(vb).digest())
            except Exception as e:  # another thread was changing it - the next flush will catch it
                print(f"[persist] {self.name}: flush skipped ({e})")
                return
            conn = _connection()
            for kb, (vb, h) in current.items():
                if self._saved.get(kb) != h:
                    conn.execute("INSERT OR REPLACE INTO kv (ns, k, v) VALUES (?,?,?)",
                                 (self.name, kb, vb))
                    self._saved[kb] = h
            for kb in [x for x in self._saved if x not in current]:
                conn.execute("DELETE FROM kv WHERE ns=? AND k=?", (self.name, kb))
                del self._saved[kb]
            conn.commit()


def flush_all():
    for d in list(_registry):
        try:
            d.flush()
        except Exception as e:
            print(f"[persist] {d.name}: flush failed ({e})")


def _loop():
    while True:
        time.sleep(_AUTOSAVE_SECONDS)
        flush_all()


def _start_autosave():
    global _started
    if not _started:
        _started = True
        threading.Thread(target=_loop, daemon=True, name="xviser-autosave").start()
        atexit.register(flush_all)