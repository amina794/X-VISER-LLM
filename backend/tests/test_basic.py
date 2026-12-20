import hashlib
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]


def test_frozen_detector_unchanged():
    """The frozen GraphGPS detector must not be modified (hash prefix check)."""
    f = BACKEND / "module2" / "models" / "juliet_v1" / "graphgps_juliet_best.pth"
    assert f.exists(), "frozen detector file missing"
    digest = hashlib.sha256(f.read_bytes()).hexdigest().upper()
    assert digest.startswith("F5894719BE16"), "frozen detector hash changed: " + digest[:12]


def test_model_files_exist():
    models = BACKEND / "data" / "models"
    for name in ("ffipn_model.pth", "graphgps_model.pth", "graph_transformer.pth"):
        assert (models / name).exists(), name + " is missing"


def test_requirements_has_core_packages():
    text = (BACKEND / "requirements.txt").read_text().lower()
    for pkg in ("fastapi", "uvicorn", "torch", "libclang", "transformers", "numpy"):
        assert pkg in text, pkg + " missing from requirements.txt"


def test_backend_api_up_if_running():
    """Runs only when the backend is already started on port 5000."""
    import requests
    try:
        r = requests.get("http://127.0.0.1:5000/openapi.json", timeout=3)
    except Exception:
        pytest.skip("backend not running")
    assert r.status_code == 200
    assert "paths" in r.json()

