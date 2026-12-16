"""
Small helper to load trained Joblib model files safely (cached in memory).

The model files are created by train.py inside the project's `models/` folder.
If a model file is missing or cannot be loaded, the checkers simply continue
with rule-based analysis only.
"""
from __future__ import annotations

import os
import threading

import joblib

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
MODELS_DIR = os.path.join(PROJECT_ROOT, "models")

_cache: dict[str, tuple[float, object]] = {}
_lock = threading.Lock()


def load_model_artifact(filename: str):
    """Load a Joblib artifact from models/ with simple mtime-based caching.

    Returns None when the file does not exist or cannot be loaded.
    """
    path = os.path.join(MODELS_DIR, filename)
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return None

    with _lock:
        cached = _cache.get(path)
        if cached is not None and cached[0] == mtime:
            return cached[1]
        try:
            artifact = joblib.load(path)
        except Exception:
            return None
        _cache[path] = (mtime, artifact)
        return artifact


def positive_class_probability(model, features) -> float | None:
    """Return predict_proba for class 1 (scam/malicious) from a fitted model/pipeline."""
    try:
        proba = model.predict_proba(features)
        classes = list(model.classes_)
        if 1 in classes:
            return float(proba[0][classes.index(1)])
        if "1" in classes:
            return float(proba[0][classes.index("1")])
        return float(proba[0][-1])
    except Exception:
        return None
