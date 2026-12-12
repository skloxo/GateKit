"""Shared pytest fixtures for GateKit."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_gatekit_metrics(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent CLI unit tests from polluting ~/.gemini/gatekit/metrics.jsonl."""
    monkeypatch.setenv("GATEKIT_DISABLE_METRICS", "1")
