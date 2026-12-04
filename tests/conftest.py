"""Shared fixtures. Tests never touch Azure or the user's config/settings.yaml."""

import copy
from pathlib import Path

import pytest
import yaml

from tfs_builder import state

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_CONFIG = ROOT / "config" / "settings.yaml.example"


@pytest.fixture(scope="session")
def _example_config():
    with open(EXAMPLE_CONFIG, encoding="utf-8") as f:
        return yaml.safe_load(f)


@pytest.fixture
def example_config(_example_config):
    """A fresh copy of settings.yaml.example (raw, before defaults are applied)."""
    return copy.deepcopy(_example_config)


@pytest.fixture
def config(example_config):
    """settings.yaml.example with apply_config_defaults() applied."""
    from tfs_builder.config import apply_config_defaults
    assert apply_config_defaults(example_config)
    return example_config


@pytest.fixture
def dry_run(monkeypatch):
    monkeypatch.setattr(state, "DRY_RUN", True)
