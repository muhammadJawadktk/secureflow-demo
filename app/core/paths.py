"""Shared paths and settings."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"
LAB = ROOT / "mcp_lab"
OUT = Path(os.environ.get("SECUREFLOW_OUT", ROOT / "out"))
MODEL = os.environ.get("SECUREFLOW_MODEL", "gemini-4-hydrogen")
MAX_FIX_ATTEMPTS = int(os.environ.get("SECUREFLOW_MAX_ATTEMPTS", "3"))
