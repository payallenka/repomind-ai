"""Vercel entrypoint: Vercel's FastAPI support serves the `app` found here as one function."""
from repomind.api import app

__all__ = ["app"]
