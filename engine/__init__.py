"""SubCracker engine package.

A phased bug-bounty pipeline:

    RECON  ->  DETECT  ->  EXPLOIT

Each phase builds on the artifacts of the previous one.  The public entry
point is :class:`engine.pipeline.Pipeline`, which the CLI (``subcracker.py``)
and the optional web console both drive.
"""

__version__ = "3.0"
__all__ = ["__version__"]
