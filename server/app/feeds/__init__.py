"""Vulnerability feed adapters.

Each adapter turns one public source into rows in the source-agnostic
tables (vulnerabilities, vuln_scores, affected_packages). To add or change
a source, write or edit one adapter; nothing else needs to know about it.
"""
from .arch import ArchAdapter
from .base import Adapter
from .debian import DebianAdapter
from .epss import EpssAdapter
from .kev import KevAdapter
from .nvd import NvdAdapter
from .osv import OsvAdapter, RedHatAdapter, UbuntuAdapter


def default_adapters() -> list[Adapter]:
    """All adapters, in the order they run.

    NVD goes first so the bulk of CVEs exist before EPSS (which only
    annotates known CVEs) runs last.
    """
    return [NvdAdapter(), ArchAdapter(), DebianAdapter(), UbuntuAdapter(), RedHatAdapter(),
            OsvAdapter(), KevAdapter(), EpssAdapter()]
