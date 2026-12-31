"""aar2uts: Pure-Python Android AAR/JAR inspector and uni-app UTS plugin scaffold generator."""

__version__ = "0.6.0"

from .bridge_audit import audit_bridge_security, run_bridge_audit_to_dir
from .errors import (
    E_ARCHIVE,
    E_ARGUMENT,
    E_IO,
    E_NOT_FOUND,
    E_OUTPUT_EXISTS,
    E_OUTPUT_PARENT,
    E_PARSE,
    Aar2UtsError,
)
from .generator import generate_uts_plugin
from .harmony_audit import audit_harmony_parity, run_harmony_audit_to_dir
from .parser import inspect_archive
from .upgrade import audit_archive_upgrade, run_upgrade_to_dir
from .uts_parity import audit_uts_parity, run_uts_parity_to_dir

__all__ = [
    "__version__",
    "Aar2UtsError",
    "E_ARCHIVE",
    "E_ARGUMENT",
    "E_IO",
    "E_NOT_FOUND",
    "E_OUTPUT_EXISTS",
    "E_OUTPUT_PARENT",
    "E_PARSE",
    "inspect_archive",
    "generate_uts_plugin",
    "audit_archive_upgrade",
    "run_upgrade_to_dir",
    "audit_harmony_parity",
    "run_harmony_audit_to_dir",
    "audit_uts_parity",
    "run_uts_parity_to_dir",
    "audit_bridge_security",
    "run_bridge_audit_to_dir",
]
