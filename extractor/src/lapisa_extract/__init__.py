"""Standalone zero-dependency pure-static extractor for ``lapisa.usage-face/v1``."""

from __future__ import annotations

from lapisa_extract.cli import (
    extract_pr_usage_faces,
    extract_usage_face,
    read_diff_file,
    read_git_pr_diff,
    run_pr_command,
)
from lapisa_extract.manifest_diff import ManifestDiffTarget, parse_pr_diff_targets
from lapisa_extract.schema import (
    BATCH_SCHEMA_VERSION,
    DISALLOWED_SOURCE_KEYS,
    SCHEMA_VERSION,
    UsageFaceValidationError,
    build_usage_face_v1,
    compute_content_digest,
    dump_usage_face_v1,
    validate_usage_face_v1,
    write_usage_face_file,
)

__version__ = "0.6.0"

__all__ = [
    "BATCH_SCHEMA_VERSION",
    "DISALLOWED_SOURCE_KEYS",
    "ManifestDiffTarget",
    "SCHEMA_VERSION",
    "UsageFaceValidationError",
    "__version__",
    "build_usage_face_v1",
    "compute_content_digest",
    "dump_usage_face_v1",
    "extract_pr_usage_faces",
    "extract_usage_face",
    "parse_pr_diff_targets",
    "read_diff_file",
    "read_git_pr_diff",
    "run_pr_command",
    "validate_usage_face_v1",
    "write_usage_face_file",
]
