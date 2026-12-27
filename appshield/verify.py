"""
AppShield Empirical Verification Engine (Compatibility Facade).

Implementation is organized under `appshield.verification`, `appshield.verify_policy`,
and `appshield.verify_formatters`. Public imports and monkeypatchable helper bindings
are preserved here for backward compatibility.
"""

from __future__ import annotations

from appshield.aab import (
    inspect_aab,
    inspect_aab_dex,
    inspect_aab_dex_raw_strings,
    inspect_aab_dex_vault_evidence,
)
from appshield.dex import (
    inspect_apk_dex,
    inspect_apk_dex_raw_strings,
    inspect_apk_dex_vault_evidence,
)
from appshield.mapping import parse_r8_mapping
from appshield.signing import (
    find_apksigner,
    find_jarsigner,
    find_zipalign,
    verify_aab_signature,
    verify_apk_signature,
    verify_zipalign,
)
from appshield.verification import (
    DEFAULT_SENSITIVE_PATTERNS,
    FIXTURE_TEST_STRINGS,
    STANDARD_DISCLAIMER,
    ObjectiveCheckResult,
    OutcomeType,
    StatusType,
    VerificationEngine,
    VerificationReport,
)
from appshield.verification.artifact_checks import _is_aab_artifact
from appshield.verification.dex_checks import (
    OBFUSCATED_SHORT_DESCRIPTOR_REGEX,
    STANDARD_LIBRARY_DESCRIPTOR_PREFIXES,
    _descriptor_to_class_name,
    _is_obfuscated_or_app_descriptor,
)
from appshield.verify_formatters import (
    export_report_json,
    format_report_markdown,
    format_report_terminal,
)
from appshield.verify_policy import (
    VerificationPolicyResult,
    evaluate_verification_policy,
)

__all__ = [
    "DEFAULT_SENSITIVE_PATTERNS",
    "FIXTURE_TEST_STRINGS",
    "OBFUSCATED_SHORT_DESCRIPTOR_REGEX",
    "STANDARD_DISCLAIMER",
    "STANDARD_LIBRARY_DESCRIPTOR_PREFIXES",
    "ObjectiveCheckResult",
    "OutcomeType",
    "StatusType",
    "VerificationEngine",
    "VerificationPolicyResult",
    "VerificationReport",
    "_descriptor_to_class_name",
    "_is_aab_artifact",
    "_is_obfuscated_or_app_descriptor",
    "evaluate_verification_policy",
    "export_report_json",
    "find_apksigner",
    "find_jarsigner",
    "find_zipalign",
    "format_report_markdown",
    "format_report_terminal",
    "inspect_aab",
    "inspect_aab_dex",
    "inspect_aab_dex_raw_strings",
    "inspect_aab_dex_vault_evidence",
    "inspect_apk_dex",
    "inspect_apk_dex_raw_strings",
    "inspect_apk_dex_vault_evidence",
    "parse_r8_mapping",
    "verify_aab_signature",
    "verify_apk_signature",
    "verify_zipalign",
]
