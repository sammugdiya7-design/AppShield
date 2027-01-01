"""
AppShield Platform Adapters Package.
Provides pluggable build, staging, and protection pipeline adapters for supported platforms.
"""

from __future__ import annotations

from appshield.adapters.android import (
    APPSHIELD_STANDARD_R8_RULES,
    FORBIDDEN_TEST_KEEP_PATTERNS,
    AndroidPipelineAdapter,
    extract_block,
    extract_release_block,
)
from appshield.adapters.base import (
    AdapterError,
    ConfigurationInspectionError,
    PlatformAdapter,
    PrerequisiteCheck,
    ProjectInspection,
    ProtectionResult,
    RuleStagingError,
    UnsupportedProjectError,
)
from appshield.adapters.flutter import FlutterAndroidAdapter
from appshield.adapters.ios import IosPipelineAdapter
from appshield.adapters.react_native import ReactNativeAndroidAdapter
from appshield.adapters.windows import WindowsPipelineAdapter

__all__ = [
    "APPSHIELD_STANDARD_R8_RULES",
    "FORBIDDEN_TEST_KEEP_PATTERNS",
    "AdapterError",
    "AndroidPipelineAdapter",
    "ConfigurationInspectionError",
    "FlutterAndroidAdapter",
    "IosPipelineAdapter",
    "PlatformAdapter",
    "PrerequisiteCheck",
    "ProjectInspection",
    "ProtectionResult",
    "ReactNativeAndroidAdapter",
    "RuleStagingError",
    "UnsupportedProjectError",
    "WindowsPipelineAdapter",
    "extract_block",
    "extract_release_block",
]
