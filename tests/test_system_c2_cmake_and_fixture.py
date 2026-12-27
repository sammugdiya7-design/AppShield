"""
System C2 Regression Tests:
  - Deterministic CMake variable resolution (`find_library`, `set`)
  - Conservative preservation of unresolved dynamic CMake expressions
  - End-to-end offline discovery on `tests/fixtures/native_jni_sample`
"""

from __future__ import annotations

from pathlib import Path

import pytest

from appshield.config import NativeProtectionConfig, load_config
from appshield.native_discovery import discover_native_project, parse_cmake_project

pytestmark = pytest.mark.unit


def test_cmake_resolves_deterministic_find_library_and_set_variables(
    tmp_path: Path,
) -> None:
    cm = tmp_path / "CMakeLists.txt"
    cm.write_text(
        """
cmake_minimum_required(VERSION 3.22.1)
set(CORE_SRCS a.cpp b.cpp)
add_library(demo SHARED ${CORE_SRCS})
find_library(log-lib log)
target_link_libraries(demo ${log-lib})
""",
        encoding="utf-8",
    )
    res = parse_cmake_project(cm, project_root=tmp_path)
    assert res.shared_targets == ("demo",)
    assert res.found_libraries == ("log",)
    assert res.linked_libraries == ("log",)
    assert {(p.name) for p in res.source_files} == {"a.cpp", "b.cpp"}
    assert res.unresolved_expressions == ()
    assert res.has_unresolved is False


def test_cmake_keeps_unknown_env_genex_and_glob_unresolved(
    tmp_path: Path,
) -> None:
    cm = tmp_path / "CMakeLists.txt"
    cm.write_text(
        """
add_library(demo SHARED ${UNBOUND_SRC})
target_link_libraries(demo $ENV{EXT_LIB} $<TARGET_OBJECTS:obj>)
""",
        encoding="utf-8",
    )
    res = parse_cmake_project(cm, project_root=tmp_path)
    assert res.has_unresolved is True
    assert any("UNBOUND_SRC" in item for item in res.unresolved_expressions)
    assert any("EXT_LIB" in item for item in res.unresolved_expressions)
    assert any("TARGET_OBJECTS" in item for item in res.unresolved_expressions)


def test_discover_native_jni_sample_fixture_cleanly() -> None:
    proj = Path(__file__).resolve().parent / "fixtures" / "native_jni_sample"
    cfg = load_config(proj / "appshield.yaml")
    rep = discover_native_project(
        proj,
        native_config=NativeProtectionConfig(
            enabled=cfg.native_protection.enabled,
            mode=cfg.native_protection.mode,
            abis=cfg.native_protection.abis,
        ),
    )
    assert rep.included_modules == (":app",)
    assert rep.excluded_modules == ()
    assert rep.uncovered_modules == ()
    assert rep.abis_discovered == ("arm64-v8a", "x86_64")
    assert rep.unresolved_configuration == ()
    assert rep.coverage_status == "complete"
    assert "NOT been transformed or protected" in rep.status_note
