"""Unit tests for AppShield v0.5.0 hardware & production readiness modules."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from appshield.auth_store import CURRENT_SCHEMA_VERSION, AuthStoreError, SQLiteAuthStore
from appshield.benchmarks import (
    BenchmarkSample,
    aggregate_benchmark_runs,
    export_benchmark_json,
    format_benchmark_markdown,
    run_local_microbenchmarks,
)
from appshield.key_lifecycle import (
    KeyMetadata,
    KeyRegistry,
    assess_android_keystore_readiness,
    validate_key_registry_integrity,
)
from appshield.licensing import (
    generate_ecdsa_keypair,
    normalize_private_key_b64,
    normalize_public_key_b64,
)
from appshield.play_integrity import check_play_integrity_readiness
from appshield.server_auth import EntitlementRecord, ServerAuthorizationService


@pytest.mark.unit
class TestSQLiteAuthStore:
    def test_migrations_idempotent_and_persistence_across_reopen(
        self, tmp_path: Path
    ) -> None:
        db = tmp_path / "auth.sqlite3"
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()

        with SQLiteAuthStore(db) as store:
            assert store.schema_version() == CURRENT_SCHEMA_VERSION
            assert store.migrate() == CURRENT_SCHEMA_VERSION
            store.upsert_entitlement(
                entitlement_id="ent-1",
                package_name="com.example.app",
                cert_sha256="A" * 64,
                features=["pro", "sync", "pro"],
                expires_at_utc=expires,
            )
            store.store_challenge(
                nonce="nonce-1",
                package_name="com.example.app",
                expires_at_utc=expires,
            )
            store.record_revocation(
                subject_id="key-old", subject_type="key", reason="rotated"
            )
            store.append_audit_event(
                event_type="authorize",
                subject_prefix="entitlement-secret-id",
                outcome="allow",
                reason_code="OK",
            )

        with SQLiteAuthStore(db) as reopened:
            ent = reopened.get_entitlement("ent-1")
            assert ent is not None
            assert ent["cert_sha256"] == "a" * 64
            assert ent["features"] == ["pro", "sync"]
            assert reopened.is_revoked("key-old") is True

            ok, code = reopened.consume_challenge(
                nonce="nonce-1", package_name="com.example.app"
            )
            assert ok is True
            assert code == "NONCE_CONSUMED"

            ok2, code2 = reopened.consume_challenge(
                nonce="nonce-1", package_name="com.example.app"
            )
            assert ok2 is False
            assert code2 == "NONCE_REPLAYED"

            events = reopened.list_audit_events()
            assert len(events) == 1
            assert events[0]["subject_prefix"] == "entitl***"

            integ_ok, integ_msg = reopened.verify_integrity()
            assert integ_ok is True
            assert integ_msg == "ok"

    def test_challenge_package_mismatch_and_expiry(self, tmp_path: Path) -> None:
        now = datetime.now(timezone.utc)
        past = (now - timedelta(seconds=10)).isoformat()
        future = (now + timedelta(seconds=60)).isoformat()
        with SQLiteAuthStore(tmp_path / "c.sqlite3") as store:
            store.store_challenge(
                nonce="n-exp", package_name="com.a", expires_at_utc=past
            )
            store.store_challenge(
                nonce="n-pkg", package_name="com.a", expires_at_utc=future
            )
            assert store.consume_challenge(
                nonce="n-missing", package_name="com.a", now_utc=now
            ) == (False, "NONCE_UNKNOWN")
            assert store.consume_challenge(
                nonce="n-pkg", package_name="com.b", now_utc=now
            ) == (False, "NONCE_PACKAGE_MISMATCH")
            assert store.consume_challenge(
                nonce="n-exp", package_name="com.a", now_utc=now
            ) == (False, "NONCE_EXPIRED")

    def test_online_backup_and_restore(self, tmp_path: Path) -> None:
        src_db = tmp_path / "src.sqlite3"
        backup_db = tmp_path / "backup.sqlite3"
        restored_db = tmp_path / "restored.sqlite3"
        expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()

        with SQLiteAuthStore(src_db) as store:
            store.upsert_entitlement(
                entitlement_id="ent-bak",
                package_name="com.example.bak",
                cert_sha256="b" * 64,
                features=["core"],
                expires_at_utc=expires,
            )
            store.backup_to(backup_db)

        restored = SQLiteAuthStore.restore_from(backup_db, restored_db)
        try:
            ent = restored.get_entitlement("ent-bak")
            assert ent is not None
            assert ent["package_name"] == "com.example.bak"
            assert restored.set_entitlement_revoked(
                "ent-bak", revoked=True, reason="test"
            )
            updated = restored.get_entitlement("ent-bak")
            assert updated is not None and updated["revoked"] is True
        finally:
            restored.close()

        with pytest.raises(AuthStoreError):
            SQLiteAuthStore.restore_from(tmp_path / "missing.sqlite3", tmp_path / "x")

    def test_server_authorization_service_sqlite_restart_and_persistence(
        self, tmp_path: Path
    ) -> None:
        db = tmp_path / "srv_auth.sqlite3"
        priv_path = tmp_path / "srv_priv.pem"
        pub_path = tmp_path / "srv_pub.pem"
        generate_ecdsa_keypair(priv_path, pub_path)
        priv_b64 = normalize_private_key_b64(priv_path.read_text(encoding="utf-8"))
        pub_b64 = normalize_public_key_b64(pub_path.read_text(encoding="utf-8"))
        cert = "c" * 64
        expires = datetime.now(timezone.utc) + timedelta(days=7)

        with SQLiteAuthStore(db) as store1:
            svc1 = ServerAuthorizationService(
                server_private_key_b64=priv_b64,
                server_public_key_b64=pub_b64,
                store=store1,
            )
            ready, details = svc1.readiness_status()
            assert ready is True
            assert details["persistence_mode"] == "sqlite"

            svc1.register_entitlement(
                EntitlementRecord(
                    license_id="lic-sqlite-1",
                    package_name="com.example.sqlite",
                    expected_cert_sha256=cert,
                    expires_at_utc=expires,
                    features=("core", "pro"),
                )
            )
            ch = svc1.issue_challenge()
            code, _ = svc1.authorize(
                {
                    "nonce": ch["nonce"],
                    "license_id": "lic-sqlite-1",
                    "package_name": "com.example.sqlite",
                    "signing_cert_sha256": cert,
                }
            )
            assert code == 200

        # Simulate full service restart with a fresh SQLiteAuthStore handle.
        with SQLiteAuthStore(db) as store2:
            svc2 = ServerAuthorizationService(
                server_private_key_b64=priv_b64,
                server_public_key_b64=pub_b64,
                store=store2,
            )
            hydrated = svc2.get_entitlement("lic-sqlite-1")
            assert hydrated is not None
            assert hydrated.features == ("core", "pro")
            assert hydrated.revoked is False

            # Consumed nonce must stay rejected after restart.
            replay_code, _ = svc2.authorize(
                {
                    "nonce": ch["nonce"],
                    "license_id": "lic-sqlite-1",
                    "package_name": "com.example.sqlite",
                    "signing_cert_sha256": cert,
                }
            )
            assert replay_code == 403

            # Renewal and revocation must persist across restart.
            new_exp = datetime.now(timezone.utc) + timedelta(days=30)
            assert svc2.renew_entitlement(
                "lic-sqlite-1", new_expires_at_utc=new_exp, features=("enterprise",)
            )
            assert svc2.revoke_license("lic-sqlite-1")
            assert len(store2.list_audit_events()) >= 1

        with SQLiteAuthStore(db) as store3:
            svc3 = ServerAuthorizationService(
                server_private_key_b64=priv_b64,
                server_public_key_b64=pub_b64,
                store=store3,
            )
            reloaded = svc3.get_entitlement("lic-sqlite-1")
            assert reloaded is not None
            assert reloaded.features == ("enterprise",)
            assert reloaded.revoked is True


@pytest.mark.unit
class TestKeyLifecycleV050:
    def test_validate_key_registry_integrity_clean_and_issues(self) -> None:
        clean = KeyRegistry(
            keys={
                "k1": KeyMetadata(
                    key_id="k1",
                    role="license_signing",
                    owner="team-a",
                    status="rotated_retired",
                    created_at_utc="2026-01-01T00:00:00Z",
                    public_key_path="/keys/k1.pub.pem",
                ),
                "k2": KeyMetadata(
                    key_id="k2",
                    role="license_signing",
                    owner="team-a",
                    status="active",
                    created_at_utc="2026-02-01T00:00:00Z",
                    public_key_path="/keys/k2.pub.pem",
                    rotated_from_key_id="k1",
                ),
            }
        )
        assert validate_key_registry_integrity(clean) == []

        broken = KeyRegistry(
            keys={
                "bad-id": KeyMetadata(
                    key_id="mismatch",
                    role="unknown_role",
                    owner="BEGIN PRIVATE KEY",
                    status="revoked",
                    created_at_utc="2026-01-01T00:00:00Z",
                    public_key_path="/keys/bad.pem",
                    rotated_from_key_id="missing-parent",
                )
            }
        )
        issues = validate_key_registry_integrity(broken)
        assert len(issues) >= 4

    def test_android_keystore_readiness_is_honest(self) -> None:
        report = assess_android_keystore_readiness()
        assert report["android_keystore_attestation_verified"] is False
        assert report["strongbox_verified"] is False
        assert report["status"] == "REQUIRES_LIVE_DEVICE_ATTESTATION"


@pytest.mark.unit
class TestPlayIntegrityReadinessV050:
    def test_missing_prerequisites_reported(self) -> None:
        report = check_play_integrity_readiness()
        assert report.ready_for_live_api is False
        assert report.is_live_google_verified is False
        assert report.status == "MISSING_EXTERNAL_PREREQUISITES"
        assert "oauth2_or_service_account_token" in report.missing_prerequisites
        assert "expected_cert_sha256" in report.missing_prerequisites

    def test_ready_when_all_prerequisites_present(self) -> None:
        report = check_play_integrity_readiness(
            access_token_configured=True,
            google_cloud_project_number="1234567890",
            play_console_linked=True,
            package_name="com.example.app",
            expected_cert_sha256="ab:" * 31 + "cd",
        )
        assert report.ready_for_live_api is True
        assert report.missing_prerequisites == ()
        assert report.status == "READY_FOR_LIVE_CHECK"
        assert report.is_live_google_verified is False


@pytest.mark.unit
class TestBenchmarksV050:
    def test_aggregate_export_and_markdown(self, tmp_path: Path) -> None:
        summaries = aggregate_benchmark_runs(
            [
                BenchmarkSample(name="op_a", value=10.0),
                BenchmarkSample(name="op_a", value=20.0),
                BenchmarkSample(name="op_a", value=30.0),
            ]
        )
        assert len(summaries) == 1
        assert summaries[0].min_value == 10.0
        assert summaries[0].median_value == 20.0
        assert summaries[0].max_value == 30.0

        md = format_benchmark_markdown(summaries)
        assert "`op_a`" in md
        assert "MEASURED" in md

        out = export_benchmark_json(summaries, tmp_path / "bench.json")
        assert out.is_file()
        assert '"op_a"' in out.read_text(encoding="utf-8")

    def test_run_local_microbenchmarks(self) -> None:
        summaries = run_local_microbenchmarks(iterations=3)
        names = {s.name for s in summaries}
        assert "sqlite_auth_challenge_roundtrip" in names
        assert "play_integrity_payload_eval" in names
        assert "key_registry_integrity_check" in names
        with pytest.raises(ValueError):
            run_local_microbenchmarks(iterations=0)
