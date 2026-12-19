"""Integration and regression tests for AppShield v0.3.0 (Systems T–Y)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from appshield.cli import main as cli_main
from appshield.key_lifecycle import (
    KeyLifecycleError,
    KeyRegistry,
    assess_hardware_backed_keystore,
    load_key_registry,
    register_public_key,
    revoke_key,
    rotate_ecdsa_keypair,
    save_key_registry,
)
from appshield.licensing import (
    generate_ecdsa_keypair,
    inspect_license_status,
    renew_signed_license,
    sign_license,
    verify_signed_license_text,
)
from appshield.play_integrity import (
    GooglePlayIntegrityClient,
    PlayIntegrityError,
    PlayIntegrityEvaluation,
    PlayIntegrityPolicy,
    evaluate_play_integrity_payload,
)
from appshield.server_auth import (
    AuthorizationPolicy,
    EntitlementRecord,
    ReferenceAuthorizationServer,
    ServerAuthorizationService,
    evaluate_outage_fallback,
    verify_server_authorization_response,
)
from appshield.verify import (
    VerificationPolicyResult as ReexportedPolicyResult,
)
from appshield.verify import (
    evaluate_verification_policy as reexported_eval_policy,
)
from appshield.verify import (
    export_report_json as reexported_export_json,
)
from appshield.verify import (
    format_report_markdown as reexported_format_md,
)
from appshield.verify import (
    format_report_terminal as reexported_format_term,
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


def _http_json(
    url: str, *, method: str = "GET", payload: dict[str, Any] | None = None
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# System T — Production authorization architecture
# ---------------------------------------------------------------------------


@pytest.mark.jvm
def test_reference_auth_server_health_ready_limits_and_audit_redaction(
    tmp_path: Path,
) -> None:
    priv_p = tmp_path / "srv_priv.pem"
    pub_p = tmp_path / "srv_pub.pem"
    generate_ecdsa_keypair(priv_p, pub_p)
    priv_b64 = priv_p.read_text(encoding="utf-8")
    pub_b64 = pub_p.read_text(encoding="utf-8")

    cert_sha = "a" * 64
    svc = ServerAuthorizationService(
        server_private_key_b64=priv_b64,
        server_public_key_b64=pub_b64,
        policy=AuthorizationPolicy(
            outage_behavior="grace_window",
            allow_offline_grace_seconds=120,
            max_request_bytes=4096,
            rate_limit_per_minute=20,
        ),
    )
    svc.register_entitlement(
        EntitlementRecord(
            license_id="lic-v030-secret-12345",
            package_name="com.appshield.prodtest",
            expected_cert_sha256=cert_sha,
            expires_at_utc=datetime.now(timezone.utc) + timedelta(days=30),
        )
    )

    with ReferenceAuthorizationServer(svc) as srv:
        code_h, health = _http_json(f"{srv.base_url}/v1/health")
        assert code_h == 200
        assert health["is_reference_server_only"] is True
        assert health["status"] == "ok"

        code_r, ready = _http_json(f"{srv.base_url}/v1/ready")
        assert code_r == 200
        assert ready["ready"] is True

        code_c, ch = _http_json(
            f"{srv.base_url}/v1/challenge", method="POST", payload={}
        )
        assert code_c == 200
        nonce = ch["nonce"]

        code_a, auth_env = _http_json(
            f"{srv.base_url}/v1/authorize",
            method="POST",
            payload={
                "nonce": nonce,
                "license_id": "lic-v030-secret-12345",
                "package_name": "com.appshield.prodtest",
                "signing_cert_sha256": cert_sha,
            },
        )
        assert code_a == 200
        status, parsed, _ = verify_server_authorization_response(
            json.dumps(auth_env),
            server_public_key_b64=pub_b64,
            expected_nonce=nonce,
            expected_package_name="com.appshield.prodtest",
        )
        assert status == "AUTHORIZED"
        assert parsed is not None

        # Oversized request rejected with 413
        code_big, err_big = _http_json(
            f"{srv.base_url}/v1/authorize",
            method="POST",
            payload={"blob": "x" * 5000},
        )
        assert code_big == 413
        assert err_big["error"] == "payload_too_large"

    # Audit log redacts full license_id
    events = svc.audit_events()
    assert len(events) == 1
    assert events[0]["decision"] == "AUTHORIZED"
    assert "lic-v030-secret-12345" not in json.dumps(events[0])
    assert events[0]["license_id_prefix"].startswith("lic-v0")


@pytest.mark.unit
def test_outage_fallback_policy_fail_closed_vs_grace_window() -> None:
    now = datetime.now(timezone.utc)
    recent = now - timedelta(seconds=30)
    stale = now - timedelta(seconds=300)

    strict = AuthorizationPolicy(outage_behavior="fail_closed")
    allow, code = evaluate_outage_fallback(recent, policy=strict, now_utc=now)
    assert allow is False
    assert code == "SERVER_UNAVAILABLE_FAIL_CLOSED"

    grace = AuthorizationPolicy(
        outage_behavior="grace_window", allow_offline_grace_seconds=60
    )
    allow_g, code_g = evaluate_outage_fallback(recent, policy=grace, now_utc=now)
    assert allow_g is True
    assert code_g == "OFFLINE_GRACE_WINDOW_ACTIVE"

    allow_exp, code_exp = evaluate_outage_fallback(stale, policy=grace, now_utc=now)
    assert allow_exp is False
    assert code_exp == "OFFLINE_GRACE_WINDOW_EXPIRED"


# ---------------------------------------------------------------------------
# System U — Google Play Integrity server-side policy & client interface
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_play_integrity_payload_evaluation_policies() -> None:
    now = datetime.now(timezone.utc)
    cert_sha = "b" * 64
    valid_payload = {
        "requestDetails": {
            "requestPackageName": "com.appshield.prodtest",
            "nonce": "nonce-xyz",
            "timestampMillis": int(now.timestamp() * 1000),
        },
        "appIntegrity": {
            "appRecognitionVerdict": "PLAY_RECOGNIZED",
            "packageName": "com.appshield.prodtest",
            "certificateSha256Digest": [cert_sha],
        },
        "deviceIntegrity": {"deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"]},
        "accountDetails": {"appLicensingVerdict": "LICENSED"},
    }
    res = evaluate_play_integrity_payload(
        valid_payload,
        expected_package_name="com.appshield.prodtest",
        expected_cert_sha256=cert_sha,
        expected_nonce="nonce-xyz",
        now_utc=now,
        is_live_google_verified=False,
    )
    assert res.passed is True
    assert res.is_live_google_verified is False

    # Unrecognized app or basic-only device fails closed
    bad_dev = {
        **valid_payload,
        "deviceIntegrity": {"deviceRecognitionVerdict": ["MEETS_BASIC_INTEGRITY"]},
    }
    res_bad = evaluate_play_integrity_payload(
        bad_dev,
        expected_package_name="com.appshield.prodtest",
        expected_cert_sha256=cert_sha,
        expected_nonce="nonce-xyz",
        now_utc=now,
    )
    assert res_bad.passed is False
    assert res_bad.reason_code == "PLAY_INTEGRITY_DEVICE_FAILED"

    # Unconfigured Google client fails closed without fabricating responses
    client = GooglePlayIntegrityClient()
    unconf = client.decode_and_evaluate(
        integrity_token="opaque-token",
        expected_package_name="com.appshield.prodtest",
        expected_cert_sha256=cert_sha,
        expected_nonce="nonce-xyz",
        policy=PlayIntegrityPolicy(),
        now_utc=now,
    )
    assert unconf.passed is False
    assert unconf.reason_code == "PLAY_INTEGRITY_VERIFIER_NOT_CONFIGURED"
    assert unconf.is_live_google_verified is False


@pytest.mark.jvm
def test_server_auth_enforces_play_integrity_verifier_and_readiness(
    tmp_path: Path,
) -> None:
    priv_p = tmp_path / "srv_priv.pem"
    pub_p = tmp_path / "srv_pub.pem"
    generate_ecdsa_keypair(priv_p, pub_p)
    cert_sha = "c" * 64

    class _StubVerifier:
        def decode_and_evaluate(
            self,
            *,
            integrity_token: str,
            expected_package_name: str,
            expected_cert_sha256: str,
            expected_nonce: str,
            policy: PlayIntegrityPolicy,
            now_utc: datetime | None = None,
        ) -> PlayIntegrityEvaluation:
            if integrity_token == "good-token":
                return PlayIntegrityEvaluation(
                    passed=True,
                    reason_code="OK",
                    is_live_google_verified=False,
                )
            return PlayIntegrityEvaluation(
                passed=False,
                reason_code="PLAY_INTEGRITY_DEVICE_FAILED",
                is_live_google_verified=False,
            )

    svc_missing = ServerAuthorizationService(
        server_private_key_b64=priv_p.read_text(encoding="utf-8"),
        server_public_key_b64=pub_p.read_text(encoding="utf-8"),
        require_play_integrity=True,
    )
    ready_m, _ = svc_missing.readiness_status()
    assert ready_m is False

    svc = ServerAuthorizationService(
        server_private_key_b64=priv_p.read_text(encoding="utf-8"),
        server_public_key_b64=pub_p.read_text(encoding="utf-8"),
        require_play_integrity=True,
        play_integrity_verifier=_StubVerifier(),
    )
    ready_ok, _ = svc.readiness_status()
    assert ready_ok is True
    svc.register_entitlement(
        EntitlementRecord(
            license_id="lic-pi-1",
            package_name="com.appshield.pi",
            expected_cert_sha256=cert_sha,
            expires_at_utc=datetime.now(timezone.utc) + timedelta(days=10),
        )
    )
    n1 = svc.issue_challenge()["nonce"]
    code_ok, resp_ok = svc.authorize(
        {
            "nonce": n1,
            "license_id": "lic-pi-1",
            "package_name": "com.appshield.pi",
            "signing_cert_sha256": cert_sha,
            "play_integrity_token": "good-token",
        }
    )
    assert code_ok == 200
    status_ok, _, _ = verify_server_authorization_response(
        json.dumps(resp_ok),
        server_public_key_b64=pub_p.read_text(encoding="utf-8"),
        expected_nonce=n1,
        expected_package_name="com.appshield.pi",
    )
    assert status_ok == "AUTHORIZED"

    n2 = svc.issue_challenge()["nonce"]
    code_den, _ = svc.authorize(
        {
            "nonce": n2,
            "license_id": "lic-pi-1",
            "package_name": "com.appshield.pi",
            "signing_cert_sha256": cert_sha,
            "play_integrity_token": "bad-token",
        }
    )
    assert code_den == 403


# ---------------------------------------------------------------------------
# System V & W — Key lifecycle & licensing reliability
# ---------------------------------------------------------------------------


@pytest.mark.jvm
def test_key_lifecycle_register_rotate_revoke_and_cli(tmp_path: Path) -> None:
    priv1 = tmp_path / "k1_priv.pem"
    pub1 = tmp_path / "k1_pub.pem"
    _, _, kid1 = generate_ecdsa_keypair(priv1, pub1)

    reg_path = tmp_path / "keys_registry.json"
    reg = KeyRegistry()
    meta1 = register_public_key(
        reg,
        public_key_path=pub1,
        role="license_signing",
        owner="release-eng",
    )
    assert meta1.key_id == kid1
    save_key_registry(reg, reg_path)

    # Duplicate registration rejected
    with pytest.raises(KeyLifecycleError, match="already registered"):
        register_public_key(
            reg, public_key_path=pub1, role="license_signing", owner="release-eng"
        )

    # Rotate keypair
    priv2 = tmp_path / "k2_priv.pem"
    pub2 = tmp_path / "k2_pub.pem"
    meta2, _, _ = rotate_ecdsa_keypair(
        reg, old_key_id=kid1, new_private_out=priv2, new_public_out=pub2
    )
    assert meta2.rotated_from_key_id == kid1
    assert reg.keys[kid1].status == "rotated_retired"
    assert reg.keys[meta2.key_id].status == "active"

    # Revoke old key and persist
    revoke_key(reg, key_id=kid1, reason="scheduled_retirement")
    save_key_registry(reg, reg_path)
    loaded = load_key_registry(reg_path)
    assert kid1 in loaded.revoked_key_ids()
    assert "BEGIN PRIVATE KEY" not in reg_path.read_text(encoding="utf-8")

    # Hardware assessment CLI
    assert cli_main(["keys", "assess-hardware"]) == 0
    assert cli_main(["keys", "list", "--registry", str(reg_path)]) == 0
    hw = assess_hardware_backed_keystore()
    assert hw.host_hardware_keystore_supported is False


@pytest.mark.jvm
def test_license_renewal_inspect_and_revoked_key_rejection(tmp_path: Path) -> None:
    priv = tmp_path / "lic_priv.pem"
    pub = tmp_path / "lic_pub.pem"
    _, _, kid = generate_ecdsa_keypair(priv, pub)
    cert_sha = "d" * 64

    env = sign_license(
        private_key_path=priv,
        public_key_path=pub,
        package_name="com.appshield.lictest",
        expected_cert_sha256=cert_sha,
        valid_days=10,
    )
    lic_path = tmp_path / "license.json"
    lic_path.write_text(env.to_json(), encoding="utf-8")

    # Inspect near-expiry
    info = inspect_license_status(
        env.to_json(),
        public_key_b64=pub.read_text(encoding="utf-8"),
        expected_package_name="com.appshield.lictest",
        expected_cert_sha256=cert_sha,
    )
    assert info["status"] == "VALID"
    assert info["near_expiry"] is True

    # Renew for 365 days preserving license_id
    renewed = renew_signed_license(
        env.to_json(),
        private_key_path=priv,
        public_key_path=pub,
        valid_days=365,
    )
    assert renewed.claims.license_id == env.claims.license_id
    info_ren = inspect_license_status(
        renewed.to_json(),
        public_key_b64=pub.read_text(encoding="utf-8"),
    )
    assert info_ren["near_expiry"] is False

    # Revoked signing key rejects license
    st_rev, _, reasons = verify_signed_license_text(
        renewed.to_json(),
        public_key_b64=pub.read_text(encoding="utf-8"),
        revoked_key_ids={kid},
    )
    assert st_rev == "INVALID_SIGNATURE"
    assert any("revoked" in r.lower() for r in reasons)

    # CLI license inspect
    assert (
        cli_main(
            [
                "license",
                "inspect",
                "--license",
                str(lic_path),
                "--public-key",
                str(pub),
            ]
        )
        == 0
    )


# ---------------------------------------------------------------------------
# System X — Incremental decomposition re-export compatibility
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_system_x_extracted_modules_preserve_reexports() -> None:
    assert ReexportedPolicyResult is VerificationPolicyResult
    assert reexported_eval_policy is evaluate_verification_policy
    assert reexported_export_json is export_report_json
    assert reexported_format_term is format_report_terminal
    assert reexported_format_md is format_report_markdown


@pytest.mark.unit
def test_play_integrity_edge_cases_and_network_unavailable() -> None:
    now = datetime.now(timezone.utc)
    cert_sha = "e" * 64
    req_details: dict[str, Any] = {
        "requestPackageName": "com.appshield.pi",
        "nonce": "n-1",
        "timestampMillis": int(now.timestamp() * 1000),
    }
    base: dict[str, Any] = {
        "requestDetails": req_details,
        "appIntegrity": {
            "appRecognitionVerdict": "PLAY_RECOGNIZED",
            "packageName": "com.appshield.pi",
            "certificateSha256Digest": [cert_sha],
        },
        "deviceIntegrity": {"deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"]},
        "accountDetails": {"appLicensingVerdict": "UNLICENSED"},
    }

    # Expired token
    expired = {
        **base,
        "requestDetails": {
            **req_details,
            "timestampMillis": int((now - timedelta(seconds=600)).timestamp() * 1000),
        },
    }
    r_exp = evaluate_play_integrity_payload(
        expired,
        expected_package_name="com.appshield.pi",
        expected_cert_sha256=cert_sha,
        expected_nonce="n-1",
        now_utc=now,
    )
    assert r_exp.reason_code == "PLAY_INTEGRITY_EXPIRED"

    # Nonce mismatch
    r_nonce = evaluate_play_integrity_payload(
        base,
        expected_package_name="com.appshield.pi",
        expected_cert_sha256=cert_sha,
        expected_nonce="wrong-nonce",
        now_utc=now,
    )
    assert r_nonce.reason_code == "PLAY_INTEGRITY_NONCE_MISMATCH"

    # Cert mismatch
    r_cert = evaluate_play_integrity_payload(
        base,
        expected_package_name="com.appshield.pi",
        expected_cert_sha256="f" * 64,
        expected_nonce="n-1",
        now_utc=now,
    )
    assert r_cert.reason_code == "PLAY_INTEGRITY_CERT_MISMATCH"

    # Licensed account required
    r_lic = evaluate_play_integrity_payload(
        base,
        expected_package_name="com.appshield.pi",
        expected_cert_sha256=cert_sha,
        expected_nonce="n-1",
        policy=PlayIntegrityPolicy(require_licensed_account=True),
        now_utc=now,
    )
    assert r_lic.reason_code == "PLAY_INTEGRITY_ACCOUNT_UNLICENSED"

    # Non-HTTPS endpoint rejected
    bad_client = GooglePlayIntegrityClient(
        access_token_provider=lambda: "tok",
        endpoint_template="http://insecure.example/{package_name}",
    )
    with pytest.raises(PlayIntegrityError, match="https://"):
        bad_client.decode_and_evaluate(
            integrity_token="t",
            expected_package_name="com.appshield.pi",
            expected_cert_sha256=cert_sha,
            expected_nonce="n-1",
            policy=PlayIntegrityPolicy(),
        )

    # Network failure fails closed as PLAY_INTEGRITY_UNAVAILABLE
    net_client = GooglePlayIntegrityClient(access_token_provider=lambda: "tok")
    with patch(
        "urllib.request.urlopen",
        side_effect=urllib.error.URLError("network unreachable"),
    ):
        r_net = net_client.decode_and_evaluate(
            integrity_token="t",
            expected_package_name="com.appshield.pi",
            expected_cert_sha256=cert_sha,
            expected_nonce="n-1",
            policy=PlayIntegrityPolicy(),
        )
    assert r_net.passed is False
    assert r_net.reason_code == "PLAY_INTEGRITY_UNAVAILABLE"
    assert r_net.is_live_google_verified is False


@pytest.mark.jvm
def test_server_auth_rate_limit_revocation_renewal_and_keys_cli(
    tmp_path: Path,
) -> None:
    priv_p = tmp_path / "s_priv.pem"
    pub_p = tmp_path / "s_pub.pem"
    generate_ecdsa_keypair(priv_p, pub_p)
    cert_sha = "1" * 64
    svc = ServerAuthorizationService(
        server_private_key_b64=priv_p.read_text(encoding="utf-8"),
        server_public_key_b64=pub_p.read_text(encoding="utf-8"),
        policy=AuthorizationPolicy(rate_limit_per_minute=2),
    )
    svc.register_entitlement(
        EntitlementRecord(
            license_id="lic-rl-1",
            package_name="com.appshield.rl",
            expected_cert_sha256=cert_sha,
            expires_at_utc=datetime.now(timezone.utc) + timedelta(days=5),
        )
    )
    assert svc.revoke_license("lic-rl-1") is True
    assert svc.unrevoke_license("lic-rl-1") is True
    assert (
        svc.renew_entitlement(
            "lic-rl-1",
            new_expires_at_utc=datetime.now(timezone.utc) + timedelta(days=60),
        )
        is True
    )
    rec = svc.get_entitlement("lic-rl-1")
    assert rec is not None and rec.revoked is False

    with ReferenceAuthorizationServer(svc) as srv:
        c1, _ = _http_json(f"{srv.base_url}/v1/challenge", method="POST", payload={})
        c2, _ = _http_json(f"{srv.base_url}/v1/challenge", method="POST", payload={})
        c3, err3 = _http_json(f"{srv.base_url}/v1/challenge", method="POST", payload={})
        assert c1 == 200 and c2 == 200 and c3 == 429
        assert err3["error"] == "rate_limit_exceeded"

    # CLI keys register -> rotate -> revoke + role separation
    reg_file = tmp_path / "reg.json"
    ev_priv = tmp_path / "ev_priv.pem"
    ev_pub = tmp_path / "ev_pub.pem"
    _, _, ev_kid = generate_ecdsa_keypair(ev_priv, ev_pub)
    assert (
        cli_main(
            [
                "keys",
                "register",
                "--registry",
                str(reg_file),
                "--public-key",
                str(ev_pub),
                "--role",
                "evidence_signing",
                "--owner",
                "ci-bot",
            ]
        )
        == 0
    )
    ev_priv2 = tmp_path / "ev_priv2.pem"
    ev_pub2 = tmp_path / "ev_pub2.pem"
    assert (
        cli_main(
            [
                "keys",
                "rotate",
                "--registry",
                str(reg_file),
                "--old-key-id",
                ev_kid,
                "--new-private-out",
                str(ev_priv2),
                "--new-public-out",
                str(ev_pub2),
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "keys",
                "revoke",
                "--registry",
                str(reg_file),
                "--key-id",
                ev_kid,
                "--reason",
                "rotated",
            ]
        )
        == 0
    )
    loaded = load_key_registry(reg_file)
    assert len(loaded.active_keys(role="evidence_signing")) == 1
    assert len(loaded.active_keys(role="license_signing")) == 0
