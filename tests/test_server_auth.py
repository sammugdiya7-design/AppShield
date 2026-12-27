"""Tests for System E trusted reference authorization server and protocol."""

import json
from datetime import datetime, timedelta, timezone
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from appshield.licensing import generate_ecdsa_keypair
from appshield.server_auth import (
    EntitlementRecord,
    ReferenceAuthorizationServer,
    ServerAuthorizationService,
    verify_server_authorization_response,
)

pytestmark = pytest.mark.jvm


def _make_service(
    tmp_path,
    *,
    require_play_integrity: bool = False,
) -> tuple[ServerAuthorizationService, str]:
    priv_p = tmp_path / "srv_priv.pem"
    pub_p = tmp_path / "srv_pub.b64"
    generate_ecdsa_keypair(priv_p, pub_p, overwrite=True)
    priv_b64 = priv_p.read_text(encoding="utf-8")
    pub_b64 = pub_p.read_text(encoding="utf-8")
    svc = ServerAuthorizationService(
        server_private_key_b64=priv_b64,
        server_public_key_b64=pub_b64,
        require_play_integrity=require_play_integrity,
    )
    svc.register_entitlement(
        EntitlementRecord(
            license_id="lic-001",
            package_name="com.example.app",
            expected_cert_sha256="ab" * 32,
            expires_at_utc=datetime.now(timezone.utc) + timedelta(days=30),
            features=("runtime_defense", "native_protection"),
        )
    )
    return svc, pub_b64


def test_server_auth_valid_and_replay_rejected(tmp_path) -> None:
    svc, pub_b64 = _make_service(tmp_path)
    ch = svc.issue_challenge()
    nonce = ch["nonce"]

    code, env = svc.authorize(
        {
            "nonce": nonce,
            "license_id": "lic-001",
            "package_name": "com.example.app",
            "signing_cert_sha256": "AB:" * 31 + "AB",
        }
    )
    assert code == 200
    status, payload, reasons = verify_server_authorization_response(
        json.dumps(env),
        server_public_key_b64=pub_b64,
        expected_nonce=nonce,
        expected_package_name="com.example.app",
    )
    assert status == "AUTHORIZED"
    assert reasons == []
    assert payload is not None
    assert payload["entitlements"] == ["runtime_defense", "native_protection"]

    # Replay the exact same nonce -> must fail closed
    code2, env2 = svc.authorize(
        {
            "nonce": nonce,
            "license_id": "lic-001",
            "package_name": "com.example.app",
            "signing_cert_sha256": "ab" * 32,
        }
    )
    assert code2 == 403
    status2, payload2, _reasons2 = verify_server_authorization_response(
        json.dumps(env2),
        server_public_key_b64=pub_b64,
        expected_nonce=nonce,
        expected_package_name="com.example.app",
    )
    assert status2 == "DENIED"
    assert payload2 is not None
    assert payload2["reason_code"] == "REPLAY_OR_EXPIRED_NONCE"


def test_server_auth_revocation_identity_and_tampering(tmp_path) -> None:
    svc, pub_b64 = _make_service(tmp_path)

    # Wrong cert
    n1 = svc.issue_challenge()["nonce"]
    c1, e1 = svc.authorize(
        {
            "nonce": n1,
            "license_id": "lic-001",
            "package_name": "com.example.app",
            "signing_cert_sha256": "cd" * 32,
        }
    )
    assert c1 == 403
    st1, p1, _ = verify_server_authorization_response(
        json.dumps(e1),
        server_public_key_b64=pub_b64,
        expected_nonce=n1,
        expected_package_name="com.example.app",
    )
    assert st1 == "DENIED"
    assert p1 is not None and p1["reason_code"] == "CERT_MISMATCH"

    # Revoke license
    assert svc.revoke_license("lic-001") is True
    n2 = svc.issue_challenge()["nonce"]
    c2, e2 = svc.authorize(
        {
            "nonce": n2,
            "license_id": "lic-001",
            "package_name": "com.example.app",
            "signing_cert_sha256": "ab" * 32,
        }
    )
    assert c2 == 403
    st2, p2, _ = verify_server_authorization_response(
        json.dumps(e2),
        server_public_key_b64=pub_b64,
        expected_nonce=n2,
        expected_package_name="com.example.app",
    )
    assert st2 == "DENIED"
    assert p2 is not None and p2["reason_code"] == "LICENSE_REVOKED"

    # Tampered signature
    tampered = dict(e2)
    tampered["signature_b64"] = (
        "X" if tampered["signature_b64"][0] != "X" else "Y"
    ) + tampered["signature_b64"][1:]
    st_tamper, _, _ = verify_server_authorization_response(
        json.dumps(tampered),
        server_public_key_b64=pub_b64,
        expected_nonce=n2,
        expected_package_name="com.example.app",
    )
    assert st_tamper == "INVALID_SIGNATURE"


def test_server_auth_play_integrity_fails_closed(tmp_path) -> None:
    svc, pub_b64 = _make_service(tmp_path, require_play_integrity=True)
    nonce = svc.issue_challenge()["nonce"]
    code, env = svc.authorize(
        {
            "nonce": nonce,
            "license_id": "lic-001",
            "package_name": "com.example.app",
            "signing_cert_sha256": "ab" * 32,
        }
    )
    assert code == 403
    st, p, _ = verify_server_authorization_response(
        json.dumps(env),
        server_public_key_b64=pub_b64,
        expected_nonce=nonce,
        expected_package_name="com.example.app",
    )
    assert st == "DENIED"
    assert p is not None and p["reason_code"] == "PLAY_INTEGRITY_UNVERIFIED"


def test_reference_http_server_roundtrip(tmp_path) -> None:
    svc, pub_b64 = _make_service(tmp_path)
    opener = build_opener(ProxyHandler({}))
    with ReferenceAuthorizationServer(svc) as srv:
        with opener.open(f"{srv.base_url}/v1/health", timeout=5) as resp:
            assert resp.status == 200
            assert json.loads(resp.read().decode("utf-8"))["status"] == "ok"

        req_ch = Request(f"{srv.base_url}/v1/challenge", data=b"{}", method="POST")
        with opener.open(req_ch, timeout=5) as resp:
            nonce = json.loads(resp.read().decode("utf-8"))["nonce"]

        body = json.dumps(
            {
                "nonce": nonce,
                "license_id": "lic-001",
                "package_name": "com.example.app",
                "signing_cert_sha256": "ab" * 32,
            }
        ).encode("utf-8")
        req_auth = Request(
            f"{srv.base_url}/v1/authorize",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_auth, timeout=5) as resp:
            assert resp.status == 200
            raw_env = resp.read().decode("utf-8")

    st, payload, _ = verify_server_authorization_response(
        raw_env,
        server_public_key_b64=pub_b64,
        expected_nonce=nonce,
        expected_package_name="com.example.app",
    )
    assert st == "AUTHORIZED"
    assert payload is not None
    assert payload["license_id"] == "lic-001"
