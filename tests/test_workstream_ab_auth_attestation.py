"""Tests for Workstreams A & B: Production Auth Backend, Play Integrity SA, and Key Attestation."""

from __future__ import annotations

import base64
import json
import ssl
import subprocess
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from appshield.auth_server_app import (
    AuthServerConfig,
    AuthServerConfigError,
    ProductionAuthBackend,
)
from appshield.key_attestation import (
    KeyAttestationError,
    build_key_description_der,
    parse_key_description_der,
    verify_android_key_attestation,
)
from appshield.licensing import _ensure_crypto_helper_dir, generate_ecdsa_keypair
from appshield.play_integrity import (
    GooglePlayIntegrityClient,
    PlayIntegrityError,
    PlayIntegrityPolicy,
    ServiceAccountTokenProvider,
)
from appshield.server_auth import verify_server_authorization_response

pytestmark = pytest.mark.jvm


def _http_call(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, object]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = dict(headers or {})
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl_context),
    )
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_auth_server_config_fail_closed_production_rules(tmp_path: Path) -> None:
    priv = tmp_path / "srv_priv.pem"
    pub = tmp_path / "srv_pub.pem"
    generate_ecdsa_keypair(priv, pub)

    base_env = {
        "APPSHIELD_AUTH_MODE": "production",
        "APPSHIELD_AUTH_DB_PATH": ":memory:",
        "APPSHIELD_AUTH_PRIVATE_KEY_PATH": str(priv),
        "APPSHIELD_AUTH_PUBLIC_KEY_PATH": str(pub),
    }
    with pytest.raises(AuthServerConfigError):
        AuthServerConfig.from_env(base_env)

    base_env["APPSHIELD_AUTH_DB_PATH"] = str(tmp_path / "auth.db")
    with pytest.raises(AuthServerConfigError):
        AuthServerConfig.from_env(base_env)

    base_env["APPSHIELD_AUTH_ADMIN_TOKEN"] = "a-very-strong-admin-token-123456"
    with pytest.raises(AuthServerConfigError):
        AuthServerConfig.from_env(base_env)

    base_env["APPSHIELD_AUTH_BEHIND_TLS_PROXY"] = "true"
    cfg = AuthServerConfig.from_env(base_env)
    assert cfg.mode == "production"
    assert cfg.behind_tls_proxy is True


def test_production_auth_backend_persistence_restart_and_concurrency(
    tmp_path: Path,
) -> None:
    priv = tmp_path / "srv_priv.pem"
    pub = tmp_path / "srv_pub.pem"
    generate_ecdsa_keypair(priv, pub)
    pub_b64 = pub.read_text(encoding="utf-8")
    db_path = tmp_path / "prod_auth.db"
    admin_tok = "prod-admin-token-9876543210abcdef"

    cfg = AuthServerConfig(
        mode="production",
        host="127.0.0.1",
        port=0,
        db_path=db_path,
        private_key_path=priv,
        public_key_path=pub,
        admin_token=admin_tok,
        behind_tls_proxy=True,
    )

    backend = ProductionAuthBackend(cfg)
    host, port = backend.start()
    base = f"http://{host}:{port}"
    try:
        c_h, h_body = _http_call(f"{base}/v1/health")
        assert c_h == 200 and h_body["mode"] == "production"

        # Unauthorized admin call fails closed
        c_unauth, _ = _http_call(f"{base}/v1/entitlements")
        assert c_unauth == 401

        exp = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()
        cert_sha = "a" * 64
        c_reg, _ = _http_call(
            f"{base}/v1/entitlements/register",
            method="POST",
            headers={"Authorization": f"Bearer {admin_tok}"},
            payload={
                "license_id": "lic-prod-01",
                "package_name": "com.appshield.prod",
                "expected_cert_sha256": cert_sha,
                "expires_at_utc": exp,
            },
        )
        assert c_reg == 200

        c_list, list_body = _http_call(
            f"{base}/v1/entitlements",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert c_list == 200
        assert len(list_body["entitlements"]) == 1  # type: ignore[arg-type]

        # Concurrent challenge + authorize calls
        def _do_auth(_i: int) -> str:
            c1, ch = _http_call(
                f"{base}/v1/challenge",
                method="POST",
                payload={"package_name": "com.appshield.prod"},
            )
            assert c1 == 200
            nonce = str(ch["nonce"])
            c2, env = _http_call(
                f"{base}/v1/authorize",
                method="POST",
                payload={
                    "nonce": nonce,
                    "license_id": "lic-prod-01",
                    "package_name": "com.appshield.prod",
                    "signing_cert_sha256": cert_sha,
                },
            )
            assert c2 == 200
            st, _, _ = verify_server_authorization_response(
                json.dumps(env),
                server_public_key_b64=pub_b64,
                expected_nonce=nonce,
                expected_package_name="com.appshield.prod",
            )
            return st

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(_do_auth, range(6)))
        assert all(r == "AUTHORIZED" for r in results)
    finally:
        backend.stop()

    # Restart backend on same SQLite DB and confirm entitlement persists + revocation works
    backend2 = ProductionAuthBackend(cfg)
    host2, port2 = backend2.start()
    base2 = f"http://{host2}:{port2}"
    try:
        c_rev, _ = _http_call(
            f"{base2}/v1/entitlements/revoke",
            method="POST",
            headers={"Authorization": f"Bearer {admin_tok}"},
            payload={"license_id": "lic-prod-01", "reason": "test_revoke"},
        )
        assert c_rev == 200
        c1, ch = _http_call(f"{base2}/v1/challenge", method="POST", payload={})
        assert c1 == 200
        c2, env = _http_call(
            f"{base2}/v1/authorize",
            method="POST",
            payload={
                "nonce": ch["nonce"],
                "license_id": "lic-prod-01",
                "package_name": "com.appshield.prod",
                "signing_cert_sha256": "a" * 64,
            },
        )
        assert c2 == 403
        st2, _, _ = verify_server_authorization_response(
            json.dumps(env),
            server_public_key_b64=pub_b64,
            expected_nonce=str(ch["nonce"]),
            expected_package_name="com.appshield.prod",
        )
        assert st2 == "DENIED"
    finally:
        backend2.stop()


def test_key_attestation_der_parser_and_verification_bounds() -> None:
    der = build_key_description_der(
        attestation_version=4,
        attestation_security_level=1,
        keymaster_version=41,
        keymaster_security_level=2,
        attestation_challenge=b"nonce-123",
    )
    parsed = parse_key_description_der(der)
    assert parsed.attestation_security_level_name == "TRUSTED_ENVIRONMENT"
    assert parsed.keymaster_security_level_name == "STRONGBOX"
    assert parsed.attestation_challenge == b"nonce-123"

    with pytest.raises(KeyAttestationError):
        parse_key_description_der(b"\x30\x05\x02")

    empty_res = verify_android_key_attestation(
        cert_chain_pem=[],
        trusted_root_pem="",
        expected_challenge=b"abc",
    )
    assert empty_res.verified is False
    assert empty_res.trust_mode == "LOCAL_KEYINFO_ONLY"


def test_play_integrity_service_account_jwt_and_unavailable_fail_closed(
    tmp_path: Path,
) -> None:
    # Generate disposable RSA keypair via keytool + pkcs12 or Java helper to test RS256 JWT signing
    java_bin, helper_dir = _ensure_crypto_helper_dir()
    gen_java = helper_dir / "GenRsaPem.java"
    gen_cls = helper_dir / "GenRsaPem.class"
    if not gen_cls.is_file():
        gen_java.write_text(
            """
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
public final class GenRsaPem {
    public static void main(String[] args) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        System.out.println("-----BEGIN PRIVATE KEY-----");
        System.out.println(Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()));
        System.out.println("-----END PRIVATE KEY-----");
    }
}
""",
            encoding="utf-8",
        )
        javac_bin = str(
            Path(java_bin).with_name(
                "javac.exe" if Path(java_bin).suffix == ".exe" else "javac"
            )
        )
        subprocess.run([javac_bin, str(gen_java)], check=True)

    proc = subprocess.run(
        [java_bin, "-cp", str(helper_dir), "GenRsaPem"],
        capture_output=True,
        text=True,
        check=True,
    )
    sa_path = tmp_path / "sa.json"
    sa_path.write_text(
        json.dumps(
            {
                "type": "service_account",
                "client_email": "test@example.iam.gserviceaccount.com",
                "private_key": proc.stdout,
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        ),
        encoding="utf-8",
    )

    provider = ServiceAccountTokenProvider.from_json_file(sa_path)
    jwt_str = provider.build_signed_jwt(now_epoch=1700000000)
    assert jwt_str.count(".") == 2
    hdr = json.loads(base64.urlsafe_b64decode(jwt_str.split(".")[0] + "=="))
    assert hdr["alg"] == "RS256"

    # Unavailable endpoint fails closed
    client = GooglePlayIntegrityClient(
        access_token_provider=lambda: "dummy-token",
        endpoint_template="https://127.0.0.1:1/{package_name}:decodeIntegrityToken",
        timeout_seconds=0.5,
    )
    res = client.decode_and_evaluate(
        integrity_token="tok",
        expected_package_name="com.example.app",
        expected_cert_sha256="a" * 64,
        expected_nonce="n1",
        policy=PlayIntegrityPolicy(),
    )
    assert res.passed is False
    assert res.reason_code == "PLAY_INTEGRITY_UNAVAILABLE"
    assert res.is_live_google_verified is False

    with pytest.raises(PlayIntegrityError):
        ServiceAccountTokenProvider.from_json_file(tmp_path / "missing.json")


def _generate_self_signed_tls_and_ca(
    tmp_path: Path, *, cn: str = "127.0.0.1"
) -> tuple[Path, Path]:
    """Generate a disposable self-signed EC cert+key PEM pair using JDK keytool."""
    import shutil

    java_bin, helper_dir = _ensure_crypto_helper_dir()
    keytool_bin = shutil.which("keytool") or str(
        Path(java_bin).with_name(
            "keytool.exe" if Path(java_bin).suffix == ".exe" else "keytool"
        )
    )
    p12 = tmp_path / "tls.p12"
    cert_pem = tmp_path / "tls_cert.pem"
    key_pem = tmp_path / "tls_key.pem"
    subprocess.run(
        [
            keytool_bin,
            "-genkeypair",
            "-alias",
            "tls",
            "-keyalg",
            "EC",
            "-groupname",
            "secp256r1",
            "-dname",
            f"CN={cn}",
            "-ext",
            "SAN=ip:127.0.0.1,dns:localhost",
            "-validity",
            "2",
            "-keystore",
            str(p12),
            "-storetype",
            "PKCS12",
            "-storepass",
            "changeit",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            keytool_bin,
            "-exportcert",
            "-rfc",
            "-alias",
            "tls",
            "-keystore",
            str(p12),
            "-storepass",
            "changeit",
            "-file",
            str(cert_pem),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    dump_java = helper_dir / "DumpP12Key.java"
    dump_cls = helper_dir / "DumpP12Key.class"
    if not dump_cls.is_file():
        dump_java.write_text(
            """
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.util.Base64;
public final class DumpP12Key {
    public static void main(String[] args) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(args[0])) {
            ks.load(fis, args[1].toCharArray());
        }
        PrivateKey pk = (PrivateKey) ks.getKey(args[2], args[1].toCharArray());
        System.out.println("-----BEGIN PRIVATE KEY-----");
        System.out.println(Base64.getEncoder().encodeToString(pk.getEncoded()));
        System.out.println("-----END PRIVATE KEY-----");
    }
}
""",
            encoding="utf-8",
        )
        javac_bin = str(
            Path(java_bin).with_name(
                "javac.exe" if Path(java_bin).suffix == ".exe" else "javac"
            )
        )
        subprocess.run([javac_bin, str(dump_java)], check=True)
    kproc = subprocess.run(
        [java_bin, "-cp", str(helper_dir), "DumpP12Key", str(p12), "changeit", "tls"],
        check=True,
        capture_output=True,
        text=True,
    )
    key_pem.write_text(kproc.stdout, encoding="utf-8")
    return cert_pem, key_pem


def test_production_auth_backend_tls_renew_attest_and_backup_restore(
    tmp_path: Path,
) -> None:
    import sqlite3

    priv = tmp_path / "srv_priv.pem"
    pub = tmp_path / "srv_pub.pem"
    generate_ecdsa_keypair(priv, pub)
    cert_pem, key_pem = _generate_self_signed_tls_and_ca(tmp_path)
    db_path = tmp_path / "tls_auth.db"
    backup_path = tmp_path / "tls_auth_backup.db"
    admin_tok = "tls-admin-token-9876543210abcdef"

    cfg = AuthServerConfig(
        mode="production",
        host="127.0.0.1",
        port=0,
        db_path=db_path,
        private_key_path=priv,
        public_key_path=pub,
        admin_token=admin_tok,
        tls_cert_path=cert_pem,
        tls_key_path=key_pem,
        attestation_root_pem_path=cert_pem,
    )
    backend = ProductionAuthBackend(cfg)
    host, port = backend.start()
    base = f"https://{host}:{port}"
    ssl_ctx = ssl.create_default_context(cafile=str(cert_pem))
    try:
        hs, hbody = _http_call(f"{base}/v1/health", ssl_context=ssl_ctx)
        assert hs == 200 and hbody["status"] == "ok" and hbody["tls_enabled"] is True
        rs, rbody = _http_call(f"{base}/v1/ready", ssl_context=ssl_ctx)
        assert rs == 200 and rbody["ready"] is True

        cert_sha = "b" * 64
        exp_iso = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        c_up, up_body = _http_call(
            f"{base}/v1/entitlements/register",
            method="POST",
            headers={"Authorization": f"Bearer {admin_tok}"},
            payload={
                "license_id": "lic-tls-01",
                "package_name": "com.appshield.tls",
                "expected_cert_sha256": cert_sha,
                "features": ["pro"],
                "expires_at_utc": exp_iso,
            },
            ssl_context=ssl_ctx,
        )
        assert c_up == 200 and up_body["status"] == "registered"

        new_exp_iso = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
        c_ren, ren_body = _http_call(
            f"{base}/v1/entitlements/renew",
            method="POST",
            headers={"Authorization": f"Bearer {admin_tok}"},
            payload={
                "license_id": "lic-tls-01",
                "new_expires_at_utc": new_exp_iso,
            },
            ssl_context=ssl_ctx,
        )
        assert c_ren == 200 and ren_body["renewed"] is True

        c_att, att_body = _http_call(
            f"{base}/v1/attest-key",
            method="POST",
            payload={
                "cert_chain_pem": [cert_pem.read_text(encoding="utf-8")],
                "challenge_b64": base64.b64encode(b"test-ch").decode("ascii"),
            },
            ssl_context=ssl_ctx,
        )
        assert c_att == 403
        assert att_body["reason_code"] == "ATTESTATION_EXTENSION_MISSING"

        # Online SQLite backup while server is running
        with (
            sqlite3.connect(str(db_path)) as src,
            sqlite3.connect(str(backup_path)) as dst,
        ):
            src.backup(dst)
    finally:
        backend.stop()

    # Restore from backup into fresh DB path and restart
    restored_db = tmp_path / "restored.db"
    restored_db.write_bytes(backup_path.read_bytes())
    cfg_restored = AuthServerConfig(
        mode="production",
        host="127.0.0.1",
        port=0,
        db_path=restored_db,
        private_key_path=priv,
        public_key_path=pub,
        admin_token=admin_tok,
        tls_cert_path=cert_pem,
        tls_key_path=key_pem,
        attestation_root_pem_path=cert_pem,
    )
    backend2 = ProductionAuthBackend(cfg_restored)
    host2, port2 = backend2.start()
    base2 = f"https://{host2}:{port2}"
    try:
        c1, ch = _http_call(
            f"{base2}/v1/challenge", method="POST", payload={}, ssl_context=ssl_ctx
        )
        assert c1 == 200
        c2, env = _http_call(
            f"{base2}/v1/authorize",
            method="POST",
            payload={
                "nonce": ch["nonce"],
                "license_id": "lic-tls-01",
                "package_name": "com.appshield.tls",
                "signing_cert_sha256": cert_sha,
            },
            ssl_context=ssl_ctx,
        )
        assert c2 == 200
        st, _, _ = verify_server_authorization_response(
            json.dumps(env),
            server_public_key_b64=pub.read_text(encoding="utf-8"),
            expected_nonce=str(ch["nonce"]),
            expected_package_name="com.appshield.tls",
        )
        assert st == "AUTHORIZED"
    finally:
        backend2.stop()


def test_key_attestation_revocation_and_missing_root(tmp_path: Path) -> None:
    cert_pem, _ = _generate_self_signed_tls_and_ca(tmp_path, cn="AppShieldAttestTest")
    pem_text = cert_pem.read_text(encoding="utf-8")

    missing_root = verify_android_key_attestation(
        cert_chain_pem=[pem_text],
        trusted_root_pem="",
        expected_challenge=b"abc",
    )
    assert missing_root.verified is False
    assert missing_root.reason_code == "ATTESTATION_TRUSTED_ROOT_MISSING"
    assert missing_root.trust_mode == "LOCAL_KEYINFO_ONLY"

    # PKIX revocation enabled without CRL/OCSP must fail closed
    rev_strict = verify_android_key_attestation(
        cert_chain_pem=[pem_text],
        trusted_root_pem=pem_text,
        expected_challenge=b"abc",
        check_revocation=True,
    )
    assert rev_strict.verified is False
    assert rev_strict.reason_code == "ATTESTATION_CHAIN_INVALID"
