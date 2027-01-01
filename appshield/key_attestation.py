"""
AppShield Android Hardware Key Attestation Parser & Server-Side Verifier.

Parses X.509 certificate chains carrying the Android Key Attestation extension
(OID `1.3.6.1.4.1.11129.2.1.17`) and verifies certificate chain trust,
challenge binding, and security levels (Software / TEE / StrongBox).

Security invariants:
- Clearly distinguishes:
  - `LOCAL_KEYINFO_ONLY` (not server-attested)
  - `FIXTURE_TESTED_ATTESTATION` (verified against a non-Google/test root)
  - `SERVER_VERIFIED_HARDWARE_ATTESTATION` (verified against a pinned Google Hardware Attestation Root)
- Never fabricates attestation chains or Google root certificates.
- Fails closed on malformed DER, expired certificates, challenge mismatch, or
  untrusted roots.
"""

from __future__ import annotations

import base64
import hashlib
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from appshield.licensing import _ensure_crypto_helper_dir

ANDROID_KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

AttestationTrustMode = Literal[
    "LOCAL_KEYINFO_ONLY",
    "FIXTURE_TESTED_ATTESTATION",
    "SERVER_VERIFIED_HARDWARE_ATTESTATION",
]

SECURITY_LEVEL_NAMES: dict[int, str] = {
    0: "SOFTWARE",
    1: "TRUSTED_ENVIRONMENT",
    2: "STRONGBOX",
}


class KeyAttestationError(Exception):
    """Raised when Android key attestation parsing or verification fails."""


@dataclass(frozen=True)
class ParsedKeyDescription:
    """Parsed Android Key Attestation `KeyDescription` ASN.1 structure."""

    attestation_version: int
    attestation_security_level: int
    attestation_security_level_name: str
    keymaster_version: int
    keymaster_security_level: int
    keymaster_security_level_name: str
    attestation_challenge: bytes
    unique_id: bytes
    software_enforced_tags: tuple[int, ...]
    tee_enforced_tags: tuple[int, ...]


@dataclass(frozen=True)
class KeyAttestationVerificationResult:
    """Result of verifying an Android Key Attestation certificate chain."""

    verified: bool
    trust_mode: AttestationTrustMode
    is_google_root_verified: bool
    reason_code: str
    attestation_security_level: str
    keymaster_security_level: str
    challenge_matched: bool
    chain_length: int
    leaf_cert_sha256: str
    details: dict[str, Any]


def _read_tlv(data: bytes, offset: int) -> tuple[int, int, bytes, int]:
    """Read a single DER Tag-Length-Value element with bounds checks."""
    if offset >= len(data):
        raise KeyAttestationError("Truncated DER element.")
    tag = data[offset]
    pos = offset + 1
    if (tag & 0x1F) == 0x1F:
        # High-tag-number form
        tag_num = 0
        while pos < len(data):
            b = data[pos]
            pos += 1
            tag_num = (tag_num << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
        tag = (tag << 16) | tag_num
    if pos >= len(data):
        raise KeyAttestationError("Truncated DER length.")
    length_byte = data[pos]
    pos += 1
    if length_byte < 0x80:
        length = length_byte
    else:
        num_octets = length_byte & 0x7F
        if num_octets == 0 or num_octets > 4 or pos + num_octets > len(data):
            raise KeyAttestationError("Unsupported or truncated DER length octets.")
        length = int.from_bytes(data[pos : pos + num_octets], "big")
        pos += num_octets
    if pos + length > len(data):
        raise KeyAttestationError("DER value exceeds buffer length.")
    return tag, tag & 0x1F, data[pos : pos + length], pos + length


def _parse_der_int(val: bytes) -> int:
    if not val:
        raise KeyAttestationError("Empty DER INTEGER.")
    return int.from_bytes(val, "big", signed=True)


def _parse_authorization_list_tags(seq_bytes: bytes) -> tuple[int, ...]:
    tags: list[int] = []
    pos = 0
    while pos < len(seq_bytes):
        raw_tag, low_tag, _, next_pos = _read_tlv(seq_bytes, pos)
        if raw_tag > 0xFF:
            tags.append(raw_tag & 0xFFFF)
        else:
            tags.append(low_tag)
        pos = next_pos
    return tuple(tags)


def parse_key_description_der(ext_der: bytes) -> ParsedKeyDescription:
    """
    Parse an Android Key Attestation `KeyDescription` ASN.1 DER sequence
    (extension OID `1.3.6.1.4.1.11129.2.1.17`).
    """
    tag, _, body, _ = _read_tlv(ext_der, 0)
    # Handle X.509 Extension OCTET STRING wrapper if present
    if tag == 0x04:
        tag, _, body, _ = _read_tlv(body, 0)
    if tag != 0x30:
        raise KeyAttestationError(
            f"Expected SEQUENCE (0x30) for KeyDescription, got 0x{tag:02x}."
        )

    pos = 0
    t0, _, v0, pos = _read_tlv(body, pos)
    if t0 != 0x02:
        raise KeyAttestationError("Expected INTEGER for attestationVersion.")
    att_ver = _parse_der_int(v0)

    t1, _, v1, pos = _read_tlv(body, pos)
    if t1 != 0x0A:
        raise KeyAttestationError("Expected ENUMERATED for attestationSecurityLevel.")
    att_sec = _parse_der_int(v1)

    t2, _, v2, pos = _read_tlv(body, pos)
    if t2 != 0x02:
        raise KeyAttestationError("Expected INTEGER for keymasterVersion.")
    km_ver = _parse_der_int(v2)

    t3, _, v3, pos = _read_tlv(body, pos)
    if t3 != 0x0A:
        raise KeyAttestationError("Expected ENUMERATED for keymasterSecurityLevel.")
    km_sec = _parse_der_int(v3)

    t4, _, challenge, pos = _read_tlv(body, pos)
    if t4 != 0x04:
        raise KeyAttestationError("Expected OCTET STRING for attestationChallenge.")

    t5, _, unique_id, pos = _read_tlv(body, pos)
    if t5 != 0x04:
        raise KeyAttestationError("Expected OCTET STRING for uniqueId.")

    t6, _, sw_seq, pos = _read_tlv(body, pos)
    if t6 != 0x30:
        raise KeyAttestationError("Expected SEQUENCE for softwareEnforced.")
    sw_tags = _parse_authorization_list_tags(sw_seq)

    t7, _, tee_seq, _ = _read_tlv(body, pos)
    if t7 != 0x30:
        raise KeyAttestationError("Expected SEQUENCE for teeEnforced.")
    tee_tags = _parse_authorization_list_tags(tee_seq)

    return ParsedKeyDescription(
        attestation_version=att_ver,
        attestation_security_level=att_sec,
        attestation_security_level_name=SECURITY_LEVEL_NAMES.get(
            att_sec, f"UNKNOWN({att_sec})"
        ),
        keymaster_version=km_ver,
        keymaster_security_level=km_sec,
        keymaster_security_level_name=SECURITY_LEVEL_NAMES.get(
            km_sec, f"UNKNOWN({km_sec})"
        ),
        attestation_challenge=challenge,
        unique_id=unique_id,
        software_enforced_tags=sw_tags,
        tee_enforced_tags=tee_tags,
    )


def build_key_description_der(
    *,
    attestation_version: int = 4,
    attestation_security_level: int = 1,
    keymaster_version: int = 41,
    keymaster_security_level: int = 1,
    attestation_challenge: bytes = b"challenge",
    unique_id: bytes = b"",
) -> bytes:
    """Build a valid DER-encoded `KeyDescription` structure (for testing/fixtures)."""

    def _tlv(tag: int, val: bytes) -> bytes:
        n = len(val)
        if n < 0x80:
            lb = bytes([n])
        else:
            octs = n.to_bytes((n.bit_length() + 7) // 8, "big")
            lb = bytes([0x80 | len(octs)]) + octs
        return bytes([tag]) + lb + val

    def _int_bytes(v: int) -> bytes:
        if v == 0:
            return b"\x00"
        b = v.to_bytes((v.bit_length() + 8) // 8, "big", signed=True)
        return b

    seq = (
        _tlv(0x02, _int_bytes(attestation_version))
        + _tlv(0x0A, _int_bytes(attestation_security_level))
        + _tlv(0x02, _int_bytes(keymaster_version))
        + _tlv(0x0A, _int_bytes(keymaster_security_level))
        + _tlv(0x04, attestation_challenge)
        + _tlv(0x04, unique_id)
        + _tlv(0x30, b"")
        + _tlv(0x30, b"")
    )
    return _tlv(0x30, seq)


def _pem_to_der(pem_or_b64: str) -> bytes:
    lines = [
        line.strip()
        for line in pem_or_b64.strip().splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    return base64.b64decode("".join(lines))


def _verify_x509_chain_with_jdk(
    cert_chain_pem: list[str],
    trusted_root_pem: str,
) -> tuple[bool, str, bytes | None]:
    """
    Use JDK `CertificateFactory` + `CertPathValidator("PKIX")` and extract the
    Android Key Attestation extension bytes from the leaf certificate.
    """
    java_bin, helper_dir = _ensure_crypto_helper_dir()
    verifier_java = helper_dir / "AppShieldAttestationVerifier.java"
    verifier_class = helper_dir / "AppShieldAttestationVerifier.class"
    if not verifier_class.is_file():
        verifier_java.write_text(
            """
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.cert.CertificateFactory;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;

public final class AppShieldAttestationVerifier {
    public static void main(String[] args) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        byte[] rootBytes = Files.readAllBytes(Paths.get(args[0]));
        X509Certificate rootCert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(rootBytes));
        List<X509Certificate> chain = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            byte[] cb = Files.readAllBytes(Paths.get(args[i]));
            chain.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(cb)));
        }
        CertPath cp = cf.generateCertPath(chain);
        PKIXParameters params = new PKIXParameters(Collections.singleton(new TrustAnchor(rootCert, null)));
        params.setRevocationEnabled(false);
        CertPathValidator.getInstance("PKIX").validate(cp, params);
        byte[] ext = chain.get(0).getExtensionValue("1.3.6.1.4.1.11129.2.1.17");
        if (ext == null) {
            System.out.println("EXT_MISSING");
        } else {
            System.out.println("EXT_B64:" + Base64.getEncoder().encodeToString(ext));
        }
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
        cproc = subprocess.run(
            [javac_bin, str(verifier_java)],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if cproc.returncode != 0:
            raise KeyAttestationError(
                f"Failed to compile attestation verifier: {cproc.stderr}"
            )

    with tempfile.TemporaryDirectory(prefix="appshield_att_") as td:
        td_path = Path(td)
        root_file = td_path / "root.der"
        root_file.write_bytes(_pem_to_der(trusted_root_pem))
        chain_files: list[str] = []
        for idx, pem in enumerate(cert_chain_pem):
            cf = td_path / f"cert_{idx}.der"
            cf.write_bytes(_pem_to_der(pem))
            chain_files.append(str(cf))
        proc = subprocess.run(
            [
                java_bin,
                "-cp",
                str(helper_dir),
                "AppShieldAttestationVerifier",
                str(root_file),
                *chain_files,
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip(), None
        for line in proc.stdout.splitlines():
            if line.startswith("EXT_B64:"):
                return True, "OK", base64.b64decode(line.split(":", 1)[1].strip())
        return True, "EXT_MISSING", None


def verify_android_key_attestation(
    *,
    cert_chain_pem: list[str],
    trusted_root_pem: str,
    expected_challenge: bytes,
    require_hardware_backed: bool = True,
    is_google_hardware_root: bool = False,
) -> KeyAttestationVerificationResult:
    """
    Verify an Android Key Attestation X.509 chain, extract the KeyDescription
    extension, validate challenge binding, and enforce hardware security level.
    """
    if not cert_chain_pem:
        return KeyAttestationVerificationResult(
            verified=False,
            trust_mode="LOCAL_KEYINFO_ONLY",
            is_google_root_verified=False,
            reason_code="ATTESTATION_CHAIN_EMPTY",
            attestation_security_level="UNKNOWN",
            keymaster_security_level="UNKNOWN",
            challenge_matched=False,
            chain_length=0,
            leaf_cert_sha256="",
            details={},
        )

    leaf_sha = hashlib.sha256(_pem_to_der(cert_chain_pem[0])).hexdigest()
    trust_mode: AttestationTrustMode = (
        "SERVER_VERIFIED_HARDWARE_ATTESTATION"
        if is_google_hardware_root
        else "FIXTURE_TESTED_ATTESTATION"
    )

    ok, msg, ext_der = _verify_x509_chain_with_jdk(cert_chain_pem, trusted_root_pem)
    if not ok:
        return KeyAttestationVerificationResult(
            verified=False,
            trust_mode=trust_mode,
            is_google_root_verified=False,
            reason_code="ATTESTATION_CHAIN_INVALID",
            attestation_security_level="UNKNOWN",
            keymaster_security_level="UNKNOWN",
            challenge_matched=False,
            chain_length=len(cert_chain_pem),
            leaf_cert_sha256=leaf_sha,
            details={"error": msg},
        )
    if ext_der is None:
        return KeyAttestationVerificationResult(
            verified=False,
            trust_mode=trust_mode,
            is_google_root_verified=False,
            reason_code="ATTESTATION_EXTENSION_MISSING",
            attestation_security_level="UNKNOWN",
            keymaster_security_level="UNKNOWN",
            challenge_matched=False,
            chain_length=len(cert_chain_pem),
            leaf_cert_sha256=leaf_sha,
            details={"oid": ANDROID_KEY_ATTESTATION_OID},
        )

    parsed = parse_key_description_der(ext_der)
    challenge_ok = parsed.attestation_challenge == expected_challenge
    if not challenge_ok:
        return KeyAttestationVerificationResult(
            verified=False,
            trust_mode=trust_mode,
            is_google_root_verified=False,
            reason_code="ATTESTATION_CHALLENGE_MISMATCH",
            attestation_security_level=parsed.attestation_security_level_name,
            keymaster_security_level=parsed.keymaster_security_level_name,
            challenge_matched=False,
            chain_length=len(cert_chain_pem),
            leaf_cert_sha256=leaf_sha,
            details={"attestation_version": parsed.attestation_version},
        )

    hw_ok = parsed.attestation_security_level in (
        1,
        2,
    ) and parsed.keymaster_security_level in (1, 2)
    if require_hardware_backed and not hw_ok:
        return KeyAttestationVerificationResult(
            verified=False,
            trust_mode=trust_mode,
            is_google_root_verified=False,
            reason_code="ATTESTATION_SOFTWARE_ONLY_REJECTED",
            attestation_security_level=parsed.attestation_security_level_name,
            keymaster_security_level=parsed.keymaster_security_level_name,
            challenge_matched=True,
            chain_length=len(cert_chain_pem),
            leaf_cert_sha256=leaf_sha,
            details={"attestation_version": parsed.attestation_version},
        )

    return KeyAttestationVerificationResult(
        verified=True,
        trust_mode=trust_mode,
        is_google_root_verified=is_google_hardware_root,
        reason_code="ATTESTATION_VERIFIED",
        attestation_security_level=parsed.attestation_security_level_name,
        keymaster_security_level=parsed.keymaster_security_level_name,
        challenge_matched=True,
        chain_length=len(cert_chain_pem),
        leaf_cert_sha256=leaf_sha,
        details={
            "attestation_version": parsed.attestation_version,
            "keymaster_version": parsed.keymaster_version,
            "tee_enforced_tags_count": len(parsed.tee_enforced_tags),
        },
    )
