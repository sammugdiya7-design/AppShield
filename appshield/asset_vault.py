"""
AppShield FR-023 — Encrypted Asset Vaulting (AES-256-GCM).

Encrypts selected assets in `app/src/main/assets/` during isolated staging using
AES-256-GCM (`AES/GCM/NoPadding`) with per-asset 12-byte random IVs and
relative-path AAD, replaces plaintext assets with `.enc` payloads, and stages
`com.appshield.vault.AppShieldAssetVault.openAsset(Context, String)` for
in-memory streaming decryption (`ByteArrayInputStream`).

Security boundaries:
- Never encrypts AppShield's own control assets (`appshield_*`).
- Key shares embedded in client DEX provide obfuscated consistency/deterrence
  against casual asset scraping, not absolute secrecy against dynamic memory
  inspection on user-controlled devices.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import json
import secrets
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from appshield.config import AppShieldError, DataProtectionConfig
from appshield.licensing import _resolve_jdk_tools

ASSET_VAULT_INDEX = "appshield_asset_vault.json"

_ASSET_CRYPTO_JAVA = """
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;

public final class AppShieldAssetCrypto {
    public static void main(String[] args) throws Exception {
        byte[] key = Base64.getDecoder().decode(args[0]);
        byte[] iv = Base64.getDecoder().decode(args[1]);
        byte[] aad = args[2].getBytes(StandardCharsets.UTF_8);
        byte[] pt = Files.readAllBytes(Paths.get(args[3]));
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        c.updateAAD(aad);
        byte[] ct = c.doFinal(pt);
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        Files.write(Paths.get(args[4]), out);
    }
}
"""

_ASSET_VAULT_RUNTIME_TEMPLATE = """package com.appshield.vault;

import android.content.Context;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AppShield FR-023: In-memory AES-256-GCM Encrypted Asset Vault reader.
 */
public final class AppShieldAssetVault {{
    private static final String SHARE_A_B64 = {share_a_lit};
    private static final String SHARE_B_B64 = {share_b_lit};

    private AppShieldAssetVault() {{}}

    private static byte[] deriveKey() throws Exception {{
        byte[] a = android.util.Base64.decode(SHARE_A_B64, android.util.Base64.DEFAULT);
        byte[] b = android.util.Base64.decode(SHARE_B_B64, android.util.Base64.DEFAULT);
        byte[] raw = new byte[a.length];
        for (int i = 0; i < a.length; i++) {{
            raw[i] = (byte) (a[i] ^ b[i]);
        }}
        return MessageDigest.getInstance("SHA-256").digest(raw);
    }}

    public static InputStream openAsset(Context context, String assetRelPath) throws IOException {{
        if (context == null || assetRelPath == null || assetRelPath.trim().isEmpty()) {{
            throw new IOException("Invalid context or asset path.");
        }}
        String encPath = assetRelPath + ".enc";
        byte[] blob;
        try (InputStream is = context.getAssets().open(encPath)) {{
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) != -1) {{
                baos.write(buf, 0, n);
            }}
            blob = baos.toByteArray();
        }}
        if (blob.length < 28) {{
            throw new IOException("Encrypted asset blob truncated: " + encPath);
        }}
        byte[] iv = new byte[12];
        byte[] ct = new byte[blob.length - 12];
        System.arraycopy(blob, 0, iv, 0, 12);
        System.arraycopy(blob, 12, ct, 0, ct.length);
        try {{
            byte[] key = deriveKey();
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD(assetRelPath.getBytes(StandardCharsets.UTF_8));
            byte[] pt = c.doFinal(ct);
            return new ByteArrayInputStream(pt);
        }} catch (Exception e) {{
            throw new IOException("Failed to decrypt vaulted asset: " + assetRelPath, e);
        }}
    }}
}}
"""


class AssetVaultError(AppShieldError):
    """Raised when FR-023 asset encryption or verification fails."""


@dataclass(frozen=True)
class AssetVaultEntry:
    """Metadata for a single encrypted asset."""

    original_rel_path: str
    encrypted_rel_path: str
    plaintext_sha256: str
    plaintext_size: int
    encrypted_size: int


@dataclass
class AssetVaultLedger:
    """Ephemeral staging ledger for FR-023 encrypted asset vaulting."""

    applied: bool = False
    entries: list[AssetVaultEntry] = field(default_factory=list)
    skipped_assets: list[str] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "applied": self.applied,
            "encrypted_count": len(self.entries),
            "skipped_count": len(self.skipped_assets),
            "entries": [
                {
                    "original_rel_path": e.original_rel_path,
                    "encrypted_rel_path": e.encrypted_rel_path,
                    "plaintext_sha256": e.plaintext_sha256,
                    "plaintext_size": e.plaintext_size,
                    "encrypted_size": e.encrypted_size,
                }
                for e in self.entries
            ],
        }


def _ensure_asset_crypto_helper() -> tuple[str, Path]:
    javac_bin, java_bin = _resolve_jdk_tools()
    helper_dir = Path(tempfile.gettempdir()) / "appshield_asset_crypto_v1"
    helper_dir.mkdir(parents=True, exist_ok=True)
    java_src = helper_dir / "AppShieldAssetCrypto.java"
    class_file = helper_dir / "AppShieldAssetCrypto.class"
    if not class_file.is_file():
        java_src.write_text(_ASSET_CRYPTO_JAVA, encoding="utf-8")
        proc = subprocess.run(
            [javac_bin, "--release", "17", str(java_src)],
            cwd=str(helper_dir),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise AssetVaultError(
                f"Failed to compile asset crypto helper: {proc.stderr.strip()}"
            )
    return java_bin, helper_dir


def _matches_patterns(rel_posix: str, patterns: list[str]) -> bool:
    name = Path(rel_posix).name
    return any(
        fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(name, pat)
        for pat in patterns
    )


def stage_asset_vault_android(
    *,
    app_module_dir: Path,
    cfg: DataProtectionConfig,
) -> AssetVaultLedger:
    """
    Encrypt eligible assets in `app/src/main/assets/` inside the staging sandbox
    and stage `AppShieldAssetVault.java`. Never modifies original source files.
    """
    if not cfg.enabled or not cfg.vault_assets:
        return AssetVaultLedger(applied=False)

    assets_dir = app_module_dir / "src" / "main" / "assets"
    if not assets_dir.is_dir():
        return AssetVaultLedger(applied=True)

    raw_master = secrets.token_bytes(32)
    share_a = secrets.token_bytes(32)
    share_b = bytes(a ^ b for a, b in zip(raw_master, share_a))
    aes_key = hashlib.sha256(raw_master).digest()
    aes_key_b64 = base64.b64encode(aes_key).decode("ascii")

    entries: list[AssetVaultEntry] = []
    skipped: list[str] = []
    candidate_files = sorted(p for p in assets_dir.rglob("*") if p.is_file())
    if not candidate_files:
        return AssetVaultLedger(applied=True)

    java_bin, helper_dir = _ensure_asset_crypto_helper()

    for asset_file in candidate_files:
        rel_posix = asset_file.relative_to(assets_dir).as_posix()
        if _matches_patterns(rel_posix, cfg.asset_exclude_patterns) or (
            rel_posix.endswith(".enc")
        ):
            skipped.append(rel_posix)
            continue
        if not _matches_patterns(rel_posix, cfg.asset_include_patterns):
            skipped.append(rel_posix)
            continue

        pt_bytes = asset_file.read_bytes()
        pt_sha = hashlib.sha256(pt_bytes).hexdigest().lower()
        iv_b64 = base64.b64encode(secrets.token_bytes(12)).decode("ascii")
        enc_path = asset_file.parent / f"{asset_file.name}.enc"
        proc = subprocess.run(
            [
                java_bin,
                "-cp",
                str(helper_dir),
                "AppShieldAssetCrypto",
                aes_key_b64,
                iv_b64,
                rel_posix,
                str(asset_file),
                str(enc_path),
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if proc.returncode != 0 or not enc_path.is_file():
            raise AssetVaultError(
                f"AES-GCM encryption failed for asset '{rel_posix}': {proc.stderr.strip()}"
            )
        enc_size = enc_path.stat().st_size
        asset_file.unlink()
        entries.append(
            AssetVaultEntry(
                original_rel_path=rel_posix,
                encrypted_rel_path=f"{rel_posix}.enc",
                plaintext_sha256=pt_sha,
                plaintext_size=len(pt_bytes),
                encrypted_size=enc_size,
            )
        )

    index_payload = {
        "schema_version": "1.0",
        "algorithm": "AES/GCM/NoPadding",
        "encrypted_assets": [
            {
                "path": e.original_rel_path,
                "enc_path": e.encrypted_rel_path,
                "plaintext_sha256": e.plaintext_sha256,
            }
            for e in entries
        ],
    }
    (assets_dir / ASSET_VAULT_INDEX).write_text(
        json.dumps(index_payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    java_dir = app_module_dir / "src" / "main" / "java" / "com" / "appshield" / "vault"
    java_dir.mkdir(parents=True, exist_ok=True)
    java_src = _ASSET_VAULT_RUNTIME_TEMPLATE.format(
        share_a_lit=json.dumps(base64.b64encode(share_a).decode("ascii")),
        share_b_lit=json.dumps(base64.b64encode(share_b).decode("ascii")),
    )
    (java_dir / "AppShieldAssetVault.java").write_text(java_src, encoding="utf-8")

    return AssetVaultLedger(
        applied=True,
        entries=entries,
        skipped_assets=skipped,
    )


def verify_asset_vault_apk(
    apk_path: Path,
    ledger: AssetVaultLedger,
) -> tuple[bool, list[str]]:
    """
    Verify packaged APK contains `.enc` blobs for all vaulted assets,
    excludes original plaintext asset files, and includes `appshield_asset_vault.json`.
    """
    if not ledger.applied:
        return True, []
    if not ledger.entries:
        return True, ["No matching assets required encryption."]

    issues: list[str] = []
    with zipfile.ZipFile(apk_path, "r") as zf:
        names = set(zf.namelist())
        is_aab = "BundleConfig.pb" in names or any(
            n.endswith("/assets/" + ASSET_VAULT_INDEX) for n in names
        )
        if not is_aab:
            if f"assets/{ASSET_VAULT_INDEX}" not in names:
                issues.append(f"Missing assets/{ASSET_VAULT_INDEX} in APK.")
        else:
            if not any(n.endswith(f"/assets/{ASSET_VAULT_INDEX}") for n in names):
                issues.append(f"Missing <module>/assets/{ASSET_VAULT_INDEX} in AAB.")
        for entry in ledger.entries:
            if not is_aab:
                plain_zip = f"assets/{entry.original_rel_path}"
                enc_zip = f"assets/{entry.encrypted_rel_path}"
                if plain_zip in names:
                    issues.append(
                        f"Plaintext asset leaked into packaged APK: '{plain_zip}'."
                    )
                if enc_zip not in names:
                    issues.append(f"Encrypted asset missing from APK: '{enc_zip}'.")
                else:
                    blob = zf.read(enc_zip)
                    if len(blob) < 28:
                        issues.append(f"Encrypted asset '{enc_zip}' is truncated.")
            else:
                plain_matches = [
                    n for n in names if n.endswith(f"/assets/{entry.original_rel_path}")
                ]
                enc_matches = [
                    n
                    for n in names
                    if n.endswith(f"/assets/{entry.encrypted_rel_path}")
                ]
                if plain_matches:
                    issues.append(
                        f"Plaintext asset leaked into packaged AAB: '{plain_matches[0]}'."
                    )
                if not enc_matches:
                    issues.append(
                        f"Encrypted asset missing from AAB: '<module>/assets/{entry.encrypted_rel_path}'."
                    )
                else:
                    blob = zf.read(enc_matches[0])
                    if len(blob) < 28:
                        issues.append(
                            f"Encrypted asset '{enc_matches[0]}' is truncated."
                        )
    return len(issues) == 0, issues
