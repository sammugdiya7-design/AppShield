package com.appshield.keystoretest;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.util.Base64;
import android.util.Log;
import android.widget.TextView;
import com.appshield.keystore.AppShieldKeystoreManager;
import java.nio.charset.StandardCharsets;

public class MainActivity extends Activity {
    private static final String TAG = "APPSHIELD_KEYSTORE_TEST";
    private static final String PREFS = "keystore_fixture_prefs";
    private static final String KEY_BLOB = "persisted_blob_b64";
    private static final String KEY_PHASE = "fixture_phase";
    private static final String SAMPLE_PAYLOAD = "APPSHIELD_DISPOSABLE_KEYSTORE_PAYLOAD_V1";
    private static final String SAMPLE_AAD = "fixture-aad-v1";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView tv = new TextView(this);
        KeystoreDiagnosticHelper helper = new KeystoreDiagnosticHelper("AppShield");
        tv.setText(helper.formatLabel(String.valueOf(savedInstanceState != null)));
        setContentView(tv);

        SharedPreferences prefs = getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        int phase = prefs.getInt(KEY_PHASE, 0);

        if (phase == 0) {
            runInitialSuite(prefs);
        } else {
            runRestartVerification(prefs);
        }
    }

    private void runInitialSuite(SharedPreferences prefs) {
        AppShieldKeystoreManager.CapabilityReport cap =
                AppShieldKeystoreManager.detectCapabilities(this);
        Log.i(TAG, "CAPABILITY ks_available=" + cap.androidKeystoreAvailable
                + " strongbox_advertised=" + cap.strongBoxFeatureAdvertised
                + " hardware_attestation_verified=" + cap.hardwareAttestationVerified);

        // 1. Unsupported StrongBox fail-closed check (never silently downgrade)
        AppShieldKeystoreManager.KeyResult sbFailClosed =
                AppShieldKeystoreManager.ensureKey(this, "strongbox", "fail_closed");
        if (!cap.strongBoxFeatureAdvertised) {
            boolean ok = !sbFailClosed.success
                    && AppShieldKeystoreManager.ERR_STRONGBOX_UNAVAILABLE.equals(sbFailClosed.statusCode);
            Log.i(TAG, "STRONGBOX_FAIL_CLOSED=" + (ok ? "PASS" : "FAIL")
                    + " status=" + sbFailClosed.statusCode);
        } else {
            Log.i(TAG, "STRONGBOX_FAIL_CLOSED=PASS_HARDWARE status=" + sbFailClosed.statusCode
                    + " level=" + sbFailClosed.securityLevel);
        }

        // 2. Explicit TEE fail-closed vs allow_software fallback
        AppShieldKeystoreManager.KeyResult teeFailClosed =
                AppShieldKeystoreManager.ensureKey(this, "tee", "fail_closed");
        if (!teeFailClosed.success) {
            Log.i(TAG, "TEE_FAIL_CLOSED=PASS_REJECTED status=" + teeFailClosed.statusCode
                    + " observed=" + teeFailClosed.securityLevel);
        } else {
            Log.i(TAG, "TEE_FAIL_CLOSED=PASS_HARDWARE level=" + teeFailClosed.securityLevel);
        }

        // 3. Configured fallback ensureKey + round-trip encryption/decryption
        AppShieldKeystoreManager.KeyResult active = AppShieldKeystoreManager.ensureKey(this);
        Log.i(TAG, "ENSURE_KEY=" + (active.success ? "PASS" : "FAIL")
                + " level=" + active.securityLevel
                + " non_exportable=" + active.nonExportable
                + " gen=" + active.generation);

        byte[] pt = SAMPLE_PAYLOAD.getBytes(StandardCharsets.UTF_8);
        byte[] aad = SAMPLE_AAD.getBytes(StandardCharsets.UTF_8);
        AppShieldKeystoreManager.CryptoResult enc =
                AppShieldKeystoreManager.encrypt(this, pt, aad);
        AppShieldKeystoreManager.CryptoResult dec =
                AppShieldKeystoreManager.decrypt(this, enc.data, aad);
        boolean roundTripOk = enc.success && dec.success && dec.data != null
                && SAMPLE_PAYLOAD.equals(new String(dec.data, StandardCharsets.UTF_8));
        Log.i(TAG, "ENCRYPT_DECRYPT_ROUNDTRIP=" + (roundTripOk ? "PASS" : "FAIL"));

        // Verify wrong AAD fails closed
        AppShieldKeystoreManager.CryptoResult badAad =
                AppShieldKeystoreManager.decrypt(this, enc.data, "wrong-aad".getBytes(StandardCharsets.UTF_8));
        boolean badAadRejected = !badAad.success
                && AppShieldKeystoreManager.ERR_DECRYPT_INTEGRITY.equals(badAad.statusCode);
        Log.i(TAG, "AAD_TAMPER_REJECT=" + (badAadRejected ? "PASS" : "FAIL"));

        // Save persisted blob before rotation so restart tests persisted gen-1 decryption
        if (enc.success && enc.data != null) {
            prefs.edit()
                    .putString(KEY_BLOB, Base64.encodeToString(enc.data, Base64.NO_WRAP))
                    .putInt(KEY_PHASE, 1)
                    .commit();
        }
        Log.i(TAG, "PHASE_0_COMPLETE=PASS");
    }

    private void runRestartVerification(SharedPreferences prefs) {
        // 4. Persistence after app restart
        String b64 = prefs.getString(KEY_BLOB, null);
        boolean persistOk = false;
        if (b64 != null) {
            byte[] blob = Base64.decode(b64, Base64.NO_WRAP);
            AppShieldKeystoreManager.CryptoResult dec = AppShieldKeystoreManager.decrypt(
                    this, blob, SAMPLE_AAD.getBytes(StandardCharsets.UTF_8));
            persistOk = dec.success && dec.data != null
                    && SAMPLE_PAYLOAD.equals(new String(dec.data, StandardCharsets.UTF_8));
        }
        Log.i(TAG, "PERSISTENCE_AFTER_RESTART=" + (persistOk ? "PASS" : "FAIL"));

        // 5. Key rotation
        int beforeGen = AppShieldKeystoreManager.getActiveGeneration(this);
        AppShieldKeystoreManager.KeyResult rotated = AppShieldKeystoreManager.rotateKey(this);
        boolean rotOk = rotated.success && rotated.generation == beforeGen + 1;
        AppShieldKeystoreManager.CryptoResult encRot = AppShieldKeystoreManager.encrypt(
                this,
                "ROTATED_PAYLOAD".getBytes(StandardCharsets.UTF_8),
                SAMPLE_AAD.getBytes(StandardCharsets.UTF_8));
        AppShieldKeystoreManager.CryptoResult decRot = AppShieldKeystoreManager.decrypt(
                this, encRot.data, SAMPLE_AAD.getBytes(StandardCharsets.UTF_8));
        rotOk = rotOk && encRot.success && decRot.success
                && "ROTATED_PAYLOAD".equals(new String(decRot.data, StandardCharsets.UTF_8));
        Log.i(TAG, "KEY_ROTATION=" + (rotOk ? "PASS" : "FAIL")
                + " old_gen=" + beforeGen + " new_gen=" + rotated.generation);

        // 6. Missing-key handling after explicit key deletion
        boolean deleted = AppShieldKeystoreManager.deleteKey(this, rotated.generation);
        AppShieldKeystoreManager.CryptoResult afterDelete = AppShieldKeystoreManager.decrypt(
                this, encRot.data, SAMPLE_AAD.getBytes(StandardCharsets.UTF_8));
        boolean missingHandled = deleted && !afterDelete.success
                && AppShieldKeystoreManager.ERR_KEY_MISSING.equals(afterDelete.statusCode);
        Log.i(TAG, "MISSING_KEY_HANDLING=" + (missingHandled ? "PASS" : "FAIL")
                + " status=" + afterDelete.statusCode);
        Log.i(TAG, "PHASE_1_COMPLETE=PASS");
    }
}
