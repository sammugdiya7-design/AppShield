package com.appshield.nativefixture;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public class MainActivity extends Activity {
    private static final String TAG = "APPSHIELD_NAT";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String ping = NativeBridge.nativePing();
        int check = NativeBridge.nativeCheck(21);
        int mixInt = NativeBridge.nativeMix(5);
        String mixTag = NativeBridge.nativeMix(5, "C4");
        String echo = NativeBridge.native_echo_v1("OK");
        NativeSummaryFormatter formatter = new NativeSummaryFormatter("C4");
        String summary = formatter.formatResult(ping, check)
                + " mix=" + mixInt
                + " tag=" + mixTag
                + " echo=" + echo;
        Log.i(TAG, "JNI_RESULT=" + summary + " fmt=" + formatter.toString());

        TextView tv = new TextView(this);
        tv.setText(summary);
        setContentView(tv);
    }
}
