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
        String summary = ping + ":" + check;
        Log.i(TAG, "JNI_RESULT=" + summary);

        TextView tv = new TextView(this);
        tv.setText(summary);
        setContentView(tv);
    }
}
