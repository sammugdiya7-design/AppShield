package com.appshield.kotlinsample

import android.app.Activity
import android.os.Bundle
import android.util.Log
import android.widget.TextView

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val token = SecretConfig.getSyntheticToken()
        Log.i("APPSHIELD_KT", "KOTLIN_OK_LEN=${token.length}")
        val tv = TextView(this)
        tv.text = "Kotlin Sample Ready"
        setContentView(tv)
    }
}
