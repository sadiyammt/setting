package com.example.telegrambackup

import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import java.util.concurrent.Executors

class ActivationActivity : AppCompatActivity() {
    private lateinit var prefs: PrefsManager
    private lateinit var codeInput: EditText
    private lateinit var status: TextView
    private lateinit var progress: ProgressBar
    private val executor = Executors.newSingleThreadExecutor()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = PrefsManager(this)
        buildUi()
        if (prefs.activationCode.isNotBlank()) verifySavedCode()
    }

    private fun buildUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(28, 36, 28, 36)
        }
        root.addView(TextView(this).apply {
            text = "Syncora Activation"
            textSize = 25f
            gravity = Gravity.CENTER
        }, LinearLayout.LayoutParams(-1, -2))
        root.addView(TextView(this).apply {
            text = "Enter your activation code to continue"
            textSize = 15f
            gravity = Gravity.CENTER
            setPadding(0, 10, 0, 24)
        })
        codeInput = EditText(this).apply {
            hint = "XXXX-XXXX-XXXX"
            singleLine = true
            setText(prefs.activationCode)
        }
        root.addView(codeInput, LinearLayout.LayoutParams(-1, -2))
        val activate = Button(this).apply {
            text = "Activate"
            setOnClickListener { activateCode() }
        }
        root.addView(activate, LinearLayout.LayoutParams(-1, -2))
        progress = ProgressBar(this).apply { visibility = View.GONE }
        root.addView(progress)
        status = TextView(this).apply {
            textSize = 14f
            gravity = Gravity.CENTER
            setPadding(0, 16, 0, 0)
        }
        root.addView(status, LinearLayout.LayoutParams(-1, -2))
        setContentView(root)
    }

    private fun verifySavedCode() {
        status.text = "Checking saved activation…"
        progress.visibility = View.VISIBLE
        executor.execute {
            try {
                val code = prefs.activationCode
                val result = SyncoraWorkerClient(prefs).verify(code, prefs.workerDeviceId)
                val token = result.optString("token")
                if (token.isBlank()) error("Worker did not return a refreshed activation token")
                prefs.activationToken = token
                prefs.lastLicenseCheckAt = System.currentTimeMillis()
                try { SyncoraWorkerClient(prefs).registerDevice(android.os.Build.MODEL, "1.0") } catch (_: Exception) {}
                runOnUiThread { openMain() }
            } catch (e: Exception) {
                val message = e.message.orEmpty().lowercase()
                val definitiveLicenseFailure = listOf("revoked", "expired", "license invalid", "invalid activation code", "code used").any { message.contains(it) }
                val cachedTokenUsable = !definitiveLicenseFailure && tokenNotExpired(prefs.activationToken)
                runOnUiThread {
                    progress.visibility = View.GONE
                    if (cachedTokenUsable) {
                        status.text = "Offline mode — saved activation token is still within its 30-day validity"
                        openMain()
                    } else {
                        if (definitiveLicenseFailure) prefs.clearActivation()
                        status.text = "Activation needs attention: ${e.message ?: "check your internet"}"
                    }
                }
            }
        }
    }

    private fun activateCode() {
        val code = codeInput.text.toString().trim().uppercase()
        if (code.isBlank()) {
            status.text = "Enter an activation code"
            return
        }
        progress.visibility = View.VISIBLE
        status.text = "Activating…"
        executor.execute {
            try {
                val result = SyncoraWorkerClient(prefs).activate(code, prefs.workerDeviceId)
                val token = result.optString("token")
                if (token.isBlank()) error("Worker did not return an activation token")
                prefs.activationCode = code
                prefs.activationToken = token
                prefs.lastLicenseCheckAt = System.currentTimeMillis()
                try { SyncoraWorkerClient(prefs).registerDevice(android.os.Build.MODEL, "1.0") } catch (_: Exception) {}
                runOnUiThread { openMain() }
            } catch (e: Exception) {
                runOnUiThread {
                    progress.visibility = View.GONE
                    status.text = e.message ?: "Activation failed"
                }
            }
        }
    }

    private fun tokenNotExpired(token: String): Boolean {
        return try {
            val payloadPart = token.split(".").getOrNull(1) ?: return false
            val bytes = android.util.Base64.decode(
                payloadPart,
                android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING
            )
            val exp = org.json.JSONObject(String(bytes, Charsets.UTF_8)).optLong("exp", 0L)
            exp > System.currentTimeMillis() / 1000L
        } catch (_: Exception) { false }
    }

    private fun openMain() {
        startActivity(android.content.Intent(this, MainActivity::class.java))
        finish()
    }

    override fun onDestroy() {
        executor.shutdown()
        super.onDestroy()
    }
}
