package com.example.telegrambackup

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

/**
 * Syncora Worker v2 client.
 * API contracts are matched to the uploaded worker.bundle.js.
 * The Worker receives metadata only; file bytes go directly to Telegram.
 */
class SyncoraWorkerClient(private val prefs: PrefsManager) {
    companion object {
        const val BASE_URL = "https://syncora-chunk-manager.ahamedsujon495.workers.dev"
    }

    private val http = OkHttpClient.Builder()
        .connectTimeout(25, TimeUnit.SECONDS)
        .writeTimeout(60, TimeUnit.SECONDS)
        .readTimeout(60, TimeUnit.SECONDS)
        .build()
    private val jsonType = "application/json; charset=utf-8".toMediaType()

    fun post(path: String, body: JSONObject, authenticated: Boolean = true): JSONObject {
        val builder = Request.Builder()
            .url(BASE_URL.trimEnd('/') + path)
            .post(body.toString().toRequestBody(jsonType))
        if (authenticated) {
            val token = prefs.activationToken
            if (token.isBlank()) throw IOException("Activation token missing")
            builder.header("Authorization", "Bearer $token")
        }
        http.newCall(builder.build()).execute().use { response ->
            val raw = response.body?.string().orEmpty()
            val result = try { JSONObject(raw) } catch (_: Exception) {
                JSONObject().put("error", "Invalid server response")
            }
            if (!response.isSuccessful || result.optBoolean("success", false).not()) {
                throw IOException(result.optString("error", "Worker request failed (${response.code})"))
            }
            return result
        }
    }

    fun activate(code: String, deviceId: String): JSONObject =
        post("/activate", JSONObject().put("code", code).put("device_id", deviceId), false)

    fun verify(code: String, deviceId: String): JSONObject =
        post("/verify", JSONObject().put("code", code).put("device_id", deviceId), false)

    fun registerFile(fileId: String, name: String, size: Long, mime: String, sha256: String, total: Int) =
        post("/api/files/register", JSONObject()
            .put("file_id", fileId).put("file_name", name).put("size_bytes", size)
            .put("mime_type", mime).put("sha256", sha256).put("total_chunks", total))

    fun sendManifest(fileId: String, chunks: List<JSONObject>) =
        post("/api/files/manifest", JSONObject().put("file_id", fileId).put("chunks", org.json.JSONArray(chunks)))

    fun checkChunk(hash: String, size: Long) =
        post("/api/chunks/check", JSONObject().put("chunk_hash", hash).put("size_bytes", size))

    fun claimChunk(fileId: String, hash: String, index: Int, total: Int, size: Long) =
        post("/api/chunks/claim", JSONObject()
            .put("file_id", fileId).put("chunk_hash", hash).put("chunk_index", index)
            .put("total_chunks", total).put("size_bytes", size))

    fun confirmChunk(hash: String, size: Long, telegramRef: String, messageId: Long) =
        post("/api/chunks/confirm", JSONObject()
            .put("chunk_hash", hash).put("size_bytes", size)
            .put("telegram_ref", telegramRef).put("telegram_message_id", messageId))

    fun markUnknown(hash: String, reason: String) =
        post("/api/chunks/unknown", JSONObject().put("chunk_hash", hash).put("reason", reason))

    fun fileStatus(fileId: String) =
        post("/api/files/status", JSONObject().put("file_id", fileId))

    fun registerDevice(deviceName: String, appVersion: String) =
        post("/api/device/register", JSONObject()
            .put("device_name", deviceName).put("app_version", appVersion))
}
