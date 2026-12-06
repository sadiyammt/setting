package com.example.telegrambackup

import android.content.ContentResolver
import android.net.Uri
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.asRequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.File
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * Telegram Bot API-র sendDocument এন্ডপয়েন্ট ব্যবহার করে ফাইল পাঠায়।
 * sendDocument ব্যবহার করা হয়েছে (sendPhoto নয়) কারণ এতে ছবি/ভিডিও/যেকোনো
 * ফাইল অরিজিনাল কোয়ালিটিতে যায়, Telegram কম্প্রেস করে না।
 */
class TelegramUploader(private val botToken: String, private val chatId: String) {

    // বড় ফাইলে আপলোড সময় বেশি লাগে — আগে টাইমআউট কম থাকায় সার্ভারে ফাইল
    // পৌঁছানোর পরও ক্লায়েন্ট-সাইডে "ব্যর্থ" ধরে নিয়ে আবার পাঠানোর (ডুপ্লিকেট) সম্ভাবনা ছিল
    private val client = OkHttpClient.Builder()
        .connectTimeout(30, TimeUnit.SECONDS)
        .writeTimeout(300, TimeUnit.SECONDS)
        .readTimeout(180, TimeUnit.SECONDS)
        .build()

    /**
     * localFile: আপলোড করার জন্য ক্যাশে কপি করা আসল ফাইল
     * caption: ফাইলের নাম/পাথ ক্যাপশন হিসেবে দেখানো হবে, যাতে কোনটা কী বোঝা যায়
     *
     * রিটার্ন করে true যদি সফল হয়, false হলে কলিং কোড পরে আবার চেষ্টা করবে।
     */
    data class UploadResult(val telegramFileId: String, val messageId: Long)

    fun uploadFile(localFile: File, caption: String): Boolean =
        uploadFileWithResult(localFile, caption) != null

    /** Return Telegram file_id/message_id only after Telegram confirms success. */
    fun uploadFileWithResult(localFile: File, caption: String): UploadResult? {
        if (!localFile.exists() || localFile.length() == 0L) return null
        if (localFile.length() > 50L * 1024 * 1024) return null

        val requestBody = MultipartBody.Builder()
            .setType(MultipartBody.FORM)
            .addFormDataPart("chat_id", chatId)
            .addFormDataPart("caption", caption.take(1024))
            .addFormDataPart("document", localFile.name, localFile.asRequestBody(guessMediaType(localFile.name)))
            .build()

        val request = Request.Builder()
            .url("https://api.telegram.org/bot$botToken/sendDocument")
            .post(requestBody)
            .build()

        return try {
            client.newCall(request).execute().use { response ->
                val raw = response.body?.string() ?: ""
                if (!response.isSuccessful) return null
                val json = JSONObject(raw)
                if (!json.optBoolean("ok", false)) return null
                val message = json.optJSONObject("result") ?: return null
                val document = message.optJSONObject("document") ?: return null
                val fileId = document.optString("file_id")
                if (fileId.isBlank()) return null
                UploadResult(fileId, message.optLong("message_id", 0L))
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun guessMediaType(fileName: String) = when {
        fileName.endsWith(".jpg", true) || fileName.endsWith(".jpeg", true) -> "image/jpeg".toMediaTypeOrNull()
        fileName.endsWith(".png", true) -> "image/png".toMediaTypeOrNull()
        fileName.endsWith(".mp4", true) -> "video/mp4".toMediaTypeOrNull()
        fileName.endsWith(".pdf", true) -> "application/pdf".toMediaTypeOrNull()
        else -> "application/octet-stream".toMediaTypeOrNull()
    }
}
