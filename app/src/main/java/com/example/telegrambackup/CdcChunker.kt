package com.example.telegrambackup

import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest

data class CdcRange(val index: Int, val offset: Long, val length: Long, val sha256: String)

/**
 * Deterministic Gear-hash content-defined chunking.
 * Boundaries depend on byte content, not fixed offsets.
 */
object CdcChunker {
    private const val MIN_CHUNK = 5L * 1024 * 1024
    private const val TARGET_MASK = (1L shl 25) - 1L // average boundary near 32 MiB
    private const val MAX_CHUNK = 45L * 1024 * 1024
    private val gear = LongArray(256).also { table ->
        var x = 0x9E3779B97F4A7C15UL.toLong()
        for (i in table.indices) {
            x = x xor (x shl 13)
            x = x xor (x ushr 7)
            x = x xor (x shl 17)
            table[i] = x
        }
    }

    fun split(file: File): List<CdcRange> {
        val out = ArrayList<CdcRange>()
        val buffer = ByteArray(64 * 1024)
        RandomAccessFile(file, "r").use { raf ->
            var start = 0L
            var pos = 0L
            var rolling = 0L
            while (pos < file.length()) {
                val n = raf.read(buffer, 0, minOf(buffer.size.toLong(), file.length() - pos).toInt())
                if (n <= 0) break
                for (i in 0 until n) {
                    val b = buffer[i].toInt() and 0xff
                    rolling = (rolling shl 1) + gear[b]
                    pos++
                    val len = pos - start
                    val cut = len >= MIN_CHUNK && ((rolling and TARGET_MASK) == 0L || len >= MAX_CHUNK)
                    if (cut) {
                        out.add(CdcRange(out.size, start, len, hashRange(file, start, len)))
                        start = pos
                        rolling = 0L
                    }
                }
            }
            if (pos > start) out.add(CdcRange(out.size, start, pos - start, hashRange(file, start, pos - start)))
        }
        return out
    }

    fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { input ->
            val b = ByteArray(128 * 1024)
            while (true) {
                val n = input.read(b)
                if (n < 0) break
                digest.update(b, 0, n)
            }
        }
        return digest.digest().toHex()
    }

    fun copyRange(source: File, target: File, offset: Long, length: Long) {
        RandomAccessFile(source, "r").use { input ->
            input.seek(offset)
            target.outputStream().buffered().use { output ->
                val buffer = ByteArray(128 * 1024)
                var remaining = length
                while (remaining > 0) {
                    val n = input.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
                    if (n < 0) throw java.io.EOFException("Unexpected end of source file")
                    output.write(buffer, 0, n)
                    remaining -= n
                }
            }
        }
    }

    private fun hashRange(file: File, offset: Long, length: Long): String {
        val digest = MessageDigest.getInstance("SHA-256")
        RandomAccessFile(file, "r").use { raf ->
            raf.seek(offset)
            val buffer = ByteArray(128 * 1024)
            var remaining = length
            while (remaining > 0) {
                val n = raf.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
                if (n < 0) throw java.io.EOFException("Unexpected end of chunk")
                digest.update(buffer, 0, n)
                remaining -= n
            }
        }
        return digest.digest().toHex()
    }

    private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }
}
