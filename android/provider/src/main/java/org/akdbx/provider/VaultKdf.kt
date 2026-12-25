package org.akdbx.provider

import app.keemobile.kotpass.cryptography.format.KdfProvider
import app.keemobile.kotpass.database.header.KdfParameters
import com.lambdapioneer.argon2kt.Argon2Kt
import com.lambdapioneer.argon2kt.Argon2Mode
import com.lambdapioneer.argon2kt.Argon2Version
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/** Bound work before processing a file's unauthenticated header. Use native Argon2 on phones. */
internal object VaultKdf : KdfProvider {
    override fun transformKey(kdfParameters: KdfParameters, compositeKey: ByteArray): ByteArray {
        return when (val params = kdfParameters) {
            is KdfParameters.Argon2 -> {
                require(params.memory in 8192UL..268435456UL && params.parallelism in 1U..16U)
                require(params.iterations in 1UL..64UL && params.memory * params.iterations <= 2147483648UL)
                require(params.secretKey == null && params.associatedData == null)
                val mode = when (params.variant) {
                    KdfParameters.Argon2.Variant.Argon2d -> Argon2Mode.ARGON2_D
                    KdfParameters.Argon2.Variant.Argon2id -> Argon2Mode.ARGON2_ID
                }
                val version = Argon2Version.entries.single { it.version.toUInt() == params.version }
                Argon2Kt().hash(mode, compositeKey, params.salt.toByteArray(),
                    params.iterations.toInt(), params.memory.toInt() / 1024, params.parallelism.toInt(),
                    32, version).rawHashAsByteArray()
            }
            is KdfParameters.Aes -> {
                require(params.rounds in 1UL..10000000UL && params.seed.size == 32)
                // KeePass AES-KDF transforms two independent blocks. This never encrypts vault content.
                @android.annotation.SuppressLint("GetInstance")
                val cipher = Cipher.getInstance("AES/ECB/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(params.seed.toByteArray(), "AES"))
                val work = compositeKey.copyOf()
                try {
                    repeat(params.rounds.toInt()) { check(cipher.update(work, 0, work.size, work, 0) == work.size) }
                    work.hash()
                } finally { work.fill(0) }
            }
        }
    }
}
