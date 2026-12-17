package io.github.yawasau.speedbackup.webview

import java.util.concurrent.TimeUnit

internal data class SuManager(val name: String, val pkg: String?) {
    companion object {
        private const val reSukiPackage = "com.resukisu.resukisu"

        // Package names identify launch candidates, never the active su implementation.
        private val known by lazy {
            mapOf(
                "KernelSU" to mapOf(
                    "me.weishu.kernelsu" to "KernelSU|KOWSU|RKSU|xxKSU|MKSU",
                    "io.github.a13e300.mksu" to "MKSU",
                    "com.rifsxd.ksunext" to "KernelSU Next|KernelSU-Next",
                    "com.sukisu.nova" to "SukiSU Nova|SukiSU",
                    "com.sukisu.ultra" to "SukiSU Ultra|SukiSU",
                    reSukiPackage to "ReSukiSU|BakaSU",
                    "com.kazesu.manager" to "KazeSU",
                    "org.rouyashiki.yukisu" to "YukiSU",
                    "me.yuki.fina" to "FinaSU",
                    "com.sakisu.sakisu" to "SakiSU",
                    "com.xecpro.kernel" to "XECKernel Ultra",
                    "com.twj.wksu" to "Wild KSU"
                ),
                "Magisk" to mapOf(
                    "com.topjohnwu.magisk" to "Magisk|Magisk But Expressive",
                    "io.github.vvb2060.magisk" to "Magisk Alpha|Magisk|Alpha",
                    "io.github.huskydg.magisk" to "Magisk Delta|Kitsune Mask|Magisk"
                ),
                "APatch" to mapOf("me.bmax.apatch" to "APatch", "me.yuki.folk" to "FolkPatch"),
                "UPatch" to mapOf("dev.upatch.manager" to "UPatch"),
                "IcePatch" to mapOf("com.anatdx.icepatch" to "IcePatch"),
                "SKRoot" to mapOf("com.linux.permissionmanager" to "SKRoot|SKRoot Pro"),
                "SuperSU" to mapOf("eu.chainfire.supersu" to "SuperSU"),
                "Superuser" to mapOf(
                    "com.noshufou.android.su" to "Superuser",
                    "com.koushikdutta.superuser" to "Superuser",
                    "me.phh.superuser" to "Superuser|phh Superuser"
                )
            )
        }

        fun launchCandidates(pm: android.content.pm.PackageManager, identity: SuManager?): List<SuManager> {
            val family = when (identity?.name) {
                "Kitsune Mask" -> "Magisk"
                "KernelPatch" -> "APatch"
                "SKRoot Pro" -> "SKRoot"
                "phh Superuser" -> "Superuser"
                else -> identity?.name?.takeIf { it in known }
            }
            val result = mutableListOf<SuManager>()
            for ((group, packages) in known) {
                if (identity?.pkg == null && family != null && group != family) continue
                for ((base, aliases) in packages) {
                    if (identity?.pkg != null && base != identity.pkg) continue
                    for (pkg in if (group == "KernelSU") listOf(base, "$base.pr") else listOf(base)) {
                        val label = try {
                            pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
                        } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
                            continue
                        } catch (_: RuntimeException) {
                            continue
                        }
                        val plain = label.removeSuffix(" PR")
                        if (aliases.split('|').none { it.equals(plain, ignoreCase = true) }) continue
                        // These two distinct managers share a package, not just a display alias.
                        if (base == reSukiPackage && identity?.pkg == base &&
                            !plain.equals(identity.name, ignoreCase = true)) continue
                        val candidate = SuManager(label, pkg)
                        if (entry(pm, candidate) != null) result.add(candidate)
                    }
                }
            }
            return result
        }

        fun entry(pm: android.content.pm.PackageManager, candidate: SuManager): android.content.Intent? {
            val pkg = candidate.pkg ?: return null
            return try {
                pm.getLaunchIntentForPackage(pkg)?.takeIf { it.component?.packageName == pkg }
            } catch (_: RuntimeException) { null }
        }

        fun detect(): SuManager? {
            val process = try {
                ProcessBuilder("su", "-v").redirectErrorStream(true).start()
            } catch (_: java.io.IOException) { return null }
            try {
                process.outputStream.close()
                if (!process.waitFor(2, TimeUnit.SECONDS) || process.exitValue() != 0) return null
                val bytes = ByteArray(512)
                val n = process.inputStream.read(bytes)
                return if (n > 0) fromVersion(String(bytes, 0, n, Charsets.UTF_8)) else null
            } catch (_: java.io.IOException) { return null }
            catch (_: InterruptedException) { Thread.currentThread().interrupt(); return null }
            finally {
                process.destroyForcibly()
                process.inputStream.close()
            }
        }

        fun fromVersion(version: String): SuManager? {
            val v = version.lowercase(java.util.Locale.ROOT)
            val ksu = listOf("kernelsu", "sukisu", "bakasu").any(v::contains)
            val ap = v.contains("apatch") || v.contains("kernelpatch")
            val magisk = v.contains("magisk") || v.contains("kitsune")
            val families = listOf(ksu, ap, magisk).count { it }
            if (families > 1) return null
            val product = version.substringAfterLast(':').trim()
            val token = product.lowercase(java.util.Locale.ROOT)
            if (families == 0) {
                val tail = " me.phh.superuser cm-su subind suinit"
                val value = v.trim()
                if (value.length > tail.length && value.endsWith(tail) &&
                    value.dropLast(tail.length).all { it in '0'..'9' })
                    return SuManager("phh Superuser", null)
                val label = when (token) {
                    "icepatch" -> "IcePatch"
                    "upatch" -> "UPatch"
                    "supersu" -> "SuperSU"
                    "superuser" -> "Superuser"
                    "skroot" -> "SKRoot"
                    "skroot pro" -> "SKRoot Pro"
                    else -> product.takeIf {
                        ':' in version && it.length in 4..32 && token.first() in 'a'..'z' &&
                            token.all { c -> c in 'a'..'z' || c in '0'..'9' || c == '-' } &&
                            (token.endsWith("su") || token.endsWith("patch"))
                    } ?: return null
                }
                return SuManager(label, null)
            }
            // Some forks put their name before the generic KernelSU suffix.
            val branch = if (ksu && ':' in v) {
                v.splitToSequence(':').map { it.trim() }.filter {
                    when (it) {
                        "bakasu", "resukisu", "sukisu nova", "sukisu-nova",
                        "sukisu ultra", "sukisu-ultra", "kernelsu-next", "kernelsu next" -> true
                        else -> false
                    }
                }.singleOrNull().orEmpty()
            } else token
            return when {
                token == "apatch(folkpatch)" -> SuManager("FolkPatch", "me.yuki.folk")
                ap -> SuManager(if ("apatch" in v) "APatch" else "KernelPatch", null)
                magisk -> SuManager(if ("kitsune" in v) "Kitsune Mask" else "Magisk", null)
                branch == "bakasu" -> SuManager("BakaSU", reSukiPackage)
                branch == "resukisu" -> SuManager("ReSukiSU", reSukiPackage)
                branch in listOf("sukisu nova", "sukisu-nova") -> SuManager("SukiSU Nova", "com.sukisu.nova")
                branch in listOf("sukisu ultra", "sukisu-ultra") -> SuManager("SukiSU Ultra", "com.sukisu.ultra")
                branch in listOf("kernelsu-next", "kernelsu next") -> SuManager("KernelSU Next", "com.rifsxd.ksunext")
                else -> SuManager("KernelSU", null)
            }
        }
    }
}
