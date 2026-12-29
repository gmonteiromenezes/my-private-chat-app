package com.gmonteiromenezes.mpcolm

/** Names of leftover #6 wrapped pickle files (and AtomicFile siblings). */
object ProbeNames {
    fun isLegacyOlmProbeName(name: String): Boolean {
        val base = name.removeSuffix(".bak").removeSuffix(".new")
        return base.startsWith("olm.probe")
    }
}
