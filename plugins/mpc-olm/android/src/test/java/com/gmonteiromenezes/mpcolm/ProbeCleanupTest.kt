package com.gmonteiromenezes.mpcolm

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import kotlin.io.path.createTempDirectory

class ProbeCleanupTest {
    @Test
    fun leftoverReportsExistingProbeFilesUntilDeleted() {
        val dir = createTempDirectory("mpc-probe-cleanup").toFile()
        try {
            val base = "olm.probe.alice.account"
            File(dir, base).writeText("x")
            File(dir, "$base.bak").writeText("y")
            File(dir, "$base.new").writeText("z")
            assertEquals(3, ProbeCleanup.leftoverLegacyProbeFiles(dir, base).size)
            File(dir, base).delete()
            File(dir, "$base.bak").delete()
            File(dir, "$base.new").delete()
            assertTrue(ProbeCleanup.leftoverLegacyProbeFiles(dir, base).isEmpty())
        } finally {
            dir.deleteRecursively()
        }
    }
}
