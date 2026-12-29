package com.gmonteiromenezes.mpcolm

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProbeNamesTest {
    @Test
    fun marksLegacyOlmProbeFilesIncludingAtomicSiblings() {
        assertTrue(ProbeNames.isLegacyOlmProbeName("olm.probe.pickle_key"))
        assertTrue(ProbeNames.isLegacyOlmProbeName("olm.probe.alice.account"))
        assertTrue(ProbeNames.isLegacyOlmProbeName("olm.probe.seen_sessions.bak"))
        assertTrue(ProbeNames.isLegacyOlmProbeName("olm.probe.bob.session.new"))
        assertFalse(ProbeNames.isLegacyOlmProbeName("db_key.wrap"))
        assertFalse(ProbeNames.isLegacyOlmProbeName("pickle_key.wrap"))
        assertFalse(ProbeNames.isLegacyOlmProbeName("mpc-olm-probe.sqlite"))
    }
}
