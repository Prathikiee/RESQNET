package com.resqnet.app.domain.sos

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class EmergencyCategoryTest {

    @Test
    fun fromLabel_mapsAllStandardCategories() {
        assertEquals(EmergencyCategory.MEDICAL, EmergencyCategory.fromLabel("Medical"))
        assertEquals(EmergencyCategory.FLOOD, EmergencyCategory.fromLabel("Flood"))
        assertEquals(EmergencyCategory.FIRE, EmergencyCategory.fromLabel("Fire"))
        assertEquals(EmergencyCategory.OTHER, EmergencyCategory.fromLabel("Other"))
    }

    @Test
    fun fromLabel_isCaseInsensitive() {
        assertEquals(EmergencyCategory.MEDICAL, EmergencyCategory.fromLabel("medical"))
        assertEquals(EmergencyCategory.FLOOD, EmergencyCategory.fromLabel("FLOOD"))
        assertEquals(EmergencyCategory.FIRE, EmergencyCategory.fromLabel("fIrE"))
        assertEquals(EmergencyCategory.OTHER, EmergencyCategory.fromLabel("other"))
    }

    @Test
    fun fromLabel_trimsLeadingAndTrailingWhitespace() {
        assertEquals(EmergencyCategory.MEDICAL, EmergencyCategory.fromLabel("  Medical  "))
        assertEquals(EmergencyCategory.FIRE, EmergencyCategory.fromLabel("\tFire\n"))
        assertEquals(EmergencyCategory.FLOOD, EmergencyCategory.fromLabel("  flood "))
    }

    @Test
    fun fromLabel_returnsNullForUnknownAndBlankLabels() {
        assertNull(EmergencyCategory.fromLabel(""))
        assertNull(EmergencyCategory.fromLabel("   "))
        assertNull(EmergencyCategory.fromLabel("Unknown"))
        assertNull(EmergencyCategory.fromLabel("Earthquake"))
    }
}
