package com.resqnet.app.domain.sos

enum class EmergencyCategory(val displayLabel: String) {
    MEDICAL("Medical"),
    FLOOD("Flood"),
    FIRE("Fire"),
    OTHER("Other");

    companion object {
        fun fromLabel(label: String): EmergencyCategory? {
            val normalized = label.trim()
            return entries.firstOrNull {
                it.displayLabel.equals(normalized, ignoreCase = true) ||
                    it.name.equals(normalized, ignoreCase = true)
            }
        }
    }
}
