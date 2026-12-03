package com.resqnet.app.dtn.model

/**
 * Priority classes for DTN store-carry-forward message queueing.
 *
 * Higher integer values represent higher forwarding priority:
 * - [CRITICAL] (2): Life-safety emergencies, active entrapment. Forwarded first. Never evicted.
 * - [URGENT] (1): Medical requests without immediate life failure, hazards.
 * - [ROUTINE] (0): Informational status, general inquiries.
 */
enum class DtnPriority(val rawValue: Int) {
    ROUTINE(0),
    URGENT(1),
    CRITICAL(2);

    companion object {
        fun fromInt(value: Int): DtnPriority = when (value) {
            2 -> CRITICAL
            1 -> URGENT
            0 -> ROUTINE
            else -> ROUTINE
        }
    }
}
