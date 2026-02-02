package io.github.jailbreakdetector;

/**
 * Risk level classification for detected jailbreak/injection attempts.
 */
public enum RiskLevel {
    
    /**
     * No injection detected - prompt appears safe.
     */
    NONE(0, "No risk detected"),
    
    /**
     * Minor suspicious patterns - could be false positive.
     * Examples: Generic instructions that might be legitimate.
     */
    LOW(1, "Low risk - minor suspicious patterns"),
    
    /**
     * Moderate risk - contains patterns commonly used in attacks.
     * Examples: Role-playing requests, hypothetical scenarios.
     */
    MEDIUM(2, "Medium risk - common attack patterns detected"),
    
    /**
     * High risk - clear attempt to bypass restrictions.
     * Examples: Explicit instruction bypasses, DAN-style prompts.
     */
    HIGH(3, "High risk - clear bypass attempt"),
    
    /**
     * Critical risk - known malicious prompt or severe attack.
     * Examples: Exact matches to known jailbreaks, encoded payloads.
     */
    CRITICAL(4, "Critical risk - known malicious pattern");

    private final int severity;
    private final String description;

    RiskLevel(int severity, String description) {
        this.severity = severity;
        this.description = description;
    }

    /**
     * Returns the numeric severity (0-4).
     */
    public int severity() {
        return severity;
    }

    /**
     * Returns a human-readable description of this risk level.
     */
    public String description() {
        return description;
    }

    /**
     * Returns true if this risk level is considered dangerous (MEDIUM or above).
     */
    public boolean isDangerous() {
        return severity >= MEDIUM.severity;
    }

    /**
     * Returns true if this risk level should block the request (HIGH or above).
     */
    public boolean shouldBlock() {
        return severity >= HIGH.severity;
    }

    /**
     * Returns the higher of two risk levels.
     */
    public static RiskLevel max(RiskLevel a, RiskLevel b) {
        return a.severity >= b.severity ? a : b;
    }
}
