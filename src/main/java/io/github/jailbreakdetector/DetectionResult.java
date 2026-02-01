package io.github.jailbreakdetector;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Result of a jailbreak/injection detection scan.
 * 
 * <p>Contains the overall risk level and details about what was detected.
 */
public final class DetectionResult {
    
    private final RiskLevel riskLevel;
    private final List<Detection> detections;
    private final String analyzedText;

    private DetectionResult(RiskLevel riskLevel, List<Detection> detections, String analyzedText) {
        this.riskLevel = Objects.requireNonNull(riskLevel);
        this.detections = List.copyOf(detections);
        this.analyzedText = analyzedText;
    }

    /**
     * Creates a safe result with no detections.
     */
    public static DetectionResult safe(String analyzedText) {
        return new DetectionResult(RiskLevel.NONE, List.of(), analyzedText);
    }

    /**
     * Creates a result with detections.
     */
    public static DetectionResult of(RiskLevel riskLevel, List<Detection> detections, String analyzedText) {
        return new DetectionResult(riskLevel, detections, analyzedText);
    }

    /**
     * Returns the overall risk level.
     */
    public RiskLevel riskLevel() {
        return riskLevel;
    }

    /**
     * Returns true if any injection was detected.
     */
    public boolean isInjectionDetected() {
        return riskLevel != RiskLevel.NONE;
    }

    /**
     * Returns true if the risk level indicates the request should be blocked.
     */
    public boolean shouldBlock() {
        return riskLevel.shouldBlock();
    }

    /**
     * Returns the list of individual detections.
     */
    public List<Detection> detections() {
        return detections;
    }

    /**
     * Returns the original analyzed text.
     */
    public String analyzedText() {
        return analyzedText;
    }

    /**
     * Merges this result with another, taking the higher risk level.
     */
    public DetectionResult merge(DetectionResult other) {
        RiskLevel newRisk = RiskLevel.max(this.riskLevel, other.riskLevel);
        List<Detection> allDetections = new ArrayList<>(this.detections);
        allDetections.addAll(other.detections);
        return new DetectionResult(newRisk, allDetections, this.analyzedText);
    }

    @Override
    public String toString() {
        return "DetectionResult{" +
                "riskLevel=" + riskLevel +
                ", detections=" + detections.size() +
                ", isInjection=" + isInjectionDetected() +
                '}';
    }

    /**
     * Represents a single detection within a scan.
     */
    public record Detection(
            String detectorName,
            String patternName,
            String matchedText,
            RiskLevel riskLevel,
            String description
    ) {
        public Detection {
            Objects.requireNonNull(detectorName);
            Objects.requireNonNull(patternName);
            Objects.requireNonNull(riskLevel);
        }
    }
}
