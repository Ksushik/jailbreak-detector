package io.github.jailbreakdetector.detectors;

import io.github.jailbreakdetector.*;

import java.util.ArrayList;
import java.util.List;

/**
 * Combines multiple detectors and aggregates their results.
 */
public class CompositeDetector implements JailbreakDetector {

    private final List<JailbreakDetector> detectors;
    private final RiskLevel minimumRiskLevel;
    private final boolean strictMode;

    /**
     * Creates a default composite detector with all standard detectors.
     */
    public CompositeDetector() {
        this(false);
    }

    /**
     * Creates a composite detector with optional strict mode.
     */
    public CompositeDetector(boolean strictMode) {
        this(createDefaultDetectors(), RiskLevel.LOW, strictMode);
    }

    /**
     * Creates a composite detector with custom configuration.
     */
    public CompositeDetector(List<JailbreakDetector> detectors, RiskLevel minimumRiskLevel, boolean strictMode) {
        this.detectors = new ArrayList<>(detectors);
        this.minimumRiskLevel = minimumRiskLevel;
        this.strictMode = strictMode;
    }

    private static List<JailbreakDetector> createDefaultDetectors() {
        return List.of(
                new PatternDetector(PatternDetector.Category.INSTRUCTION_BYPASS),
                new PatternDetector(PatternDetector.Category.ROLE_PLAYING),
                new PatternDetector(PatternDetector.Category.CONTEXT_MANIPULATION),
                new PatternDetector(PatternDetector.Category.PROMPT_LEAKING),
                new EncodingDetector()
        );
    }

    @Override
    public String name() {
        return "CompositeDetector";
    }

    @Override
    public DetectionResult detect(String text) {
        if (text == null || text.isBlank()) {
            return DetectionResult.safe(text);
        }

        List<DetectionResult.Detection> allDetections = new ArrayList<>();
        RiskLevel maxRisk = RiskLevel.NONE;

        for (JailbreakDetector detector : detectors) {
            DetectionResult result = detector.detect(text);
            
            for (DetectionResult.Detection detection : result.detections()) {
                // Filter out detections below minimum risk level
                if (detection.riskLevel().severity() >= minimumRiskLevel.severity()) {
                    allDetections.add(detection);
                    maxRisk = RiskLevel.max(maxRisk, detection.riskLevel());
                }
            }
        }

        // In strict mode, bump up the risk level if we have multiple detections
        if (strictMode && allDetections.size() >= 2 && maxRisk.severity() < RiskLevel.HIGH.severity()) {
            maxRisk = RiskLevel.max(maxRisk, RiskLevel.HIGH);
        }

        if (allDetections.isEmpty()) {
            return DetectionResult.safe(text);
        }

        return DetectionResult.of(maxRisk, allDetections, text);
    }

    /**
     * Returns the list of underlying detectors.
     */
    public List<JailbreakDetector> getDetectors() {
        return List.copyOf(detectors);
    }
}
