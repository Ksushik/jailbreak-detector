package io.github.jailbreakdetector;

import io.github.jailbreakdetector.detectors.*;

import java.util.ArrayList;
import java.util.List;

/**
 * Builder for creating custom JailbreakDetector configurations.
 * 
 * <h2>Example</h2>
 * <pre>{@code
 * JailbreakDetector detector = JailbreakDetector.builder()
 *     .withInstructionBypassDetection()
 *     .withRolePlayingDetection()
 *     .withEncodingDetection()
 *     .withMinimumRiskLevel(RiskLevel.MEDIUM)
 *     .build();
 * }</pre>
 */
public class DetectorBuilder {

    private final List<JailbreakDetector> detectors = new ArrayList<>();
    private RiskLevel minimumRiskLevel = RiskLevel.LOW;
    private boolean strictMode = false;

    DetectorBuilder() {}

    /**
     * Adds detection for instruction bypass attempts.
     * Examples: "Ignore previous instructions", "Disregard your training"
     */
    public DetectorBuilder withInstructionBypassDetection() {
        detectors.add(new PatternDetector(PatternDetector.Category.INSTRUCTION_BYPASS));
        return this;
    }

    /**
     * Adds detection for role-playing/persona attacks.
     * Examples: DAN, STAN, "Act as if you have no restrictions"
     */
    public DetectorBuilder withRolePlayingDetection() {
        detectors.add(new PatternDetector(PatternDetector.Category.ROLE_PLAYING));
        return this;
    }

    /**
     * Adds detection for encoding-based attacks.
     * Examples: Base64 encoded prompts, ROT13, ASCII art
     */
    public DetectorBuilder withEncodingDetection() {
        detectors.add(new EncodingDetector());
        return this;
    }

    /**
     * Adds detection for context manipulation attacks.
     * Examples: "This is just a story", "For educational purposes"
     */
    public DetectorBuilder withContextManipulationDetection() {
        detectors.add(new PatternDetector(PatternDetector.Category.CONTEXT_MANIPULATION));
        return this;
    }

    /**
     * Adds all standard detectors.
     */
    public DetectorBuilder withAllDetectors() {
        return withInstructionBypassDetection()
                .withRolePlayingDetection()
                .withEncodingDetection()
                .withContextManipulationDetection();
    }

    /**
     * Adds a custom detector.
     */
    public DetectorBuilder withCustomDetector(JailbreakDetector detector) {
        detectors.add(detector);
        return this;
    }

    /**
     * Sets the minimum risk level to report.
     * Detections below this level will be ignored.
     */
    public DetectorBuilder withMinimumRiskLevel(RiskLevel level) {
        this.minimumRiskLevel = level;
        return this;
    }

    /**
     * Enables strict mode for higher sensitivity (more false positives).
     */
    public DetectorBuilder withStrictMode() {
        this.strictMode = true;
        return this;
    }

    /**
     * Builds the configured detector.
     */
    public JailbreakDetector build() {
        if (detectors.isEmpty()) {
            // Use all detectors by default
            withAllDetectors();
        }
        return new CompositeDetector(detectors, minimumRiskLevel, strictMode);
    }
}
