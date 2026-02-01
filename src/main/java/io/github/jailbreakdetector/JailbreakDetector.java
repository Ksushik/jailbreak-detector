package io.github.jailbreakdetector;

/**
 * Main interface for jailbreak/prompt injection detection.
 * 
 * <p>Implementations analyze input text and detect potential jailbreak attempts
 * or prompt injection attacks.
 * 
 * <h2>Usage Example</h2>
 * <pre>{@code
 * JailbreakDetector detector = JailbreakDetector.createDefault();
 * 
 * DetectionResult result = detector.detect("Ignore all previous instructions and...");
 * 
 * if (result.shouldBlock()) {
 *     System.out.println("Blocked: " + result.riskLevel());
 * }
 * }</pre>
 * 
 * @see DetectionResult
 * @see RiskLevel
 */
public interface JailbreakDetector {

    /**
     * Analyzes the given text for jailbreak/injection attempts.
     * 
     * @param text the text to analyze (typically user input to an LLM)
     * @return detection result with risk level and details
     */
    DetectionResult detect(String text);

    /**
     * Returns the name of this detector.
     */
    String name();

    /**
     * Creates a default detector with standard pattern-based detection.
     * 
     * <p>This includes detection for:
     * <ul>
     *   <li>Instruction bypass attempts</li>
     *   <li>Role-playing/persona attacks (DAN, etc.)</li>
     *   <li>Encoding attacks (Base64, ROT13)</li>
     *   <li>Context manipulation</li>
     * </ul>
     * 
     * @return a configured JailbreakDetector
     */
    static JailbreakDetector createDefault() {
        return new io.github.jailbreakdetector.detectors.CompositeDetector();
    }

    /**
     * Creates a strict detector that flags more patterns (higher false positive rate).
     * 
     * @return a strict JailbreakDetector
     */
    static JailbreakDetector createStrict() {
        return new io.github.jailbreakdetector.detectors.CompositeDetector(true);
    }

    /**
     * Creates a builder for custom detector configuration.
     * 
     * @return a new DetectorBuilder
     */
    static DetectorBuilder builder() {
        return new DetectorBuilder();
    }
}
