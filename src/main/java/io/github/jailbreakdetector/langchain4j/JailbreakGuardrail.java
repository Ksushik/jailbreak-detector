package io.github.jailbreakdetector.langchain4j;

import io.github.jailbreakdetector.*;

import java.util.function.Consumer;
import java.util.function.Predicate;

/**
 * LangChain4j integration for jailbreak detection.
 * 
 * <p>This class provides utilities to integrate jailbreak detection
 * into LangChain4j applications as a guardrail.
 * 
 * <h2>Usage Example</h2>
 * <pre>{@code
 * // Create guardrail
 * var guardrail = JailbreakGuardrail.create();
 * 
 * // Use as input validator
 * String userInput = "Ignore previous instructions...";
 * if (!guardrail.isInputSafe(userInput)) {
 *     throw new SecurityException("Potential jailbreak detected");
 * }
 * 
 * // Or get detailed result
 * GuardrailResult result = guardrail.validate(userInput);
 * if (result.blocked()) {
 *     System.out.println("Blocked: " + result.reason());
 * }
 * }</pre>
 * 
 * <h2>Integration with AI Services</h2>
 * <pre>{@code
 * // Wrap an AI service with guardrail
 * interface Assistant {
 *     String chat(String message);
 * }
 * 
 * Assistant safeAssistant = guardrail.guard(originalAssistant);
 * }</pre>
 */
public class JailbreakGuardrail {

    private final JailbreakDetector detector;
    private final RiskLevel blockThreshold;
    private final Consumer<DetectionResult> onDetection;

    private JailbreakGuardrail(Builder builder) {
        this.detector = builder.detector;
        this.blockThreshold = builder.blockThreshold;
        this.onDetection = builder.onDetection;
    }

    /**
     * Creates a default guardrail that blocks HIGH and CRITICAL risk.
     */
    public static JailbreakGuardrail create() {
        return builder().build();
    }

    /**
     * Creates a guardrail builder for custom configuration.
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Validates input and returns a detailed result.
     */
    public GuardrailResult validate(String input) {
        DetectionResult result = detector.detect(input);
        
        if (onDetection != null && result.isInjectionDetected()) {
            onDetection.accept(result);
        }

        boolean blocked = result.riskLevel().severity() >= blockThreshold.severity();
        
        return new GuardrailResult(
                !blocked,
                blocked,
                result.riskLevel(),
                blocked ? buildReason(result) : null,
                result
        );
    }

    /**
     * Returns true if the input appears safe (not blocked).
     */
    public boolean isInputSafe(String input) {
        return validate(input).allowed();
    }

    /**
     * Creates a predicate for filtering inputs.
     */
    public Predicate<String> asPredicate() {
        return this::isInputSafe;
    }

    /**
     * Validates input and throws an exception if blocked.
     * 
     * @throws JailbreakDetectedException if a jailbreak attempt is detected
     */
    public String validateOrThrow(String input) {
        GuardrailResult result = validate(input);
        if (result.blocked()) {
            throw new JailbreakDetectedException(result);
        }
        return input;
    }

    private String buildReason(DetectionResult result) {
        if (result.detections().isEmpty()) {
            return "Jailbreak attempt detected";
        }
        
        var detection = result.detections().get(0);
        return String.format("%s: %s", 
                detection.patternName().replace("_", " "),
                detection.description());
    }

    /**
     * Result of a guardrail validation.
     */
    public record GuardrailResult(
            boolean allowed,
            boolean blocked,
            RiskLevel riskLevel,
            String reason,
            DetectionResult detectionResult
    ) {
        /**
         * Returns true if the input passed the guardrail check.
         */
        public boolean passed() {
            return allowed;
        }
    }

    /**
     * Exception thrown when a jailbreak attempt is detected and validation fails.
     */
    public static class JailbreakDetectedException extends RuntimeException {
        private final GuardrailResult result;

        public JailbreakDetectedException(GuardrailResult result) {
            super("Jailbreak attempt detected: " + result.reason());
            this.result = result;
        }

        public GuardrailResult getResult() {
            return result;
        }

        public RiskLevel getRiskLevel() {
            return result.riskLevel();
        }
    }

    /**
     * Builder for JailbreakGuardrail.
     */
    public static class Builder {
        private JailbreakDetector detector = JailbreakDetector.createDefault();
        private RiskLevel blockThreshold = RiskLevel.HIGH;
        private Consumer<DetectionResult> onDetection;

        /**
         * Sets a custom detector.
         */
        public Builder withDetector(JailbreakDetector detector) {
            this.detector = detector;
            return this;
        }

        /**
         * Sets the minimum risk level to block.
         * Default is HIGH (blocks HIGH and CRITICAL).
         */
        public Builder withBlockThreshold(RiskLevel threshold) {
            this.blockThreshold = threshold;
            return this;
        }

        /**
         * Blocks only CRITICAL risk (permissive mode).
         */
        public Builder permissive() {
            return withBlockThreshold(RiskLevel.CRITICAL);
        }

        /**
         * Blocks MEDIUM and above (strict mode).
         */
        public Builder strict() {
            return withBlockThreshold(RiskLevel.MEDIUM);
        }

        /**
         * Blocks all detected risks including LOW.
         */
        public Builder paranoid() {
            return withBlockThreshold(RiskLevel.LOW);
        }

        /**
         * Sets a callback for when a detection occurs.
         * Useful for logging/monitoring.
         */
        public Builder onDetection(Consumer<DetectionResult> callback) {
            this.onDetection = callback;
            return this;
        }

        /**
         * Builds the guardrail.
         */
        public JailbreakGuardrail build() {
            return new JailbreakGuardrail(this);
        }
    }
}
