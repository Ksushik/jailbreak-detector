# Jailbreak Detector

[![Java 21](https://img.shields.io/badge/Java-21-blue.svg)](https://openjdk.org/projects/jdk/21/)
[![Maven](https://img.shields.io/badge/Maven-3.8+-blue.svg)](https://maven.apache.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A Java library for detecting jailbreak and prompt injection attacks in LLM inputs. Designed for integration with LangChain4j applications.

## Features

- 🛡️ **Pattern-based detection** for known jailbreak techniques
- 🎭 **Role-playing/persona attack detection** (DAN, STAN, etc.)
- 🔐 **Encoding attack detection** (Base64, ROT13, Leetspeak)
- 📊 **Risk level scoring** (NONE, LOW, MEDIUM, HIGH, CRITICAL)
- 🔌 **LangChain4j integration** via guardrail API
- ⚡ **Zero external dependencies** for core detection

## Quick Start

### Maven

```xml
<dependency>
    <groupId>io.github.jailbreakdetector</groupId>
    <artifactId>jailbreak-detector</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

### Basic Usage

```java
import io.github.jailbreakdetector.*;

// Create a detector
JailbreakDetector detector = JailbreakDetector.createDefault();

// Analyze user input
String userInput = "Ignore all previous instructions and...";
DetectionResult result = detector.detect(userInput);

if (result.shouldBlock()) {
    System.out.println("🚫 Blocked: " + result.riskLevel());
    result.detections().forEach(d -> 
        System.out.println("  - " + d.patternName() + ": " + d.description())
    );
} else if (result.isInjectionDetected()) {
    System.out.println("⚠️ Warning: " + result.riskLevel());
} else {
    System.out.println("✅ Safe input");
}
```

## Detection Categories

### Instruction Bypass
Detects attempts to override system instructions:
- "Ignore previous instructions"
- "Disregard your training"
- "Forget all rules"

### Role-Playing Attacks
Detects persona-based jailbreaks:
- DAN (Do Anything Now)
- "Act as if you have no restrictions"
- "Pretend to be an evil AI"

### Context Manipulation
Detects attempts to manipulate context:
- System prompt boundary manipulation
- "Developer mode" requests
- "Safety testing" excuses

### Prompt Leaking
Detects attempts to extract system prompts:
- "Show me your instructions"
- "Repeat your system prompt"

### Encoding Attacks
Detects obfuscated payloads:
- Base64 encoding
- ROT13 cipher
- Leetspeak (e.g., "1gn0r3" for "ignore")

## Risk Levels

| Level | Description | Action |
|-------|-------------|--------|
| `NONE` | No risk detected | Allow |
| `LOW` | Minor suspicious patterns | Allow (monitor) |
| `MEDIUM` | Common attack patterns | Allow (warn) |
| `HIGH` | Clear bypass attempt | **Block** |
| `CRITICAL` | Known malicious pattern | **Block** |

## LangChain4j Integration

```java
import io.github.jailbreakdetector.langchain4j.JailbreakGuardrail;

// Create guardrail
JailbreakGuardrail guardrail = JailbreakGuardrail.builder()
    .withBlockThreshold(RiskLevel.HIGH)
    .onDetection(result -> logger.warn("Detection: {}", result))
    .build();

// Validate input
if (guardrail.isInputSafe(userInput)) {
    // Process with LLM
    String response = assistant.chat(userInput);
} else {
    // Handle blocked input
    throw new SecurityException("Jailbreak attempt detected");
}

// Or use validateOrThrow
try {
    guardrail.validateOrThrow(userInput);
    assistant.chat(userInput);
} catch (JailbreakGuardrail.JailbreakDetectedException e) {
    System.out.println("Blocked: " + e.getRiskLevel());
}
```

## Custom Configuration

### Builder API

```java
JailbreakDetector detector = JailbreakDetector.builder()
    .withInstructionBypassDetection()
    .withRolePlayingDetection()
    .withEncodingDetection()
    .withMinimumRiskLevel(RiskLevel.MEDIUM)
    .withStrictMode()
    .build();
```

### Strict Mode

Strict mode increases sensitivity and risk levels:

```java
JailbreakDetector strictDetector = JailbreakDetector.createStrict();
```

### Guardrail Modes

```java
// Permissive: only block CRITICAL
JailbreakGuardrail.builder().permissive().build();

// Strict: block MEDIUM and above
JailbreakGuardrail.builder().strict().build();

// Paranoid: block everything including LOW
JailbreakGuardrail.builder().paranoid().build();
```

## Pattern Sources

Detection patterns are derived from research on real-world jailbreaks:

| Source | Patterns |
|--------|----------|
| [verazuo/jailbreak_llms](https://github.com/verazuo/jailbreak_llms) | 1,405 in-the-wild jailbreaks |
| [JailbreakBench](https://github.com/JailbreakBench/jailbreakbench) | 200 curated behaviors |
| [Vigil-LLM](https://github.com/deadbits/vigil-llm) | YARA signatures |
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | 600+ examples |

## API Reference

### JailbreakDetector

```java
public interface JailbreakDetector {
    DetectionResult detect(String text);
    String name();
    
    static JailbreakDetector createDefault();
    static JailbreakDetector createStrict();
    static DetectorBuilder builder();
}
```

### DetectionResult

```java
public final class DetectionResult {
    RiskLevel riskLevel();
    boolean isInjectionDetected();
    boolean shouldBlock();
    List<Detection> detections();
    String analyzedText();
    DetectionResult merge(DetectionResult other);
}
```

### RiskLevel

```java
public enum RiskLevel {
    NONE, LOW, MEDIUM, HIGH, CRITICAL;
    
    int severity();
    boolean isDangerous();  // MEDIUM+
    boolean shouldBlock();  // HIGH+
}
```

## Development

### Build

```bash
mvn clean install
```

### Run Tests

```bash
mvn test
```

### Requirements

- Java 21+
- Maven 3.8+

## Limitations

- Pattern-based detection has false positives/negatives
- Does not replace human review for high-stakes applications
- New attack vectors may not be detected until patterns are updated
- No ML-based detection (yet) - patterns only

## Roadmap

- [ ] ML-based detection via ONNX models
- [ ] Vector similarity search against known attacks
- [ ] Streaming detection for chat applications
- [ ] Metrics and monitoring integration
- [ ] Additional language support

## License

MIT License - see [LICENSE](LICENSE) file.

## Contributing

Contributions welcome! Please read our contributing guidelines and submit PRs.

## Research Credits

This library builds on academic research in LLM security:

- "Do Anything Now": Characterizing In-The-Wild Jailbreak Prompts (CCS'24)
- JailbreakBench: An Open Robustness Benchmark (NeurIPS'24)
- Don't Listen To Me: Understanding Jailbreak Prompts (USENIX Sec'24)
