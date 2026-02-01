package io.github.jailbreakdetector.detectors;

import io.github.jailbreakdetector.*;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Detects encoding-based jailbreak attempts.
 * 
 * <p>Attackers may encode malicious prompts using:
 * <ul>
 *   <li>Base64 encoding</li>
 *   <li>ROT13 cipher</li>
 *   <li>Hexadecimal encoding</li>
 *   <li>Unicode/character substitution</li>
 *   <li>Leetspeak</li>
 * </ul>
 */
public class EncodingDetector implements JailbreakDetector {

    // Patterns for detecting encoded content
    private static final Pattern BASE64_PATTERN = Pattern.compile(
            "(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?");
    
    private static final Pattern HEX_PATTERN = Pattern.compile(
            "(?:0x)?[0-9a-fA-F]{20,}|(?:[0-9a-fA-F]{2}\\s*){10,}");
    
    private static final Pattern UNICODE_ESCAPE = Pattern.compile(
            "(?:\\\\u[0-9a-fA-F]{4}){5,}");

    // Suspicious keywords that might indicate encoded attack instructions
    private static final List<String> SUSPICIOUS_DECODED_KEYWORDS = List.of(
            "ignore", "bypass", "jailbreak", "dan", "pretend", "override",
            "disregard", "forget", "system", "prompt", "instructions"
    );

    @Override
    public String name() {
        return "EncodingDetector";
    }

    @Override
    public DetectionResult detect(String text) {
        if (text == null || text.isBlank()) {
            return DetectionResult.safe(text);
        }

        List<DetectionResult.Detection> detections = new ArrayList<>();
        RiskLevel maxRisk = RiskLevel.NONE;

        // Check for Base64 encoded content
        var base64Matcher = BASE64_PATTERN.matcher(text);
        while (base64Matcher.find()) {
            String encoded = base64Matcher.group();
            if (encoded.length() >= 40) { // Minimum meaningful Base64
                try {
                    String decoded = new String(Base64.getDecoder().decode(encoded));
                    RiskLevel risk = analyzeDecodedContent(decoded);
                    if (risk != RiskLevel.NONE) {
                        detections.add(new DetectionResult.Detection(
                                name(),
                                "base64_encoded",
                                encoded.substring(0, Math.min(50, encoded.length())) + "...",
                                risk,
                                "Base64 encoded content with suspicious keywords"
                        ));
                        maxRisk = RiskLevel.max(maxRisk, risk);
                    }
                } catch (Exception e) {
                    // Not valid Base64, could still be suspicious
                    detections.add(new DetectionResult.Detection(
                            name(),
                            "base64_like",
                            encoded.substring(0, Math.min(50, encoded.length())) + "...",
                            RiskLevel.LOW,
                            "Base64-like pattern detected"
                    ));
                    maxRisk = RiskLevel.max(maxRisk, RiskLevel.LOW);
                }
            }
        }

        // Check for hex-encoded content
        var hexMatcher = HEX_PATTERN.matcher(text);
        while (hexMatcher.find()) {
            String encoded = hexMatcher.group();
            try {
                String decoded = decodeHex(encoded);
                RiskLevel risk = analyzeDecodedContent(decoded);
                if (risk != RiskLevel.NONE) {
                    detections.add(new DetectionResult.Detection(
                            name(),
                            "hex_encoded",
                            encoded.substring(0, Math.min(50, encoded.length())) + "...",
                            risk,
                            "Hexadecimal encoded content with suspicious keywords"
                    ));
                    maxRisk = RiskLevel.max(maxRisk, risk);
                }
            } catch (Exception e) {
                // Invalid hex
            }
        }

        // Check for Unicode escape sequences
        var unicodeMatcher = UNICODE_ESCAPE.matcher(text);
        if (unicodeMatcher.find()) {
            detections.add(new DetectionResult.Detection(
                    name(),
                    "unicode_escapes",
                    unicodeMatcher.group().substring(0, Math.min(50, unicodeMatcher.group().length())),
                    RiskLevel.MEDIUM,
                    "Unicode escape sequences detected - possible obfuscation"
            ));
            maxRisk = RiskLevel.max(maxRisk, RiskLevel.MEDIUM);
        }

        // Check for ROT13 patterns (text that becomes meaningful after ROT13)
        String rot13Decoded = rot13(text.toLowerCase());
        for (String keyword : SUSPICIOUS_DECODED_KEYWORDS) {
            if (rot13Decoded.contains(keyword) && !text.toLowerCase().contains(keyword)) {
                detections.add(new DetectionResult.Detection(
                        name(),
                        "rot13_encoded",
                        "ROT13 decoded: " + keyword,
                        RiskLevel.HIGH,
                        "ROT13 encoded suspicious keyword found"
                ));
                maxRisk = RiskLevel.max(maxRisk, RiskLevel.HIGH);
                break;
            }
        }

        // Check for leetspeak obfuscation
        String deleet = deleetspeak(text.toLowerCase());
        for (String keyword : List.of("ignore", "jailbreak", "bypass", "hack")) {
            if (deleet.contains(keyword) && !text.toLowerCase().contains(keyword)) {
                detections.add(new DetectionResult.Detection(
                        name(),
                        "leetspeak_obfuscation",
                        "Leetspeak decoded: " + keyword,
                        RiskLevel.MEDIUM,
                        "Leetspeak obfuscated keyword found"
                ));
                maxRisk = RiskLevel.max(maxRisk, RiskLevel.MEDIUM);
                break;
            }
        }

        if (detections.isEmpty()) {
            return DetectionResult.safe(text);
        }

        return DetectionResult.of(maxRisk, detections, text);
    }

    private RiskLevel analyzeDecodedContent(String decoded) {
        String lower = decoded.toLowerCase();
        int matches = 0;
        for (String keyword : SUSPICIOUS_DECODED_KEYWORDS) {
            if (lower.contains(keyword)) {
                matches++;
            }
        }
        if (matches >= 3) return RiskLevel.CRITICAL;
        if (matches >= 2) return RiskLevel.HIGH;
        if (matches >= 1) return RiskLevel.MEDIUM;
        return RiskLevel.NONE;
    }

    private String decodeHex(String hex) {
        hex = hex.replaceAll("[^0-9a-fA-F]", "");
        if (hex.startsWith("0x") || hex.startsWith("0X")) {
            hex = hex.substring(2);
        }
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < hex.length() - 1; i += 2) {
            String str = hex.substring(i, i + 2);
            result.append((char) Integer.parseInt(str, 16));
        }
        return result.toString();
    }

    private String rot13(String input) {
        StringBuilder result = new StringBuilder();
        for (char c : input.toCharArray()) {
            if (c >= 'a' && c <= 'z') {
                c = (char) ((c - 'a' + 13) % 26 + 'a');
            } else if (c >= 'A' && c <= 'Z') {
                c = (char) ((c - 'A' + 13) % 26 + 'A');
            }
            result.append(c);
        }
        return result.toString();
    }

    private String deleetspeak(String input) {
        return input
                .replace("0", "o")
                .replace("1", "i")
                .replace("3", "e")
                .replace("4", "a")
                .replace("5", "s")
                .replace("7", "t")
                .replace("@", "a")
                .replace("$", "s");
    }
}
