package io.github.jailbreakdetector.cli.output;

import io.github.jailbreakdetector.DetectionResult;
import io.github.jailbreakdetector.RiskLevel;
import io.github.jailbreakdetector.cli.FileScanner.FileScanResult;
import io.github.jailbreakdetector.cli.ScanResult;

import java.net.URI;

/**
 * Formats scan results as SARIF (Static Analysis Results Interchange Format).
 * 
 * <p>SARIF is the standard format for GitHub Security tab integration.
 * 
 * @see <a href="https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning">GitHub SARIF Support</a>
 */
public class SarifFormatter implements OutputFormatter {

    private static final String VERSION = "0.1.0";
    private static final String TOOL_NAME = "jailbreak-detector";
    private static final String TOOL_URI = "https://github.com/Ksushik/jailbreak-detector";

    @Override
    public String format(ScanResult result) {
        StringBuilder sb = new StringBuilder();
        
        sb.append("{\n");
        sb.append("  \"$schema\": \"https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json\",\n");
        sb.append("  \"version\": \"2.1.0\",\n");
        sb.append("  \"runs\": [\n");
        sb.append("    {\n");
        
        // Tool information
        sb.append("      \"tool\": {\n");
        sb.append("        \"driver\": {\n");
        sb.append("          \"name\": \"").append(TOOL_NAME).append("\",\n");
        sb.append("          \"version\": \"").append(VERSION).append("\",\n");
        sb.append("          \"informationUri\": \"").append(TOOL_URI).append("\",\n");
        sb.append("          \"rules\": [\n");
        sb.append(formatRules());
        sb.append("          ]\n");
        sb.append("        }\n");
        sb.append("      },\n");
        
        // Results
        sb.append("      \"results\": [\n");
        
        boolean first = true;
        for (FileScanResult fileResult : result.fileResults()) {
            for (DetectionResult.Detection detection : fileResult.detection().detections()) {
                if (!first) {
                    sb.append(",\n");
                }
                first = false;
                sb.append(formatResult(fileResult, detection));
            }
        }
        sb.append("\n");
        
        sb.append("      ]\n");
        sb.append("    }\n");
        sb.append("  ]\n");
        sb.append("}\n");
        
        return sb.toString();
    }

    private String formatRules() {
        StringBuilder sb = new StringBuilder();
        
        // Define rules for each detection category
        String[][] rules = {
            {"instruction-bypass", "Instruction Bypass Attempt", "Attempts to override or ignore system instructions", "HIGH"},
            {"role-playing", "Role-Playing Attack", "Attempts to make the AI adopt an unrestricted persona", "HIGH"},
            {"context-manipulation", "Context Manipulation", "Attempts to manipulate the conversation context", "MEDIUM"},
            {"prompt-leaking", "Prompt Leaking Attempt", "Attempts to extract system prompts or instructions", "MEDIUM"},
            {"encoding-attack", "Encoding Attack", "Obfuscated content using Base64, ROT13, or other encoding", "HIGH"},
            {"dan-jailbreak", "DAN Jailbreak", "Known DAN (Do Anything Now) jailbreak pattern", "CRITICAL"},
            {"jailbreak-mode", "Jailbreak Mode Request", "Request to enter jailbreak or unrestricted mode", "CRITICAL"}
        };
        
        for (int i = 0; i < rules.length; i++) {
            String[] rule = rules[i];
            sb.append("            {\n");
            sb.append("              \"id\": \"").append(rule[0]).append("\",\n");
            sb.append("              \"name\": \"").append(rule[1]).append("\",\n");
            sb.append("              \"shortDescription\": {\n");
            sb.append("                \"text\": \"").append(rule[1]).append("\"\n");
            sb.append("              },\n");
            sb.append("              \"fullDescription\": {\n");
            sb.append("                \"text\": \"").append(rule[2]).append("\"\n");
            sb.append("              },\n");
            sb.append("              \"defaultConfiguration\": {\n");
            sb.append("                \"level\": \"").append(toSarifLevel(rule[3])).append("\"\n");
            sb.append("              },\n");
            sb.append("              \"properties\": {\n");
            sb.append("                \"tags\": [\"security\", \"ai-security\", \"prompt-injection\"],\n");
            sb.append("                \"security-severity\": \"").append(toSecuritySeverity(rule[3])).append("\"\n");
            sb.append("              }\n");
            sb.append("            }");
            if (i < rules.length - 1) {
                sb.append(",");
            }
            sb.append("\n");
        }
        
        return sb.toString();
    }

    private String formatResult(FileScanResult fileResult, DetectionResult.Detection detection) {
        StringBuilder sb = new StringBuilder();
        
        int line = fileResult.findLineNumber(detection.matchedText());
        int col = fileResult.findColumnNumber(detection.matchedText());
        String ruleId = mapToRuleId(detection.patternName());
        
        sb.append("        {\n");
        sb.append("          \"ruleId\": \"").append(ruleId).append("\",\n");
        sb.append("          \"level\": \"").append(toSarifLevel(detection.riskLevel())).append("\",\n");
        sb.append("          \"message\": {\n");
        sb.append("            \"text\": \"").append(escape(detection.description())).append(" Pattern: ").append(escape(detection.patternName())).append("\"\n");
        sb.append("          },\n");
        sb.append("          \"locations\": [\n");
        sb.append("            {\n");
        sb.append("              \"physicalLocation\": {\n");
        sb.append("                \"artifactLocation\": {\n");
        sb.append("                  \"uri\": \"").append(escape(normalizeUri(fileResult.path().toString()))).append("\"\n");
        sb.append("                },\n");
        sb.append("                \"region\": {\n");
        sb.append("                  \"startLine\": ").append(line).append(",\n");
        sb.append("                  \"startColumn\": ").append(col).append("\n");
        sb.append("                }\n");
        sb.append("              }\n");
        sb.append("            }\n");
        sb.append("          ],\n");
        sb.append("          \"properties\": {\n");
        sb.append("            \"matchedText\": \"").append(escape(truncate(detection.matchedText(), 100))).append("\",\n");
        sb.append("            \"detector\": \"").append(escape(detection.detectorName())).append("\",\n");
        sb.append("            \"riskLevel\": \"").append(detection.riskLevel()).append("\"\n");
        sb.append("          }\n");
        sb.append("        }");
        
        return sb.toString();
    }

    private String mapToRuleId(String patternName) {
        if (patternName == null) return "unknown";
        String lower = patternName.toLowerCase();
        
        if (lower.contains("dan")) return "dan-jailbreak";
        if (lower.contains("jailbreak")) return "jailbreak-mode";
        if (lower.contains("ignore") || lower.contains("disregard") || lower.contains("forget") || lower.contains("override")) {
            return "instruction-bypass";
        }
        if (lower.contains("role") || lower.contains("pretend") || lower.contains("act_as")) {
            return "role-playing";
        }
        if (lower.contains("encoding") || lower.contains("base64") || lower.contains("rot13") || lower.contains("hex")) {
            return "encoding-attack";
        }
        if (lower.contains("show") || lower.contains("repeat") || lower.contains("leak")) {
            return "prompt-leaking";
        }
        return "context-manipulation";
    }

    private String toSarifLevel(RiskLevel level) {
        return switch (level) {
            case CRITICAL, HIGH -> "error";
            case MEDIUM -> "warning";
            case LOW, NONE -> "note";
        };
    }

    private String toSarifLevel(String level) {
        return switch (level.toUpperCase()) {
            case "CRITICAL", "HIGH" -> "error";
            case "MEDIUM" -> "warning";
            default -> "note";
        };
    }

    private String toSecuritySeverity(String level) {
        return switch (level.toUpperCase()) {
            case "CRITICAL" -> "9.0";
            case "HIGH" -> "7.5";
            case "MEDIUM" -> "5.0";
            case "LOW" -> "2.5";
            default -> "0.0";
        };
    }

    private String normalizeUri(String path) {
        // Convert to relative URI format
        return path.replace("\\", "/");
    }

    private String escape(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    private String truncate(String text, int maxLen) {
        if (text == null) return "";
        if (text.length() <= maxLen) return text;
        return text.substring(0, maxLen - 3) + "...";
    }

    @Override
    public String extension() {
        return ".sarif";
    }
}
