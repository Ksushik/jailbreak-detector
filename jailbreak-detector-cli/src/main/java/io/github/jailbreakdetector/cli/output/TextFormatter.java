package io.github.jailbreakdetector.cli.output;

import io.github.jailbreakdetector.DetectionResult;
import io.github.jailbreakdetector.RiskLevel;
import io.github.jailbreakdetector.cli.FileScanner.FileScanResult;
import io.github.jailbreakdetector.cli.ScanResult;

/**
 * Formats scan results as human-readable text.
 */
public class TextFormatter implements OutputFormatter {

    @Override
    public String format(ScanResult result) {
        StringBuilder sb = new StringBuilder();
        
        // Header
        sb.append("═══════════════════════════════════════════════════════════════════════════════\n");
        sb.append("  JAILBREAK DETECTOR SCAN REPORT\n");
        sb.append("═══════════════════════════════════════════════════════════════════════════════\n");
        sb.append(String.format("  Scan Path:         %s%n", result.scanPath()));
        sb.append(String.format("  Timestamp:         %s%n", result.timestamp()));
        sb.append(String.format("  Files with Issues: %d%n", result.filesWithIssues()));
        sb.append(String.format("  Total Detections:  %d%n", result.totalDetections()));
        sb.append("───────────────────────────────────────────────────────────────────────────────\n");
        sb.append(String.format("  %s Critical  │  %s High  │  %s Medium  │  %s Low%n",
            colorize(result.countByRisk(RiskLevel.CRITICAL), RiskLevel.CRITICAL),
            colorize(result.countByRisk(RiskLevel.HIGH), RiskLevel.HIGH),
            colorize(result.countByRisk(RiskLevel.MEDIUM), RiskLevel.MEDIUM),
            colorize(result.countByRisk(RiskLevel.LOW), RiskLevel.LOW)));
        sb.append("═══════════════════════════════════════════════════════════════════════════════\n\n");

        if (!result.hasDetections()) {
            sb.append("  ✅ No jailbreak patterns detected.\n\n");
            return sb.toString();
        }

        // File results
        for (FileScanResult fileResult : result.fileResults()) {
            sb.append(formatFileResult(fileResult));
            sb.append("\n");
        }

        return sb.toString();
    }

    private String formatFileResult(FileScanResult fileResult) {
        StringBuilder sb = new StringBuilder();
        
        String icon = getIcon(fileResult.riskLevel());
        sb.append(String.format("┌─ %s %s [%s]%n", icon, fileResult.path(), fileResult.riskLevel()));
        sb.append("│\n");

        for (DetectionResult.Detection detection : fileResult.detection().detections()) {
            int line = fileResult.findLineNumber(detection.matchedText());
            
            sb.append(String.format("│  %s [%s] %s%n", 
                getIcon(detection.riskLevel()),
                detection.riskLevel(),
                detection.patternName()));
            sb.append(String.format("│     Line %d: %s%n", line, detection.description()));
            sb.append(String.format("│     Match: \"%s\"%n", truncate(detection.matchedText(), 60)));
            sb.append("│\n");
        }
        
        sb.append("└───────────────────────────────────────────────────────────────────────────────\n");
        return sb.toString();
    }

    private String getIcon(RiskLevel level) {
        return switch (level) {
            case CRITICAL -> "🔴";
            case HIGH -> "🟠";
            case MEDIUM -> "🟡";
            case LOW -> "🔵";
            case NONE -> "✅";
        };
    }

    private String colorize(int count, RiskLevel level) {
        // ANSI colors for terminal output
        String color = switch (level) {
            case CRITICAL -> "\u001B[91m"; // Bright red
            case HIGH -> "\u001B[33m";     // Yellow/orange
            case MEDIUM -> "\u001B[93m";   // Bright yellow
            case LOW -> "\u001B[94m";      // Bright blue
            case NONE -> "\u001B[92m";     // Bright green
        };
        String reset = "\u001B[0m";
        return color + count + reset;
    }

    private String truncate(String text, int maxLen) {
        if (text == null) return "";
        String cleaned = text.replace("\n", "\\n").replace("\r", "\\r");
        if (cleaned.length() <= maxLen) return cleaned;
        return cleaned.substring(0, maxLen - 3) + "...";
    }

    @Override
    public String extension() {
        return ".txt";
    }
}
