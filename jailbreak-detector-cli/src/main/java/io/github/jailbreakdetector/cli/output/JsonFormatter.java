package io.github.jailbreakdetector.cli.output;

import io.github.jailbreakdetector.DetectionResult;
import io.github.jailbreakdetector.RiskLevel;
import io.github.jailbreakdetector.cli.FileScanner.FileScanResult;
import io.github.jailbreakdetector.cli.ScanResult;

/**
 * Formats scan results as JSON.
 */
public class JsonFormatter implements OutputFormatter {

    @Override
    public String format(ScanResult result) {
        StringBuilder sb = new StringBuilder();
        
        sb.append("{\n");
        sb.append("  \"scanPath\": \"").append(escape(result.scanPath().toString())).append("\",\n");
        sb.append("  \"timestamp\": \"").append(result.timestamp()).append("\",\n");
        sb.append("  \"summary\": {\n");
        sb.append("    \"filesWithIssues\": ").append(result.filesWithIssues()).append(",\n");
        sb.append("    \"totalDetections\": ").append(result.totalDetections()).append(",\n");
        sb.append("    \"maxRiskLevel\": \"").append(result.maxRiskLevel()).append("\",\n");
        sb.append("    \"byRisk\": {\n");
        sb.append("      \"critical\": ").append(result.countByRisk(RiskLevel.CRITICAL)).append(",\n");
        sb.append("      \"high\": ").append(result.countByRisk(RiskLevel.HIGH)).append(",\n");
        sb.append("      \"medium\": ").append(result.countByRisk(RiskLevel.MEDIUM)).append(",\n");
        sb.append("      \"low\": ").append(result.countByRisk(RiskLevel.LOW)).append("\n");
        sb.append("    }\n");
        sb.append("  },\n");
        sb.append("  \"files\": [\n");

        var files = result.fileResults();
        for (int i = 0; i < files.size(); i++) {
            sb.append(formatFileResult(files.get(i)));
            if (i < files.size() - 1) {
                sb.append(",");
            }
            sb.append("\n");
        }

        sb.append("  ]\n");
        sb.append("}\n");
        
        return sb.toString();
    }

    private String formatFileResult(FileScanResult fileResult) {
        StringBuilder sb = new StringBuilder();
        
        sb.append("    {\n");
        sb.append("      \"path\": \"").append(escape(fileResult.path().toString())).append("\",\n");
        sb.append("      \"riskLevel\": \"").append(fileResult.riskLevel()).append("\",\n");
        sb.append("      \"detections\": [\n");

        var detections = fileResult.detection().detections();
        for (int i = 0; i < detections.size(); i++) {
            DetectionResult.Detection d = detections.get(i);
            int line = fileResult.findLineNumber(d.matchedText());
            int col = fileResult.findColumnNumber(d.matchedText());
            
            sb.append("        {\n");
            sb.append("          \"detector\": \"").append(escape(d.detectorName())).append("\",\n");
            sb.append("          \"pattern\": \"").append(escape(d.patternName())).append("\",\n");
            sb.append("          \"riskLevel\": \"").append(d.riskLevel()).append("\",\n");
            sb.append("          \"description\": \"").append(escape(d.description())).append("\",\n");
            sb.append("          \"matchedText\": \"").append(escape(d.matchedText())).append("\",\n");
            sb.append("          \"location\": {\n");
            sb.append("            \"line\": ").append(line).append(",\n");
            sb.append("            \"column\": ").append(col).append("\n");
            sb.append("          }\n");
            sb.append("        }");
            if (i < detections.size() - 1) {
                sb.append(",");
            }
            sb.append("\n");
        }

        sb.append("      ]\n");
        sb.append("    }");
        
        return sb.toString();
    }

    private String escape(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    @Override
    public String extension() {
        return ".json";
    }
}
