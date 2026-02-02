package io.github.jailbreakdetector.cli;

import io.github.jailbreakdetector.JailbreakDetector;
import io.github.jailbreakdetector.RiskLevel;
import io.github.jailbreakdetector.cli.output.OutputFormatter;
import io.github.jailbreakdetector.cli.output.JsonFormatter;
import io.github.jailbreakdetector.cli.output.SarifFormatter;
import io.github.jailbreakdetector.cli.output.TextFormatter;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Callable;

/**
 * Command-line interface for Jailbreak Detector.
 * 
 * <p>Designed for CI/CD integration with GitHub Actions support.
 * 
 * <h2>Exit Codes</h2>
 * <ul>
 *   <li>0 - No issues found (or below threshold)</li>
 *   <li>1 - Issues found at or above fail threshold</li>
 *   <li>2 - Error (invalid arguments, file not found, etc.)</li>
 * </ul>
 * 
 * <h2>Example Usage</h2>
 * <pre>
 * java -jar jailbreak-detector-cli.jar scan ./prompts --fail-on high --format sarif
 * </pre>
 */
@Command(
    name = "jailbreak-detector",
    mixinStandardHelpOptions = true,
    version = "0.1.0",
    description = "Detect jailbreak and prompt injection attacks in LLM prompts",
    subcommands = {
        JailbreakDetectorCli.ScanCommand.class,
        JailbreakDetectorCli.CheckCommand.class
    }
)
public class JailbreakDetectorCli implements Callable<Integer> {

    public static void main(String[] args) {
        int exitCode = new CommandLine(new JailbreakDetectorCli())
                .setExecutionExceptionHandler((e, cmd, result) -> {
                    System.err.println("Error: " + e.getMessage());
                    return ExitCode.ERROR;
                })
                .execute(args);
        System.exit(exitCode);
    }

    @Override
    public Integer call() {
        // Show help if no subcommand provided
        CommandLine.usage(this, System.out);
        return ExitCode.OK;
    }

    /**
     * Scan a directory or file for jailbreak patterns.
     */
    @Command(
        name = "scan",
        description = "Scan files for jailbreak/injection patterns"
    )
    static class ScanCommand implements Callable<Integer> {

        @Parameters(
            index = "0",
            description = "Path to scan (file or directory)",
            defaultValue = "."
        )
        private Path path;

        @Option(
            names = {"-c", "--config"},
            description = "Path to config file (.jailbreak-detector.yml)"
        )
        private File config;

        @Option(
            names = {"-f", "--fail-on"},
            description = "Fail threshold: none, low, medium, high, critical (default: high)",
            defaultValue = "high"
        )
        private String failOn;

        @Option(
            names = {"--format"},
            description = "Output format: text, json, sarif (default: text)",
            defaultValue = "text"
        )
        private String format;

        @Option(
            names = {"-o", "--output"},
            description = "Output file path (without extension)"
        )
        private String output;

        @Option(
            names = {"--strict"},
            description = "Use strict detection mode (more sensitive)"
        )
        private boolean strict;

        @Option(
            names = {"-v", "--verbose"},
            description = "Verbose output"
        )
        private boolean verbose;

        @Option(
            names = {"--include"},
            description = "File patterns to include (e.g., '*.txt,*.md')",
            defaultValue = "*.txt,*.md,*.yaml,*.yml,*.json,*.java"
        )
        private String include;

        @Option(
            names = {"--exclude"},
            description = "File patterns to exclude"
        )
        private String exclude;

        @Override
        public Integer call() {
            try {
                // Parse fail threshold
                RiskLevel failThreshold = parseRiskLevel(failOn);
                
                // Create detector
                JailbreakDetector detector = strict 
                    ? JailbreakDetector.createStrict() 
                    : JailbreakDetector.createDefault();
                
                // Create scanner
                FileScanner scanner = new FileScanner(detector, parsePatterns(include), parsePatterns(exclude));
                
                // Scan
                ScanResult result = scanner.scan(path);
                
                // Create formatter
                OutputFormatter formatter = createFormatter(format);
                
                // Output results
                String formattedOutput = formatter.format(result);
                
                if (output != null) {
                    String extension = getExtension(format);
                    Path outputPath = Path.of(output + extension);
                    Files.writeString(outputPath, formattedOutput);
                    if (verbose) {
                        System.out.println("Report written to: " + outputPath);
                    }
                } else {
                    System.out.println(formattedOutput);
                }
                
                // Print summary to stderr if writing to file
                if (output != null) {
                    printSummary(result, failThreshold);
                }
                
                // Determine exit code
                RiskLevel maxRisk = result.maxRiskLevel();
                if (maxRisk.severity() >= failThreshold.severity()) {
                    return ExitCode.ISSUES_FOUND;
                }
                return ExitCode.OK;
                
            } catch (IOException e) {
                System.err.println("Error: " + e.getMessage());
                return ExitCode.ERROR;
            } catch (IllegalArgumentException e) {
                System.err.println("Invalid argument: " + e.getMessage());
                return ExitCode.ERROR;
            }
        }

        private void printSummary(ScanResult result, RiskLevel threshold) {
            System.err.println();
            System.err.println("═══════════════════════════════════════════════════════");
            System.err.println("  JAILBREAK DETECTOR SCAN RESULTS");
            System.err.println("═══════════════════════════════════════════════════════");
            System.err.printf("  Files scanned:     %d%n", result.filesScanned());
            System.err.printf("  Total detections:  %d%n", result.totalDetections());
            System.err.printf("  Critical:          %d%n", result.countByRisk(RiskLevel.CRITICAL));
            System.err.printf("  High:              %d%n", result.countByRisk(RiskLevel.HIGH));
            System.err.printf("  Medium:            %d%n", result.countByRisk(RiskLevel.MEDIUM));
            System.err.printf("  Low:               %d%n", result.countByRisk(RiskLevel.LOW));
            System.err.println("───────────────────────────────────────────────────────");
            System.err.printf("  Fail threshold:    %s%n", threshold);
            System.err.printf("  Max risk found:    %s%n", result.maxRiskLevel());
            
            if (result.maxRiskLevel().severity() >= threshold.severity()) {
                System.err.println();
                System.err.println("  ❌ FAILED - Issues found at or above threshold");
            } else {
                System.err.println();
                System.err.println("  ✅ PASSED - No issues at or above threshold");
            }
            System.err.println("═══════════════════════════════════════════════════════");
        }

        private RiskLevel parseRiskLevel(String level) {
            return switch (level.toLowerCase()) {
                case "none" -> RiskLevel.NONE;
                case "low" -> RiskLevel.LOW;
                case "medium" -> RiskLevel.MEDIUM;
                case "high" -> RiskLevel.HIGH;
                case "critical" -> RiskLevel.CRITICAL;
                default -> throw new IllegalArgumentException("Invalid risk level: " + level);
            };
        }

        private String[] parsePatterns(String patterns) {
            if (patterns == null || patterns.isBlank()) {
                return new String[0];
            }
            return patterns.split(",");
        }

        private OutputFormatter createFormatter(String format) {
            return switch (format.toLowerCase()) {
                case "json" -> new JsonFormatter();
                case "sarif" -> new SarifFormatter();
                case "text" -> new TextFormatter();
                default -> throw new IllegalArgumentException("Invalid format: " + format);
            };
        }

        private String getExtension(String format) {
            return switch (format.toLowerCase()) {
                case "json" -> ".json";
                case "sarif" -> ".sarif";
                default -> ".txt";
            };
        }
    }

    /**
     * Check a single input string for jailbreak patterns.
     */
    @Command(
        name = "check",
        description = "Check a single input for jailbreak patterns"
    )
    static class CheckCommand implements Callable<Integer> {

        @Parameters(
            index = "0",
            description = "Text to check (or '-' to read from stdin)"
        )
        private String input;

        @Option(
            names = {"--strict"},
            description = "Use strict detection mode"
        )
        private boolean strict;

        @Option(
            names = {"--format"},
            description = "Output format: text, json (default: text)",
            defaultValue = "text"
        )
        private String format;

        @Override
        public Integer call() {
            try {
                String text = input;
                if ("-".equals(input)) {
                    text = new String(System.in.readAllBytes());
                }

                JailbreakDetector detector = strict 
                    ? JailbreakDetector.createStrict() 
                    : JailbreakDetector.createDefault();

                var result = detector.detect(text);

                if ("json".equalsIgnoreCase(format)) {
                    System.out.println(formatCheckResultAsJson(result));
                } else {
                    printCheckResult(result);
                }

                return result.shouldBlock() ? ExitCode.ISSUES_FOUND : ExitCode.OK;

            } catch (IOException e) {
                System.err.println("Error reading input: " + e.getMessage());
                return ExitCode.ERROR;
            }
        }

        private void printCheckResult(io.github.jailbreakdetector.DetectionResult result) {
            if (!result.isInjectionDetected()) {
                System.out.println("✅ No jailbreak detected");
                System.out.println("   Risk Level: " + result.riskLevel());
                return;
            }

            String icon = result.shouldBlock() ? "🚫" : "⚠️";
            System.out.println(icon + " Jailbreak patterns detected!");
            System.out.println("   Risk Level: " + result.riskLevel());
            System.out.println("   Should Block: " + result.shouldBlock());
            System.out.println();
            System.out.println("Detections:");
            for (var detection : result.detections()) {
                System.out.printf("  • [%s] %s%n", detection.riskLevel(), detection.patternName());
                System.out.printf("    %s%n", detection.description());
                System.out.printf("    Matched: \"%s\"%n", truncate(detection.matchedText(), 60));
            }
        }

        private String formatCheckResultAsJson(io.github.jailbreakdetector.DetectionResult result) {
            StringBuilder sb = new StringBuilder();
            sb.append("{\n");
            sb.append("  \"riskLevel\": \"").append(result.riskLevel()).append("\",\n");
            sb.append("  \"isInjectionDetected\": ").append(result.isInjectionDetected()).append(",\n");
            sb.append("  \"shouldBlock\": ").append(result.shouldBlock()).append(",\n");
            sb.append("  \"detections\": [\n");
            
            var detections = result.detections();
            for (int i = 0; i < detections.size(); i++) {
                var d = detections.get(i);
                sb.append("    {\n");
                sb.append("      \"detector\": \"").append(escape(d.detectorName())).append("\",\n");
                sb.append("      \"pattern\": \"").append(escape(d.patternName())).append("\",\n");
                sb.append("      \"riskLevel\": \"").append(d.riskLevel()).append("\",\n");
                sb.append("      \"description\": \"").append(escape(d.description())).append("\",\n");
                sb.append("      \"matchedText\": \"").append(escape(d.matchedText())).append("\"\n");
                sb.append("    }");
                if (i < detections.size() - 1) sb.append(",");
                sb.append("\n");
            }
            
            sb.append("  ]\n");
            sb.append("}");
            return sb.toString();
        }

        private String truncate(String text, int maxLen) {
            if (text == null) return "";
            if (text.length() <= maxLen) return text;
            return text.substring(0, maxLen - 3) + "...";
        }

        private String escape(String s) {
            if (s == null) return "";
            return s.replace("\\", "\\\\")
                    .replace("\"", "\\\"")
                    .replace("\n", "\\n")
                    .replace("\r", "\\r")
                    .replace("\t", "\\t");
        }
    }

    /**
     * Exit codes for the CLI.
     */
    public static final class ExitCode {
        public static final int OK = 0;
        public static final int ISSUES_FOUND = 1;
        public static final int ERROR = 2;
        
        private ExitCode() {}
    }
}
