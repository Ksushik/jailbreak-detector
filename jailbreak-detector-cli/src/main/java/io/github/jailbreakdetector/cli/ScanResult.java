package io.github.jailbreakdetector.cli;

import io.github.jailbreakdetector.RiskLevel;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

/**
 * Aggregate result of scanning multiple files.
 */
public record ScanResult(
    List<FileScanner.FileScanResult> fileResults,
    Path scanPath,
    Instant timestamp
) {
    public ScanResult(List<FileScanner.FileScanResult> fileResults, Path scanPath) {
        this(fileResults, scanPath, Instant.now());
    }

    /**
     * Number of files that were scanned and had detections.
     */
    public int filesWithIssues() {
        return fileResults.size();
    }

    /**
     * Total number of files scanned (approximation based on results).
     */
    public int filesScanned() {
        // This is a simplification - in real impl we'd track all files
        return Math.max(fileResults.size(), 1);
    }

    /**
     * Total number of individual detections across all files.
     */
    public int totalDetections() {
        return fileResults.stream()
            .mapToInt(f -> f.detection().detections().size())
            .sum();
    }

    /**
     * Count detections at a specific risk level.
     */
    public int countByRisk(RiskLevel level) {
        return (int) fileResults.stream()
            .flatMap(f -> f.detection().detections().stream())
            .filter(d -> d.riskLevel() == level)
            .count();
    }

    /**
     * Maximum risk level found across all files.
     */
    public RiskLevel maxRiskLevel() {
        return fileResults.stream()
            .map(FileScanner.FileScanResult::riskLevel)
            .reduce(RiskLevel.NONE, RiskLevel::max);
    }

    /**
     * Check if any detections exist.
     */
    public boolean hasDetections() {
        return !fileResults.isEmpty();
    }
}
