package io.github.jailbreakdetector.cli.output;

import io.github.jailbreakdetector.cli.ScanResult;

/**
 * Interface for formatting scan results.
 */
public interface OutputFormatter {
    
    /**
     * Format the scan result to a string.
     */
    String format(ScanResult result);
    
    /**
     * Get the file extension for this format.
     */
    default String extension() {
        return ".txt";
    }
}
