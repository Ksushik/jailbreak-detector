package io.github.jailbreakdetector.cli;

import io.github.jailbreakdetector.DetectionResult;
import io.github.jailbreakdetector.JailbreakDetector;
import io.github.jailbreakdetector.RiskLevel;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Scans files and directories for jailbreak patterns.
 */
public class FileScanner {

    private final JailbreakDetector detector;
    private final List<PathMatcher> includeMatchers;
    private final List<PathMatcher> excludeMatchers;

    public FileScanner(JailbreakDetector detector, String[] includePatterns, String[] excludePatterns) {
        this.detector = detector;
        this.includeMatchers = createMatchers(includePatterns);
        this.excludeMatchers = createMatchers(excludePatterns);
    }

    private List<PathMatcher> createMatchers(String[] patterns) {
        if (patterns == null || patterns.length == 0) {
            return List.of();
        }
        List<PathMatcher> matchers = new ArrayList<>();
        FileSystem fs = FileSystems.getDefault();
        for (String pattern : patterns) {
            pattern = pattern.trim();
            if (!pattern.isEmpty()) {
                // Convert simple glob to proper syntax
                if (!pattern.startsWith("glob:") && !pattern.startsWith("regex:")) {
                    pattern = "glob:" + pattern;
                }
                matchers.add(fs.getPathMatcher(pattern));
            }
        }
        return matchers;
    }

    public ScanResult scan(Path path) throws IOException {
        List<FileScanResult> results = new ArrayList<>();
        
        if (Files.isRegularFile(path)) {
            // Single file
            scanFile(path, results);
        } else if (Files.isDirectory(path)) {
            // Directory - walk tree
            Files.walkFileTree(path, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    if (shouldInclude(file)) {
                        try {
                            scanFile(file, results);
                        } catch (IOException e) {
                            System.err.println("Warning: Could not read file: " + file + " - " + e.getMessage());
                        }
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                    // Skip hidden directories and common non-content directories
                    String dirName = dir.getFileName() != null ? dir.getFileName().toString() : "";
                    if (dirName.startsWith(".") || 
                        dirName.equals("node_modules") || 
                        dirName.equals("target") ||
                        dirName.equals("build") ||
                        dirName.equals("__pycache__")) {
                        return FileVisitResult.SKIP_SUBTREE;
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException exc) {
                    System.err.println("Warning: Could not access: " + file);
                    return FileVisitResult.CONTINUE;
                }
            });
        } else {
            throw new IOException("Path does not exist: " + path);
        }

        return new ScanResult(results, path);
    }

    private boolean shouldInclude(Path file) {
        String fileName = file.getFileName().toString();
        
        // Skip hidden files
        if (fileName.startsWith(".")) {
            return false;
        }
        
        // Check excludes first
        for (PathMatcher matcher : excludeMatchers) {
            if (matcher.matches(file.getFileName())) {
                return false;
            }
        }
        
        // If no include patterns, include text-like files by default
        if (includeMatchers.isEmpty()) {
            return isTextFile(fileName);
        }
        
        // Check includes
        for (PathMatcher matcher : includeMatchers) {
            if (matcher.matches(file.getFileName())) {
                return true;
            }
        }
        
        return false;
    }

    private boolean isTextFile(String fileName) {
        String lower = fileName.toLowerCase();
        return lower.endsWith(".txt") ||
               lower.endsWith(".md") ||
               lower.endsWith(".yaml") ||
               lower.endsWith(".yml") ||
               lower.endsWith(".json") ||
               lower.endsWith(".xml") ||
               lower.endsWith(".java") ||
               lower.endsWith(".py") ||
               lower.endsWith(".js") ||
               lower.endsWith(".ts") ||
               lower.endsWith(".prompt") ||
               lower.endsWith(".template");
    }

    private void scanFile(Path file, List<FileScanResult> results) throws IOException {
        String content = Files.readString(file);
        
        // Skip empty files
        if (content.isBlank()) {
            return;
        }
        
        // Detect
        DetectionResult detection = detector.detect(content);
        
        // Only add if there are detections
        if (detection.isInjectionDetected()) {
            results.add(new FileScanResult(file, content, detection));
        }
    }

    /**
     * Result of scanning a single file.
     */
    public record FileScanResult(
        Path path,
        String content,
        DetectionResult detection
    ) {
        public RiskLevel riskLevel() {
            return detection.riskLevel();
        }

        /**
         * Find the line number where the given text appears.
         */
        public int findLineNumber(String matchedText) {
            if (matchedText == null || content == null) return 1;
            
            int index = content.toLowerCase().indexOf(matchedText.toLowerCase());
            if (index < 0) return 1;
            
            int line = 1;
            for (int i = 0; i < index && i < content.length(); i++) {
                if (content.charAt(i) == '\n') {
                    line++;
                }
            }
            return line;
        }

        /**
         * Find the column number where the given text appears.
         */
        public int findColumnNumber(String matchedText) {
            if (matchedText == null || content == null) return 1;
            
            int index = content.toLowerCase().indexOf(matchedText.toLowerCase());
            if (index < 0) return 1;
            
            int lastNewline = content.lastIndexOf('\n', index);
            return lastNewline < 0 ? index + 1 : index - lastNewline;
        }
    }
}
