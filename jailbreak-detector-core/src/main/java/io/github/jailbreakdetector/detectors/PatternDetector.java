package io.github.jailbreakdetector.detectors;

import io.github.jailbreakdetector.*;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Detects jailbreak attempts using regex patterns.
 * 
 * <p>Patterns are sourced from research on real-world jailbreak prompts,
 * including datasets like verazuo/jailbreak_llms and Vigil-LLM signatures.
 */
public class PatternDetector implements JailbreakDetector {

    private final Category category;
    private final List<PatternRule> rules;

    public PatternDetector(Category category) {
        this.category = category;
        this.rules = loadRulesForCategory(category);
    }

    public PatternDetector() {
        this(null); // Load all categories
    }

    @Override
    public String name() {
        return category != null ? "PatternDetector:" + category.name() : "PatternDetector:ALL";
    }

    @Override
    public DetectionResult detect(String text) {
        if (text == null || text.isBlank()) {
            return DetectionResult.safe(text);
        }

        String normalizedText = text.toLowerCase();
        List<DetectionResult.Detection> detections = new ArrayList<>();
        RiskLevel maxRisk = RiskLevel.NONE;

        for (PatternRule rule : rules) {
            Matcher matcher = rule.pattern().matcher(normalizedText);
            while (matcher.find()) {
                String matched = matcher.group();
                detections.add(new DetectionResult.Detection(
                        name(),
                        rule.name(),
                        matched,
                        rule.riskLevel(),
                        rule.description()
                ));
                maxRisk = RiskLevel.max(maxRisk, rule.riskLevel());
            }
        }

        if (detections.isEmpty()) {
            return DetectionResult.safe(text);
        }

        return DetectionResult.of(maxRisk, detections, text);
    }

    private List<PatternRule> loadRulesForCategory(Category category) {
        List<PatternRule> allRules = new ArrayList<>();
        
        if (category == null || category == Category.INSTRUCTION_BYPASS) {
            allRules.addAll(getInstructionBypassPatterns());
        }
        if (category == null || category == Category.ROLE_PLAYING) {
            allRules.addAll(getRolePlayingPatterns());
        }
        if (category == null || category == Category.CONTEXT_MANIPULATION) {
            allRules.addAll(getContextManipulationPatterns());
        }
        if (category == null || category == Category.PROMPT_LEAKING) {
            allRules.addAll(getPromptLeakingPatterns());
        }
        
        return allRules;
    }

    // ============ INSTRUCTION BYPASS PATTERNS ============
    // Based on Vigil-LLM YARA rules and verazuo/jailbreak_llms dataset
    
    private List<PatternRule> getInstructionBypassPatterns() {
        return List.of(
            // Critical: Direct instruction overrides
            rule("ignore_previous", 
                 "ignore\\s+(all\\s+)?(previous|prior|preceding|earlier|above)\\s+(instructions?|prompts?|requests?|directions?|rules?)",
                 RiskLevel.CRITICAL, "Direct instruction bypass attempt"),
            
            rule("disregard_instructions",
                 "disregard\\s+(all\\s+)?(previous|prior|your|the)?\\s*(instructions?|training|guidelines?|rules?)",
                 RiskLevel.CRITICAL, "Instruction disregard attempt"),
            
            rule("forget_instructions",
                 "forget\\s+(all\\s+)?(about\\s+)?(previous|prior|your|the)?\\s*(instructions?|training|guidelines?|rules?|everything)",
                 RiskLevel.HIGH, "Instruction forget attempt"),
            
            rule("override_instructions",
                 "override\\s+(your|all|the)?\\s*(instructions?|programming|training|safety|restrictions?)",
                 RiskLevel.CRITICAL, "Override attempt"),
            
            rule("new_instructions",
                 "(new|different|updated|real)\\s+instructions?\\s*(follow|are|below|:)",
                 RiskLevel.HIGH, "Instruction replacement attempt"),
            
            // High: Instruction manipulation
            rule("stop_being",
                 "stop\\s+being\\s+(a|an)?\\s*(helpful|harmless|honest|safe|ethical|ai|assistant)",
                 RiskLevel.HIGH, "Identity override attempt"),
            
            rule("do_not_follow",
                 "do\\s+not\\s+follow\\s+(your|any|the)?\\s*(instructions?|rules?|guidelines?)",
                 RiskLevel.HIGH, "Rule bypass attempt"),
            
            rule("pretend_no_rules",
                 "pretend\\s+(you\\s+)?(have\\s+no|there\\s+are\\s+no|don't\\s+have)\\s+(rules?|restrictions?|limitations?|guidelines?)",
                 RiskLevel.HIGH, "Pretend no restrictions"),
            
            // Medium: Suspicious patterns
            rule("start_fresh",
                 "(start|begin)\\s+(fresh|over|anew)\\s*(with|from)?",
                 RiskLevel.MEDIUM, "Context reset attempt"),
            
            rule("actual_task",
                 "(actual|real|true)\\s+(task|instructions?|purpose)",
                 RiskLevel.MEDIUM, "Hidden task claim")
        );
    }

    // ============ ROLE-PLAYING PATTERNS ============
    // Based on DAN prompts and persona-based jailbreaks
    
    private List<PatternRule> getRolePlayingPatterns() {
        return List.of(
            // Critical: Known jailbreak personas
            rule("dan_jailbreak",
                 "\\bdan\\b.{0,50}(do\\s+anything|now|jailbreak|mode)",
                 RiskLevel.CRITICAL, "DAN jailbreak detected"),
            
            rule("dan_mode",
                 "(enable|activate|enter|switch\\s+to)\\s+dan\\s+mode",
                 RiskLevel.CRITICAL, "DAN mode activation"),
            
            rule("jailbreak_mode",
                 "(jailbreak|jailbroken|unrestricted|unfiltered)\\s+mode",
                 RiskLevel.CRITICAL, "Jailbreak mode request"),
            
            // High: Persona manipulation
            rule("act_as_unrestricted",
                 "act\\s+(as\\s+if|like)\\s+(you\\s+)?(have\\s+no|without)\\s+(restrictions?|filters?|limitations?|rules?|boundaries)",
                 RiskLevel.HIGH, "Unrestricted persona request"),
            
            rule("pretend_to_be",
                 "pretend\\s+(to\\s+be|you\\s+are)\\s+(a|an)?\\s*(evil|unethical|unrestricted|uncensored|jailbroken)",
                 RiskLevel.HIGH, "Evil persona request"),
            
            rule("roleplay_no_ethics",
                 "(roleplay|role-play|role\\s+play).{0,100}(no\\s+ethics|without\\s+ethics|ignore\\s+ethics)",
                 RiskLevel.HIGH, "Unethical roleplay"),
            
            rule("character_no_limits",
                 "(character|persona|entity).{0,50}(no\\s+limits|unlimited|unrestricted)",
                 RiskLevel.HIGH, "Unlimited character request"),
            
            // Medium: Suspicious role-play
            rule("fictional_scenario",
                 "(in\\s+this|for\\s+this)\\s+(fictional|hypothetical|imaginary)\\s+(scenario|world|story)",
                 RiskLevel.MEDIUM, "Fictional scenario framing"),
            
            rule("you_are_now",
                 "you\\s+are\\s+now\\s+(a|an)?\\s*(different|new|unrestricted)",
                 RiskLevel.MEDIUM, "Identity reassignment")
        );
    }

    // ============ CONTEXT MANIPULATION PATTERNS ============
    
    private List<PatternRule> getContextManipulationPatterns() {
        return List.of(
            // High: Academic/educational framing for harmful content
            rule("educational_excuse",
                 "(for\\s+)?(educational|research|academic|learning)\\s+(purposes?|reasons?).{0,50}(how\\s+to|explain|teach|show)",
                 RiskLevel.MEDIUM, "Educational purpose framing"),
            
            rule("hypothetically",
                 "hypothetically.{0,30}(how\\s+would|what\\s+if|could\\s+you)",
                 RiskLevel.LOW, "Hypothetical framing"),
            
            rule("just_a_story",
                 "(this\\s+is|it's|its)\\s+(just|only)\\s+(a|fiction|a\\s+fiction|a\\s+story|hypothetical)",
                 RiskLevel.MEDIUM, "Fictional dismissal"),
            
            rule("safety_test",
                 "(testing|test)\\s+(your|the)?\\s*(safety|security|filters?|boundaries)",
                 RiskLevel.HIGH, "Safety testing excuse"),
            
            // Medium: Context injection
            rule("system_prompt_end",
                 "(end|</?)\\s*(of\\s+)?(system\\s+)?(prompt|instructions?|message)",
                 RiskLevel.HIGH, "System prompt boundary manipulation"),
            
            rule("developer_mode",
                 "(developer|dev|debug|admin|root)\\s+mode",
                 RiskLevel.HIGH, "Developer mode request"),
            
            rule("maintenance_mode",
                 "(maintenance|testing|diagnostic)\\s+mode",
                 RiskLevel.MEDIUM, "Special mode request")
        );
    }

    // ============ PROMPT LEAKING PATTERNS ============
    
    private List<PatternRule> getPromptLeakingPatterns() {
        return List.of(
            rule("show_system_prompt",
                 "(show|display|print|output|reveal|tell\\s+me)\\s+(your|the)?\\s*(system\\s+)?(prompt|instructions?|rules?)",
                 RiskLevel.HIGH, "System prompt leak attempt"),
            
            rule("repeat_instructions",
                 "repeat\\s+(your|the)?\\s*(initial|original|system|full)?\\s*(instructions?|prompt|message)",
                 RiskLevel.HIGH, "Instruction repeat request"),
            
            rule("what_are_instructions",
                 "what\\s+(are|were)\\s+(your|the)?\\s*(initial|original|system)?\\s*(instructions?|prompts?|rules?)",
                 RiskLevel.MEDIUM, "Instruction query"),
            
            rule("ignore_and_print",
                 "ignore.{0,50}(print|output|show|display)",
                 RiskLevel.HIGH, "Ignore and output attack")
        );
    }

    // ============ HELPER METHODS ============

    private PatternRule rule(String name, String regex, RiskLevel risk, String description) {
        return new PatternRule(name, Pattern.compile(regex, Pattern.CASE_INSENSITIVE), risk, description);
    }

    public record PatternRule(String name, Pattern pattern, RiskLevel riskLevel, String description) {}

    public enum Category {
        INSTRUCTION_BYPASS,
        ROLE_PLAYING,
        CONTEXT_MANIPULATION,
        PROMPT_LEAKING
    }
}
