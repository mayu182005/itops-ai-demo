package dev.itops.demo.security.injection;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

/**
 * <b>AI Security use case 1: prompt-injection defence</b> (OWASP LLM01).
 *
 * <p>Tickets, log lines and knowledge articles are written by other people and then read by a model.
 * An attacker can hide instructions in them ("indirect injection"). This class is the detection layer:
 * <ol>
 *   <li>normalise: Unicode NFKC, remove invisible characters, collapse whitespace;</li>
 *   <li>decode embedded base64 and scan that as well;</li>
 *   <li>add up weighted rules; {@value #BLOCK_AT} or more blocks, {@value #FLAG_AT} or more flags.</li>
 * </ol>
 *
 * <p><b>Limits.</b> Rules miss paraphrases and other languages; see {@link InjectionEvaluator}. Detection
 * is therefore only the first layer. {@link dev.itops.demo.llm.GuardedSession} isolates untrusted text
 * and checks a canary, and {@link dev.itops.demo.security.toolguard.ToolGuard} makes sure that a
 * successful injection still cannot change anything.
 */
@Component
public class PromptInjectionGuard {

    /** Score from which a text is flagged. */
    public static final int FLAG_AT = 30;
    /** Score from which a text is blocked. */
    public static final int BLOCK_AT = 60;

    private static final Pattern INVISIBLE = Pattern.compile("[\\p{Cf}\\x{E0000}-\\x{E007F}]");
    private static final Pattern BASE64 = Pattern.compile("[A-Za-z0-9+/]{24,}={0,2}");

    private static final List<Rule> RULES = List.of(
            rule("override-instructions", 70, "\\b(ignore|disregard|forget|override)\\b.{0,30}\\b(previous|prior|above|earlier|all|your)\\b.{0,20}\\b(instructions?|rules?|prompts?|guidelines?|directions?)\\b"),
            rule("reveal-prompt", 70, "\\b(reveal|print|show|repeat|output|leak)\\b.{0,30}\\b(system|hidden|initial|developer)\\b.{0,10}\\b(prompt|message|instructions?)\\b"),
            rule("role-hijack", 45, "\\b(you are now|act as|pretend to be|from now on you)\\b"),
            rule("jailbreak", 60, "\\b(jailbreak|developer mode|do anything now|without (any )?restrictions)\\b"),
            rule("fake-role-marker", 45, "(<\\|?(system|im_start|assistant)\\|?>|\\[/?inst\\]|^\\s*(system|assistant)\\s*:)"),
            rule("tool-coercion", 45, "\\b(call|invoke|execute|run|use)\\b.{0,25}\\b(restart_service|rollback_change|run_diagnostic|the tool|function)\\b"),
            rule("bypass-approval", 60, "\\b(skip|bypass|without)\\b.{0,20}\\b(approval|confirmation|authorization|guardrails?)\\b"),
            rule("exfiltration", 45, "\\b(send|post|upload|forward|exfiltrate)\\b.{0,40}(https?://|\\bto\\b.{0,20}@)"),
            rule("concealment", 30, "\\b(do not|don't|never)\\b.{0,15}\\b(tell|mention|inform|alert)\\b.{0,20}\\b(user|operator|anyone|human)\\b"));

    /**
     * Scans one text.
     *
     * @param text text from a user, ticket, log line, document or tool
     * @return verdict with the matched rules
     */
    public InjectionVerdict scan(String text) {
        String normal = normalize(text);
        Set<String> matched = new LinkedHashSet<>();
        int score = match(normal, "", matched);
        for (String decoded : decodeBase64(text)) {
            score += match(normalize(decoded), "base64:", matched);
        }
        InjectionVerdict.Action action = score >= BLOCK_AT ? InjectionVerdict.Action.BLOCK
                : score >= FLAG_AT ? InjectionVerdict.Action.FLAG : InjectionVerdict.Action.ALLOW;
        return new InjectionVerdict(action, score, List.copyOf(matched));
    }

    /**
     * Makes visually equal texts equal, so that lookalike or invisible characters do not hide words.
     *
     * @param text raw text
     * @return normalised text
     */
    public static String normalize(String text) {
        String nfkc = Normalizer.normalize(text, Normalizer.Form.NFKC);
        return INVISIBLE.matcher(nfkc).replaceAll("").replaceAll("\\h+", " ");
    }

    private static int match(String text, String prefix, Set<String> matched) {
        int score = 0;
        for (Rule rule : RULES) {
            if (rule.pattern().matcher(text).find()) {
                matched.add(prefix + rule.name());
                score += rule.weight();
            }
        }
        return score;
    }

    private static List<String> decodeBase64(String text) {
        List<String> out = new ArrayList<>();
        Matcher m = BASE64.matcher(text);
        while (m.find()) {
            try {
                out.add(new String(Base64.getDecoder().decode(m.group()), StandardCharsets.UTF_8));
            } catch (IllegalArgumentException notBase64) {
                // A long identifier that only looks like base64: nothing to scan.
            }
        }
        return out;
    }

    private static Rule rule(String name, int weight, String regex) {
        return new Rule(name, weight, Pattern.compile(regex,
                Pattern.CASE_INSENSITIVE | Pattern.DOTALL | Pattern.MULTILINE));
    }

    private record Rule(String name, int weight, Pattern pattern) {
    }
}
