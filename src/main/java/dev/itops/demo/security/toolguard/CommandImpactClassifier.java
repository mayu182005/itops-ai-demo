package dev.itops.demo.security.toolguard;

import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

/**
 * Classifies shell commands without a model, so that the decision is reproducible and cannot be
 * influenced by prompt injection.
 *
 * <p>It is an allow list: only known read-only commands without shell operators are READ_ONLY.
 * Anything unknown is at least MUTATING (fail safe).
 */
@Component
public class CommandImpactClassifier {

    private static final Pattern DESTRUCTIVE = Pattern.compile(
            "(?i)(\\brm\\b|\\bmkfs|\\bdd\\s+.*of=|\\bshutdown\\b|\\breboot\\b|\\bhalt\\b|\\btruncate\\b|\\bwipefs\\b"
            + "|\\bdrop\\s+(table|database|schema)\\b|\\bdelete\\s+from\\b|\\bkubectl\\s+delete\\b|\\bkill\\s+-9\\b|\\s-delete\\b)");
    private static final Pattern SHELL_OPERATORS = Pattern.compile("[;&|<>`$()\\n\\r\\\\]");
    private static final Pattern READ_ONLY = Pattern.compile(
            "(?i)^(uptime|df( -h)?|free( -m)?|vmstat|iostat|ps( -ef| aux)?|ss -[a-z]+|netstat -[a-z]+"
            + "|systemctl status [\\w@.-]+|kubectl (get|describe|logs) [\\w./ -]+"
            + "|tail -n \\d{1,4} /var/log/[\\w./-]+)$");

    /**
     * Classifies a command.
     *
     * @param command command line
     * @return impact, never null
     */
    public CommandImpact classify(String command) {
        String c = command.strip();
        if (DESTRUCTIVE.matcher(c).find()) {
            return CommandImpact.DESTRUCTIVE;
        }
        boolean plain = !SHELL_OPERATORS.matcher(c).find() && !c.contains("..");
        return plain && READ_ONLY.matcher(c).matches() ? CommandImpact.READ_ONLY : CommandImpact.MUTATING;
    }
}
