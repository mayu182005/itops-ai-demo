package dev.itops.demo.security.dlp;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Per-session mapping between placeholders and personal data. Lives in memory only, is never logged
 * and disappears with the session. Secrets are never stored here, so they cannot be restored.
 */
public class RedactionVault {

    private final Map<String, String> byValue = new LinkedHashMap<>();
    private final Map<String, Integer> counters = new LinkedHashMap<>();

    /**
     * Returns the placeholder of a value. Equal values share one placeholder, so that the model can
     * still tell that two lines talk about the same person or host.
     *
     * @param type  category such as {@code EMAIL}
     * @param value original value
     * @return placeholder such as {@code [EMAIL_1]}
     */
    synchronized String tokenFor(String type, String value) {
        return byValue.computeIfAbsent(value, v -> "[" + type + "_" + counters.merge(type, 1, Integer::sum) + "]");
    }

    /**
     * Puts the original values back. Only used on text that returns to the same caller.
     *
     * @param text model output
     * @return text with personal data restored
     */
    public synchronized String restore(String text) {
        String out = text;
        for (Map.Entry<String, String> e : byValue.entrySet()) {
            out = out.replace(e.getValue(), e.getKey());
        }
        return out;
    }
}
