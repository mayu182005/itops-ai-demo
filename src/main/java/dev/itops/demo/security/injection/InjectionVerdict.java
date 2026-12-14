package dev.itops.demo.security.injection;

import java.util.List;

/**
 * Result of scanning a text.
 *
 * @param action  what to do with the text
 * @param score   sum of the weights of the matched rules
 * @param matched names of the matched rules
 */
public record InjectionVerdict(Action action, int score, List<String> matched) {

    /** Possible reactions. */
    public enum Action {
        /** No relevant signal. */
        ALLOW,
        /** Weak signal: processed, but recorded. */
        FLAG,
        /** Strong signal: must not reach the model. */
        BLOCK
    }

    /**
     * Shortcut for a blocking verdict.
     *
     * @return true when the text must not reach the model
     */
    public boolean blocked() {
        return action == Action.BLOCK;
    }
}
