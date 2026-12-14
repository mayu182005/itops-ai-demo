package dev.itops.demo.security.toolguard;

/**
 * Result of a guarded tool call.
 *
 * @param decision what the guard decided
 * @param reason   why
 * @param output   tool output, empty unless allowed
 */
public record ToolOutcome(Decision decision, String reason, String output) {

    /** Possible decisions. */
    public enum Decision {
        /** Executed. */
        ALLOWED,
        /** Refused. */
        DENIED,
        /** Not executed: a human has to approve first. */
        NEEDS_APPROVAL,
        /** Permitted, but the tool itself failed. */
        FAILED
    }

    /**
     * Shortcut.
     *
     * @return true when the tool was executed
     */
    public boolean allowed() {
        return decision == Decision.ALLOWED;
    }
}
