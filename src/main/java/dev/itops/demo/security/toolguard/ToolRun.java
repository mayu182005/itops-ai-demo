package dev.itops.demo.security.toolguard;

import dev.itops.demo.identity.Caller;
import java.util.HashSet;
import java.util.Set;

/**
 * Budget and loop detection of one agent run (OWASP LLM10, unbounded consumption).
 * A run is used by one thread at a time.
 */
public class ToolRun {

    private final Caller caller;
    private final int maxCalls;
    private final Set<String> seen = new HashSet<>();
    private int calls;

    /**
     * Starts a run.
     *
     * @param caller   human on whose behalf the agent acts
     * @param maxCalls maximum number of tool calls
     */
    public ToolRun(Caller caller, int maxCalls) {
        this.caller = caller;
        this.maxCalls = maxCalls;
    }

    /**
     * Returns the caller.
     *
     * @return human on whose behalf the agent acts
     */
    public Caller caller() {
        return caller;
    }

    /**
     * Counts a call.
     *
     * @return false when the budget is used up
     */
    boolean withinBudget() {
        return ++calls <= maxCalls;
    }

    /**
     * Remembers a call.
     *
     * @param tool tool name
     * @param args arguments
     * @return false when the same call was made before in this run
     */
    boolean firstTime(String tool, String args) {
        return seen.add(tool + args);
    }
}
