package dev.itops.demo.agentic.rca;

import java.util.List;
import java.util.Set;

/**
 * Result of an investigation.
 *
 * @param rootCause  explanation
 * @param confidence 0 to 1
 * @param evidence   ids of alerts, changes and log lines
 * @param action     proposed action; never executed by the investigating agent
 */
public record RootCauseReport(String rootCause, double confidence, List<String> evidence, Action action) {

    /**
     * Proposed action.
     *
     * @param tool   rollback_change, restart_service or none
     * @param target change id or configuration item
     */
    public record Action(String tool, String target) {
    }

    /**
     * Checks a model answer.
     *
     * @return true when complete and within range
     */
    boolean valid() {
        return rootCause != null && !rootCause.isBlank() && confidence >= 0 && confidence <= 1 && evidence != null
                && action != null && action.target() != null
                && action.tool() != null && Set.of("rollback_change", "restart_service", "none").contains(action.tool());
    }
}
