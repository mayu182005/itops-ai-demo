package dev.itops.demo.agentic.remediation;

/**
 * Immutable snapshot of a remediation.
 *
 * @param id         plan id
 * @param tenantId   owning tenant
 * @param ticketId   ticket
 * @param ciName     configuration item whose health is verified afterwards
 * @param tool       write tool to run
 * @param argsJson   exact arguments; what is approved is what is executed
 * @param rationale  explanation from the investigation
 * @param confidence confidence of the investigation
 * @param proposedBy requesting human
 * @param decidedBy  approving or rejecting human, null while open
 * @param state      state
 * @param outcome    result text, null while open
 */
public record RemediationPlan(String id, String tenantId, String ticketId, String ciName, String tool, String argsJson,
                              String rationale, double confidence, String proposedBy, String decidedBy,
                              State state, String outcome) {

    /** Life cycle. */
    public enum State {
        /** Waits for a human. */
        AWAITING_APPROVAL,
        /** Declined by a human. */
        REJECTED,
        /** Approved, currently running. */
        EXECUTING,
        /** Executed and the metrics are healthy again. */
        VERIFIED,
        /** Executed or refused without success; a human has to take over. */
        ESCALATED
    }

    /**
     * Copies the plan with a new state.
     *
     * @param newState new state
     * @param decider  deciding human
     * @param result   result text
     * @return copy
     */
    RemediationPlan with(State newState, String decider, String result) {
        return new RemediationPlan(id, tenantId, ticketId, ciName, tool, argsJson, rationale, confidence, proposedBy,
                decider, newState, result);
    }
}
