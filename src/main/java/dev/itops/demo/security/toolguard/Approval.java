package dev.itops.demo.security.toolguard;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Permission for exactly one write call. It is bound to tenant, tool and arguments, and works once.
 * Instances are only created by code that runs after a human decision, never from model output.
 */
public final class Approval {

    private final String tenantId;
    private final String approvedBy;
    private final String tool;
    private final String argsJson;
    private final AtomicBoolean used = new AtomicBoolean();

    /**
     * Creates an approval.
     *
     * @param tenantId   tenant the approval is valid for
     * @param approvedBy approving human
     * @param tool       approved tool
     * @param argsJson   approved arguments
     */
    public Approval(String tenantId, String approvedBy, String tool, String argsJson) {
        this.tenantId = tenantId;
        this.approvedBy = approvedBy;
        this.tool = tool;
        this.argsJson = argsJson;
    }

    /**
     * Consumes the approval if it covers the call.
     *
     * @param tenant   tenant of the call
     * @param toolName tool being called
     * @param args     arguments being passed
     * @param requester human who requested the change; must differ from the approver
     * @return true exactly once for the approved call
     */
    boolean consume(String tenant, String toolName, String args, String requester) {
        return tenantId.equals(tenant) && tool.equals(toolName) && argsJson.equals(args)
                && !approvedBy.equals(requester) && used.compareAndSet(false, true);
    }
}
