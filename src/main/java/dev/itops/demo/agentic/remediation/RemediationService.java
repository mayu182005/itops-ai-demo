package dev.itops.demo.agentic.remediation;

import dev.itops.demo.agentic.rca.RootCauseAgent;
import dev.itops.demo.agentic.rca.RootCauseReport;
import dev.itops.demo.domain.OperationsStore;
import dev.itops.demo.domain.Ticket;
import dev.itops.demo.identity.Caller;
import dev.itops.demo.identity.Role;
import dev.itops.demo.security.toolguard.Approval;
import dev.itops.demo.security.toolguard.AuditTrail;
import dev.itops.demo.security.toolguard.ToolGuard;
import dev.itops.demo.security.toolguard.ToolOutcome;
import dev.itops.demo.security.toolguard.ToolRun;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

/**
 * <b>Agentic AI use case 2: remediation with a human in the loop.</b>
 *
 * <pre>
 * investigate -&gt; AWAITING_APPROVAL -&gt; EXECUTING -&gt; VERIFIED
 *                      |                   |
 *                      v                   v
 *                  REJECTED            ESCALATED
 * </pre>
 *
 * <p>The model proposes, code decides: the action must be in the catalog and its target must belong to
 * the tenant. Approval needs the APPROVER role and a second person. After execution the agent checks
 * real metrics instead of trusting that the action worked.
 *
 * <p>Plans are kept in memory. A clustered deployment needs a database and a conditional update.
 */
@Service
public class RemediationService {

    /** Below this confidence no action is proposed. */
    static final double MIN_CONFIDENCE = 0.6;

    private final RootCauseAgent agent;
    private final OperationsStore store;
    private final ToolGuard guard;
    private final AuditTrail audit;
    private final JsonMapper json;
    private final Map<String, RemediationPlan> plans = new ConcurrentHashMap<>();

    /**
     * Creates the service.
     *
     * @param agent investigating agent
     * @param store operations back end
     * @param guard tool governance
     * @param audit audit trail
     * @param json  JSON mapper
     */
    public RemediationService(RootCauseAgent agent, OperationsStore store, ToolGuard guard, AuditTrail audit, JsonMapper json) {
        this.agent = agent;
        this.store = store;
        this.guard = guard;
        this.audit = audit;
        this.json = json;
    }

    /**
     * Investigates and proposes one action.
     *
     * @param caller   user with role OPERATOR
     * @param ticketId ticket number
     * @return plan that waits for approval
     */
    public RemediationPlan propose(Caller caller, String ticketId) {
        require(caller, Role.OPERATOR);
        Ticket ticket = store.ticket(caller.tenantId(), ticketId).orElseThrow(() -> new NoSuchElementException("ticket not found"));
        RootCauseReport report = agent.investigate(caller, ticketId).report();
        RootCauseReport.Action action = report.action();
        if ("none".equals(action.tool()) || report.confidence() < MIN_CONFIDENCE) {
            throw new IllegalStateException("No action is proposed: evidence is too weak (confidence " + report.confidence() + ")");
        }
        boolean rollback = "rollback_change".equals(action.tool());
        boolean known = rollback ? store.change(caller.tenantId(), action.target()).isPresent()
                : store.item(caller.tenantId(), action.target()).isPresent();
        if (!known) {
            throw new IllegalStateException("No action is proposed: the model named an unknown target");
        }
        String args = json.writeValueAsString(Map.of(rollback ? "changeId" : "ciName", action.target()));
        RemediationPlan plan = new RemediationPlan(UUID.randomUUID().toString(), caller.tenantId(), ticketId, ticket.ciName(),
                action.tool(), args, report.rootCause(), report.confidence(), caller.userId(), null,
                RemediationPlan.State.AWAITING_APPROVAL, null);
        plans.put(plan.id(), plan);
        audit.record(caller.tenantId(), caller.userId(), "PLAN:" + plan.tool(), "PROPOSED", plan.id());
        return plan;
    }

    /**
     * Reads a plan.
     *
     * @param caller user
     * @param id     plan id
     * @return plan of the caller's tenant
     */
    public RemediationPlan get(Caller caller, String id) {
        RemediationPlan plan = plans.get(id);
        if (plan == null || !plan.tenantId().equals(caller.tenantId())) {
            throw new NoSuchElementException("plan not found");
        }
        return plan;
    }

    /**
     * Declines a plan.
     *
     * @param caller user with role APPROVER
     * @param id     plan id
     * @return rejected plan
     */
    public RemediationPlan reject(Caller caller, String id) {
        require(caller, Role.APPROVER);
        return transition(get(caller, id), RemediationPlan.State.AWAITING_APPROVAL, RemediationPlan.State.REJECTED,
                caller.userId(), "rejected");
    }

    /** Runs the approved call through the guard, then checks the metrics. */
    private RemediationPlan execute(Caller approver, Caller proposer, RemediationPlan running) {
        Approval approval = new Approval(running.tenantId(), approver.userId(), running.tool(), running.argsJson());
        ToolOutcome outcome = guard.invoke(new ToolRun(proposer, 1), running.tool(), running.argsJson(), approval);
        if (!outcome.allowed()) {
            return transition(running, RemediationPlan.State.EXECUTING, RemediationPlan.State.ESCALATED, approver.userId(), outcome.reason());
        }
        Map<String, Object> metrics = store.metrics(running.tenantId(), running.ciName());
        boolean healthy = Boolean.TRUE.equals(metrics.get("healthy"));
        return transition(running, RemediationPlan.State.EXECUTING,
                healthy ? RemediationPlan.State.VERIFIED : RemediationPlan.State.ESCALATED, approver.userId(),
                (healthy ? "healthy after action: " : "still unhealthy, escalated to a human: ") + metrics);
    }

    /**
     * Approves a plan, executes it with the rights of its proposer and verifies the effect.
     *
     * @param caller user with role APPROVER who did not propose the plan
     * @param id     plan id
     * @return finished plan
     */
    public RemediationPlan approve(Caller caller, String id) {
        require(caller, Role.APPROVER);
        RemediationPlan plan = get(caller, id);
        if (plan.proposedBy().equals(caller.userId())) {
            throw new AccessDeniedException("The proposer cannot approve the own plan");
        }
        RemediationPlan running = transition(plan, RemediationPlan.State.AWAITING_APPROVAL, RemediationPlan.State.EXECUTING,
                caller.userId(), null);
        Caller proposer = new Caller(plan.proposedBy(), plan.tenantId(), Set.of(Role.VIEWER, Role.OPERATOR));
        return execute(caller, proposer, running);
    }

    /** Atomic state change: of two simultaneous approvals only one wins. */
    private RemediationPlan transition(RemediationPlan plan, RemediationPlan.State from, RemediationPlan.State to,
                                       String decider, String result) {
        RemediationPlan after = plans.compute(plan.id(), (k, current) -> {
            if (current == null || current.state() != from) {
                throw new IllegalStateException("plan is " + (current == null ? "gone" : current.state()) + ", expected " + from);
            }
            return current.with(to, decider, result);
        });
        audit.record(plan.tenantId(), decider, "PLAN:" + plan.tool(), to.name(), plan.id());
        return after;
    }

    private static void require(Caller caller, Role role) {
        if (!caller.has(role)) {
            throw new AccessDeniedException("Role " + role + " is required");
        }
    }
}
