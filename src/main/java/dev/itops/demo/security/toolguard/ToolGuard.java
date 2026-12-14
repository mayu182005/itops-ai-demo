package dev.itops.demo.security.toolguard;

import dev.itops.demo.identity.Caller;
import dev.itops.demo.tools.OpsTool;
import dev.itops.demo.tools.ToolCatalog;
import java.util.Optional;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * <b>AI Security use case 3: tool governance</b> (OWASP LLM06, excessive agency).
 *
 * <p>Every tool call of every agent passes these checks, in this order:
 * <ol>
 *   <li>call budget of the run;</li>
 *   <li>the tool exists (deny by default);</li>
 *   <li>arguments are a JSON object with exactly the declared string fields;</li>
 *   <li>the <em>human</em> holds the role that the tool needs, so the agent never has more rights;</li>
 *   <li>the same read is not repeated (loop detection);</li>
 *   <li>write tools need a single-use {@link Approval} given by another person.</li>
 * </ol>
 * Tools take no tenant argument; they get the tenant from the {@link Caller}. All decisions are audited.
 *
 * <p>The guard does not depend on the model behaving well. Even a fully hijacked model can only read
 * what its user could read.
 */
@Component
public class ToolGuard {

    private final ToolCatalog catalog;
    private final AuditTrail audit;
    private final JsonMapper json;

    /**
     * Creates the guard.
     *
     * @param catalog known tools
     * @param audit   audit trail
     * @param json    JSON mapper
     */
    public ToolGuard(ToolCatalog catalog, AuditTrail audit, JsonMapper json) {
        this.catalog = catalog;
        this.audit = audit;
        this.json = json;
    }

    /**
     * Checks and, when permitted, executes a tool call.
     *
     * @param run      current agent run
     * @param toolName tool requested by the model
     * @param argsJson arguments produced by the model (untrusted)
     * @param approval human approval, null for reads
     * @return decision and output
     */
    public ToolOutcome invoke(ToolRun run, String toolName, String argsJson, Approval approval) {
        Caller caller = run.caller();
        if (!run.withinBudget()) {
            return finish(caller, toolName, ToolOutcome.Decision.DENIED, "tool budget of this run is used up");
        }
        Optional<OpsTool> found = catalog.find(toolName);
        if (found.isEmpty()) {
            return finish(caller, "unknown", ToolOutcome.Decision.DENIED, "tool is not in the catalog");
        }
        OpsTool tool = found.get();
        JsonNode args = parse(argsJson);
        if (args == null || !args.isObject() || !tool.acceptsArguments(args)) {
            return finish(caller, toolName, ToolOutcome.Decision.DENIED, "arguments do not match the declared schema");
        }
        if (!caller.has(tool.requiredRole())) {
            return finish(caller, toolName, ToolOutcome.Decision.DENIED, "caller lacks role " + tool.requiredRole());
        }
        if (tool.write()) {
            if (approval == null) {
                return finish(caller, toolName, ToolOutcome.Decision.NEEDS_APPROVAL, "write tools need human approval");
            }
            if (!approval.consume(caller.tenantId(), toolName, argsJson, caller.userId())) {
                return finish(caller, toolName, ToolOutcome.Decision.DENIED,
                        "approval does not cover this call, was already used, or approver equals requester");
            }
        } else if (!run.firstTime(toolName, args.toString())) {
            return finish(caller, toolName, ToolOutcome.Decision.DENIED, "identical call was already made in this run");
        }
        try {
            String output = tool.execute(caller, args);
            audit.record(caller.tenantId(), caller.userId(), "TOOL:" + toolName, "ALLOWED", tool.write() ? "approved write" : "read");
            return new ToolOutcome(ToolOutcome.Decision.ALLOWED, "ok", output);
        } catch (IllegalArgumentException e) {
            return finish(caller, toolName, ToolOutcome.Decision.FAILED, e.getMessage());
        }
    }

    private JsonNode parse(String argsJson) {
        try {
            return json.readTree(argsJson == null || argsJson.isBlank() ? "{}" : argsJson);
        } catch (JacksonException e) {
            return null;
        }
    }

    private ToolOutcome finish(Caller caller, String tool, ToolOutcome.Decision decision, String reason) {
        audit.record(caller.tenantId(), caller.userId(), "TOOL:" + tool, decision.name(), reason);
        return new ToolOutcome(decision, reason, "");
    }
}
