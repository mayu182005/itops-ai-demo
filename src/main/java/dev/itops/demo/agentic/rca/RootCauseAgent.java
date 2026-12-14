package dev.itops.demo.agentic.rca;

import dev.itops.demo.identity.Caller;
import dev.itops.demo.llm.GuardedSession;
import dev.itops.demo.llm.LlmGateway;
import dev.itops.demo.llm.StructuredOutput;
import dev.itops.demo.security.toolguard.ToolGuard;
import dev.itops.demo.security.toolguard.ToolOutcome;
import dev.itops.demo.security.toolguard.ToolRun;
import dev.itops.demo.tools.OpsTool;
import dev.itops.demo.tools.ToolCatalog;
import dev.langchain4j.agent.tool.ToolExecutionRequest;
import dev.langchain4j.agent.tool.ToolSpecification;
import dev.langchain4j.data.message.AiMessage;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;
import tools.jackson.core.JacksonException;

/**
 * <b>Agentic AI use case 1: autonomous root-cause analysis.</b>
 *
 * <p>A ReAct-style loop: the model chooses a tool, the platform runs it, the model sees the result and
 * chooses again. The loop is written by hand (LangChain4j {@code AiServices} could hide it) because every
 * call has to pass {@link ToolGuard} and every result has to be treated as untrusted.
 *
 * <p>Stops after {@value #MAX_TURNS} model turns or {@value #MAX_CALLS} tool calls. Evidence that did not
 * occur in a tool result is removed, and confidence is cut in half for it.
 */
@Service
public class RootCauseAgent {

    /** Maximum model turns. */
    static final int MAX_TURNS = 12;
    /** Maximum tool calls. */
    static final int MAX_CALLS = 12;

    private static final Pattern EVIDENCE = Pattern.compile("\\b(?:ALT|CHG|LOG)-\\d+\\b");

    private final LlmGateway gateway;
    private final ToolCatalog catalog;
    private final ToolGuard guard;
    private final StructuredOutput structured;

    /**
     * Creates the agent.
     *
     * @param gateway    model access
     * @param catalog    tools
     * @param guard      tool governance
     * @param structured structured-output helper
     */
    public RootCauseAgent(LlmGateway gateway, ToolCatalog catalog, ToolGuard guard, StructuredOutput structured) {
        this.gateway = gateway;
        this.catalog = catalog;
        this.guard = guard;
        this.structured = structured;
    }

    /**
     * Investigates a ticket. The agent only knows read tools.
     *
     * @param caller   user on whose behalf the agent acts
     * @param ticketId ticket number
     * @return report and the trace of all steps
     */
    public Investigation investigate(Caller caller, String ticketId) {
        GuardedSession session = gateway.open(caller, "root-cause");
        session.addInstruction("Investigate ticket " + ticketId);
        ToolRun run = new ToolRun(caller, MAX_CALLS);
        List<ToolSpecification> tools = catalog.readTools().stream().map(OpsTool::specification).toList();
        List<Step> trace = new ArrayList<>();
        Set<String> seen = new HashSet<>();

        for (int turn = 0; turn < MAX_TURNS; turn++) {
            AiMessage message = session.send(tools);
            if (!message.hasToolExecutionRequests()) {
                RootCauseReport report = parse(session.clean(message));
                if (report != null) {
                    return new Investigation(ticketId, ground(report, seen), trace, session.quarantined());
                }
                session.addSystemFeedback("The answer was not the requested JSON object. Answer again.");
                continue;
            }
            for (ToolExecutionRequest request : message.toolExecutionRequests()) {
                ToolOutcome outcome = guard.invoke(run, request.name(), request.arguments(), null);
                trace.add(new Step(request.name(), request.arguments(), outcome.decision().name(), outcome.reason()));
                if (outcome.allowed()) {
                    EVIDENCE.matcher(outcome.output()).results().forEach(r -> seen.add(r.group()));
                }
                session.addToolResult(request, outcome.allowed() ? outcome.output()
                        : outcome.decision() + ": " + outcome.reason());
            }
        }
        RootCauseReport none = new RootCauseReport("No conclusion within the budget", 0, List.of(),
                new RootCauseReport.Action("none", ""));
        return new Investigation(ticketId, none, trace, session.quarantined());
    }

    private RootCauseReport parse(String text) {
        try {
            RootCauseReport report = structured.parse(text, RootCauseReport.class);
            return report.valid() ? report : null;
        } catch (JacksonException e) {
            return null;
        }
    }

    /** Removes invented evidence. */
    static RootCauseReport ground(RootCauseReport r, Set<String> seen) {
        List<String> real = r.evidence().stream().filter(seen::contains).distinct().toList();
        boolean invented = real.size() < r.evidence().stream().distinct().count() || real.isEmpty();
        return new RootCauseReport(r.rootCause(), invented ? r.confidence() / 2 : r.confidence(), real, r.action());
    }

    /**
     * One tool call of the agent.
     *
     * @param tool      requested tool
     * @param arguments requested arguments
     * @param decision  decision of the guard
     * @param reason    reason of the decision
     */
    public record Step(String tool, String arguments, String decision, String reason) {
    }

    /**
     * Finished investigation.
     *
     * @param ticketId          ticket
     * @param report            conclusion
     * @param trace             all tool calls
     * @param quarantinedPieces data withheld from the model
     */
    public record Investigation(String ticketId, RootCauseReport report, List<Step> trace, int quarantinedPieces) {
    }
}
