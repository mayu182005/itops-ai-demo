package dev.itops.demo.genai.workflow;

import dev.itops.demo.identity.Caller;
import dev.itops.demo.llm.GuardedSession;
import dev.itops.demo.llm.LlmGateway;
import dev.itops.demo.llm.StructuredOutput;
import java.util.List;
import org.springframework.stereotype.Service;

/**
 * <b>Generative AI use case 3: natural language to automation workflow.</b>
 *
 * <p>The model drafts, {@link WorkflowValidator} checks, and the errors go back to the model until the
 * draft is valid. The result is a draft for review; this service never executes it.
 */
@Service
public class WorkflowGenerator {

    private final LlmGateway gateway;
    private final StructuredOutput structured;
    private final WorkflowValidator validator;

    /**
     * Creates the generator.
     *
     * @param gateway    model access
     * @param structured structured-output helper
     * @param validator  safety and structure checks
     */
    public WorkflowGenerator(LlmGateway gateway, StructuredOutput structured, WorkflowValidator validator) {
        this.gateway = gateway;
        this.structured = structured;
        this.validator = validator;
    }

    /**
     * Generates a workflow draft.
     *
     * @param caller  user
     * @param request description in plain language
     * @return valid draft and the corrections that were needed
     */
    public Draft generate(Caller caller, String request) {
        GuardedSession session = gateway.open(caller, "workflow-generation");
        session.addInstruction(request);
        var result = structured.ask(session, Workflow.class, validator::validate);
        return new Draft(result.value(), result.corrections());
    }

    /**
     * Draft for human review.
     *
     * @param workflow    valid workflow
     * @param corrections problems that were found and fixed in earlier attempts
     */
    public record Draft(Workflow workflow, List<List<String>> corrections) {
    }
}
