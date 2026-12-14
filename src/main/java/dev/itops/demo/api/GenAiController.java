package dev.itops.demo.api;

import dev.itops.demo.genai.knowledge.KnowledgeAssistant;
import dev.itops.demo.genai.summary.IncidentSummaryService;
import dev.itops.demo.genai.workflow.WorkflowGenerator;
import dev.itops.demo.identity.DemoUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** REST API of the Generative AI use cases. */
@RestController
@RequestMapping("/api/genai")
@Tag(name = "1. Generative AI")
public class GenAiController {

    private final IncidentSummaryService summaries;
    private final KnowledgeAssistant assistant;
    private final WorkflowGenerator workflows;

    /**
     * Creates the controller.
     *
     * @param summaries incident summary
     * @param assistant runbook assistant
     * @param workflows workflow generation
     */
    public GenAiController(IncidentSummaryService summaries, KnowledgeAssistant assistant, WorkflowGenerator workflows) {
        this.summaries = summaries;
        this.assistant = assistant;
        this.workflows = workflows;
    }

    /**
     * Summarises a ticket.
     *
     * @param user user
     * @param id   ticket number
     * @return summary
     */
    @PostMapping("/incidents/{id}/summary")
    @Operation(summary = "GenAI 1: summarise and triage a ticket")
    IncidentSummaryService.Response summary(@AuthenticationPrincipal DemoUser user, @PathVariable String id) {
        return summaries.summarise(user.caller(), id);
    }

    /**
     * Answers a question.
     *
     * @param user user
     * @param body question
     * @return grounded answer
     */
    @PostMapping("/knowledge/ask")
    @Operation(summary = "GenAI 2: ask the runbooks (RAG)")
    KnowledgeAssistant.Answer ask(@AuthenticationPrincipal DemoUser user, @Valid @RequestBody TextRequest body) {
        return assistant.ask(user.caller(), body.text());
    }

    /**
     * Drafts a workflow.
     *
     * @param user user
     * @param body description
     * @return draft
     */
    @PostMapping("/workflows/generate")
    @Operation(summary = "GenAI 3: generate a workflow from plain language")
    WorkflowGenerator.Draft generate(@AuthenticationPrincipal DemoUser user, @Valid @RequestBody TextRequest body) {
        return workflows.generate(user.caller(), body.text());
    }

    /**
     * Free text.
     *
     * @param text content
     */
    public record TextRequest(@NotBlank @Size(max = 4000) String text) {
    }
}
