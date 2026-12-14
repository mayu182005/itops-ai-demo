package dev.itops.demo.api;

import dev.itops.demo.genai.knowledge.RunbookIndex;
import dev.itops.demo.identity.DemoUser;
import dev.itops.demo.rag.evaluation.RetrievalEvaluator;
import dev.itops.demo.rag.incidents.SimilarIncidentAdvisor;
import dev.itops.demo.rag.sync.KnowledgeSyncService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** REST API of the retrieval-augmented generation use cases. */
@RestController
@RequestMapping("/api/rag")
@Tag(name = "4. Retrieval-Augmented Generation")
public class RagController {

    private final SimilarIncidentAdvisor advisor;
    private final KnowledgeSyncService sync;
    private final RetrievalEvaluator evaluator;

    /**
     * Creates the controller.
     *
     * @param advisor   similar-incident advisor
     * @param sync      knowledge sync
     * @param evaluator retrieval evaluation
     */
    public RagController(SimilarIncidentAdvisor advisor, KnowledgeSyncService sync, RetrievalEvaluator evaluator) {
        this.advisor = advisor;
        this.sync = sync;
        this.evaluator = evaluator;
    }

    /**
     * Finds similar past incidents.
     *
     * @param user user
     * @param id   open ticket
     * @return matches and advice
     */
    @PostMapping("/incidents/{id}/similar")
    @Operation(summary = "RAG 1: similar past incidents and what fixed them")
    SimilarIncidentAdvisor.Advice similar(@AuthenticationPrincipal DemoUser user, @PathVariable String id) {
        return advisor.advise(user.caller(), id);
    }

    /**
     * Lists articles.
     *
     * @param user user
     * @return articles the user may read
     */
    @GetMapping("/articles")
    @Operation(summary = "RAG 2a: list knowledge articles with version and expiry")
    List<RunbookIndex.ArticleInfo> articles(@AuthenticationPrincipal DemoUser user) {
        return sync.list(user.caller());
    }

    /**
     * Adds or updates an article.
     *
     * @param user user
     * @param id   article id
     * @param body content
     * @return outcome
     */
    @PutMapping("/articles/{id}")
    @PreAuthorize("hasRole('OPERATOR')")
    @Operation(summary = "RAG 2b: add or update an article of your tenant (OPERATOR)")
    RunbookIndex.Ingestion upsert(@AuthenticationPrincipal DemoUser user, @PathVariable String id,
                                  @Valid @RequestBody ArticleRequest body) {
        return sync.upsert(user.caller(), id, body.title(), body.text(), body.expiresAt());
    }

    /**
     * Deletes an article.
     *
     * @param user user
     * @param id   article id
     * @return confirmation
     */
    @DeleteMapping("/articles/{id}")
    @PreAuthorize("hasRole('OPERATOR')")
    @Operation(summary = "RAG 2c: delete an article of your tenant (OPERATOR)")
    Map<String, String> delete(@AuthenticationPrincipal DemoUser user, @PathVariable String id) {
        sync.delete(user.caller(), id);
        return Map.of("id", id, "status", "DELETED");
    }

    /**
     * Measures retrieval.
     *
     * @param user user
     * @return scores per retrieval mode
     */
    @GetMapping("/evaluation")
    @Operation(summary = "RAG 3: measure vector, keyword and hybrid retrieval on the golden set")
    RetrievalEvaluator.Report evaluate(@AuthenticationPrincipal DemoUser user) {
        return evaluator.evaluate(user.caller());
    }

    /**
     * Article content.
     *
     * @param title     title
     * @param text      body
     * @param expiresAt optional expiry
     */
    public record ArticleRequest(@NotBlank @Size(max = 200) String title, @NotBlank @Size(max = 8000) String text,
                                 Instant expiresAt) {
    }
}
