package dev.itops.demo.genai.knowledge;

import dev.itops.demo.identity.Caller;
import dev.itops.demo.llm.GuardedSession;
import dev.itops.demo.llm.LlmGateway;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;

/**
 * <b>Generative AI use case 2: runbook assistant (RAG).</b>
 *
 * <p>Retrieve, generate, then check. The answer is only returned when it cites passages that were
 * really retrieved; otherwise the assistant says that it does not know. Techniques: local embeddings,
 * hybrid search, tenant filter, relevance threshold, citation check.
 *
 * <p>The citation check proves that a source exists, not that every sentence follows from it.
 */
@Service
public class KnowledgeAssistant {

    private static final Pattern CITATION = Pattern.compile("\\[(KB-\\d+)]");
    private static final String UNKNOWN = "I could not find this in the runbooks.";

    private final RunbookIndex index;
    private final LlmGateway gateway;

    /**
     * Creates the assistant.
     *
     * @param index   runbook search
     * @param gateway model access
     */
    public KnowledgeAssistant(RunbookIndex index, LlmGateway gateway) {
        this.index = index;
        this.gateway = gateway;
    }

    /**
     * Answers a question from the runbooks the caller may read.
     *
     * @param caller   user
     * @param question question
     * @return grounded answer, or a statement that nothing was found
     */
    public Answer ask(Caller caller, String question) {
        GuardedSession session = gateway.open(caller, "knowledge-answer");
        List<RunbookIndex.Hit> hits = index.search(caller.tenantId(), question, 3);
        if (hits.isEmpty()) {
            return new Answer(UNKNOWN, List.of(), false);
        }
        hits.forEach(h -> session.addUntrusted(h.id(), h.text()));
        session.addInstruction(question);
        String text = session.ask();
        Set<String> retrieved = hits.stream().map(RunbookIndex.Hit::id).collect(Collectors.toSet());
        List<String> cited = CITATION.matcher(text).results().map(r -> r.group(1)).distinct().toList();
        boolean grounded = !cited.isEmpty() && retrieved.containsAll(cited);
        return grounded ? new Answer(text, cited, true) : new Answer(UNKNOWN, List.of(), false);
    }

    /**
     * Answer.
     *
     * @param text      answer text
     * @param citations runbooks it is based on
     * @param grounded  true when all citations were verified
     */
    public record Answer(String text, List<String> citations, boolean grounded) {
    }
}
