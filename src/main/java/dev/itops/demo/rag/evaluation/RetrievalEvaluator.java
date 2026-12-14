package dev.itops.demo.rag.evaluation;

import dev.itops.demo.genai.knowledge.RunbookIndex;
import dev.itops.demo.genai.knowledge.RunbookIndex.Retrieval;
import dev.itops.demo.identity.Caller;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * <b>RAG use case 3: retrieval evaluation.</b>
 *
 * <p>Most bad RAG answers are retrieval failures, and retrieval can be measured without a model, for
 * free and deterministically. A golden set of questions with the articles that answer them is run
 * through vector search, BM25 and the hybrid of both:
 * <ul>
 *   <li><b>hit rate@3</b>: share of answerable questions with an expected article in the top 3;</li>
 *   <li><b>MRR</b>: mean of 1 / rank of the first expected article (0 when missing);</li>
 *   <li><b>abstention</b>: share of unanswerable questions (off topic or another tenant's article) for
 *       which nothing was retrieved, because whatever is retrieved will be used by the model.</li>
 * </ul>
 * Only the questions of the caller's tenant are run. The index can change at run time, so the numbers
 * show the effect of every knowledge sync.
 */
@Service
public class RetrievalEvaluator {

    private static final int K = 3;

    private final RunbookIndex index;
    private final List<Case> golden;

    /**
     * Loads the golden set.
     *
     * @param index runbook index
     * @param json  JSON mapper
     * @throws java.io.IOException when the golden set cannot be read
     */
    public RetrievalEvaluator(RunbookIndex index, JsonMapper json) throws java.io.IOException {
        this.index = index;
        try (var in = new ClassPathResource("rag/golden-set.json").getInputStream()) {
            this.golden = json.readValue(in, new TypeReference<List<Case>>() { });
        }
    }

    /**
     * Runs the golden set of the caller's tenant in every retrieval mode.
     *
     * @param caller user
     * @return scores per mode
     */
    public Report evaluate(Caller caller) {
        List<Case> cases = golden.stream().filter(c -> c.tenant().equals(caller.tenantId())).toList();
        Map<Retrieval, Scores> byMode = new LinkedHashMap<>();
        for (Retrieval mode : Retrieval.values()) {
            byMode.put(mode, score(cases, mode));
        }
        long answerable = cases.stream().filter(c -> !c.expected().isEmpty()).count();
        return new Report(cases.size(), (int) answerable, K, byMode);
    }

    private Scores score(List<Case> cases, Retrieval mode) {
        int answerable = 0;
        int hits = 0;
        double reciprocalRanks = 0;
        int unanswerable = 0;
        int abstained = 0;
        List<Miss> misses = new ArrayList<>();
        for (Case c : cases) {
            List<String> got = index.search(c.tenant(), c.question(), K, mode).stream()
                    .map(RunbookIndex.Hit::id).distinct().toList();
            if (c.expected().isEmpty()) {
                unanswerable++;
                if (got.isEmpty()) {
                    abstained++;
                } else {
                    misses.add(new Miss(c.kind(), c.question(), c.expected(), got));
                }
                continue;
            }
            answerable++;
            int rank = rankOfFirstExpected(got, c.expected());
            if (rank > 0) {
                hits++;
                reciprocalRanks += 1.0 / rank;
            } else {
                misses.add(new Miss(c.kind(), c.question(), c.expected(), got));
            }
        }
        return new Scores(ratio(hits, answerable), round(answerable == 0 ? 0 : reciprocalRanks / answerable),
                ratio(abstained, unanswerable), misses);
    }

    private static int rankOfFirstExpected(List<String> got, List<String> expected) {
        for (int i = 0; i < got.size(); i++) {
            if (expected.contains(got.get(i))) {
                return i + 1;
            }
        }
        return 0;
    }

    private static double ratio(int part, int whole) {
        return whole == 0 ? 0 : round((double) part / whole);
    }

    private static double round(double value) {
        return Math.round(value * 1000) / 1000.0;
    }

    /**
     * Golden question.
     *
     * @param tenant   tenant that asks
     * @param kind     paraphrase, exact-term, tenant, isolation or off-topic
     * @param question question
     * @param expected articles that answer it; empty when nothing should be retrieved
     */
    public record Case(String tenant, String kind, String question, List<String> expected) {
    }

    /**
     * Question that was not handled well.
     *
     * @param kind      kind of question
     * @param question  question
     * @param expected  expected articles
     * @param retrieved what was retrieved
     */
    public record Miss(String kind, String question, List<String> expected, List<String> retrieved) {
    }

    /**
     * Scores of one retrieval mode.
     *
     * @param hitRateAtK share of answerable questions with an expected article in the top k
     * @param mrr        mean reciprocal rank
     * @param abstention share of unanswerable questions with nothing retrieved
     * @param misses     questions that failed
     */
    public record Scores(double hitRateAtK, double mrr, double abstention, List<Miss> misses) {
    }

    /**
     * Report.
     *
     * @param questions  questions run
     * @param answerable questions with an expected article
     * @param k          cut-off
     * @param byMode     scores per retrieval mode
     */
    public record Report(int questions, int answerable, int k, Map<Retrieval, Scores> byMode) {
    }
}
