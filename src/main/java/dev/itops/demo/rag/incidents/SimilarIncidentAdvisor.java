package dev.itops.demo.rag.incidents;

import dev.itops.demo.domain.ConfigItem;
import dev.itops.demo.domain.OperationsStore;
import dev.itops.demo.domain.PastIncident;
import dev.itops.demo.domain.Ticket;
import dev.itops.demo.identity.Caller;
import dev.itops.demo.llm.GuardedSession;
import dev.itops.demo.llm.LlmGateway;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

/**
 * <b>RAG use case 1: similar-incident advisor.</b>
 *
 * <p>"Has this happened before, and what fixed it?" The open ticket is the query. Two rankings are
 * merged with reciprocal rank fusion: similarity of symptoms (embeddings) and shared attributes (same
 * configuration item, or a direct neighbour in the topology). Symptom similarity is a gate: a past
 * incident on the same item with unrelated symptoms is not a candidate.
 *
 * <p>The model then writes advice from the retrieved reviews only. Reviews are untrusted, so they pass
 * the same quarantine and redaction as every other input, and the advice is only returned when every
 * citation is one of the retrieved reviews.
 */
@Service
public class SimilarIncidentAdvisor {

    /** Minimum symptom relevance, tuned on the demo data: related reviews score 0.82 to 0.86, unrelated ones at most 0.71. */
    static final double MIN_RELEVANCE = 0.72;
    private static final int CANDIDATES = 8;
    private static final int TOP = 3;
    private static final int RRF_K = 60;
    private static final Pattern CITATION = Pattern.compile("\\[(PIR-\\d+)]");
    private static final String UNKNOWN = "No similar past incident explains this ticket.";

    private final OperationsStore store;
    private final IncidentHistoryIndex history;
    private final LlmGateway gateway;
    private final JsonMapper json;

    /**
     * Creates the advisor.
     *
     * @param store   tickets and topology
     * @param history past incident reviews
     * @param gateway model access
     * @param json    JSON mapper
     */
    public SimilarIncidentAdvisor(OperationsStore store, IncidentHistoryIndex history, LlmGateway gateway, JsonMapper json) {
        this.store = store;
        this.history = history;
        this.gateway = gateway;
        this.json = json;
    }

    /**
     * Retrieves similar past incidents and drafts advice from them.
     *
     * @param caller   user
     * @param ticketId open ticket
     * @return matches and grounded advice
     * @throws NoSuchElementException when the tenant has no such ticket
     */
    public Advice advise(Caller caller, String ticketId) {
        Ticket ticket = store.ticket(caller.tenantId(), ticketId).orElseThrow(() -> new NoSuchElementException("ticket not found"));
        List<Match> matches = retrieve(caller.tenantId(), ticket);
        if (matches.isEmpty()) {
            return new Advice(ticketId, matches, UNKNOWN, List.of(), false, 0);
        }
        GuardedSession session = gateway.open(caller, "similar-incidents");
        session.addUntrusted("open-ticket", json.writeValueAsString(Map.of(
                "ciName", ticket.ciName(), "subject", ticket.subject(), "comments", ticket.comments())));
        for (Match m : matches) {
            PastIncident p = history.get(caller.tenantId(), m.id()).orElseThrow();
            session.addUntrusted(p.id(), json.writeValueAsString(Map.of(
                    "ciName", p.ciName(), "symptom", p.symptom(), "resolution", p.resolution())));
        }
        session.addSystemFeedback("Advise the operator of the open ticket, using the past incidents above.");
        String text = session.ask();
        Set<String> retrieved = matches.stream().map(Match::id).collect(Collectors.toSet());
        List<String> cited = CITATION.matcher(text).results().map(r -> r.group(1)).distinct().toList();
        boolean grounded = !cited.isEmpty() && retrieved.containsAll(cited);
        return grounded ? new Advice(ticketId, matches, text, cited, true, session.quarantined())
                : new Advice(ticketId, matches, UNKNOWN, List.of(), false, session.quarantined());
    }

    private List<Match> retrieve(String tenant, Ticket ticket) {
        String description = ticket.subject() + ". " + String.join(". ", ticket.comments());
        List<IncidentHistoryIndex.Candidate> bySymptom = history.similar(tenant, description, MIN_RELEVANCE, CANDIDATES);
        Set<String> neighbours = neighbours(tenant, ticket.ciName());
        Map<String, List<String>> reasons = new HashMap<>();
        Map<String, Integer> attributeScore = new HashMap<>();
        for (IncidentHistoryIndex.Candidate c : bySymptom) {
            List<String> why = new ArrayList<>();
            why.add("similar symptoms (" + Math.round(c.relevance() * 100) / 100.0 + ")");
            int score = 0;
            if (c.incident().ciName().equals(ticket.ciName())) {
                why.add("same item " + ticket.ciName());
                score += 2;
            } else if (neighbours.contains(c.incident().ciName())) {
                why.add("neighbour in topology: " + c.incident().ciName());
                score += 1;
            }
            reasons.put(c.incident().id(), why);
            attributeScore.put(c.incident().id(), score);
        }
        List<String> byAttributes = bySymptom.stream().map(c -> c.incident().id())
                .sorted(Comparator.comparing((String id) -> attributeScore.get(id)).reversed()).toList();
        Map<String, Double> fused = new LinkedHashMap<>();
        for (List<String> ranking : List.of(bySymptom.stream().map(c -> c.incident().id()).toList(), byAttributes)) {
            for (int i = 0; i < ranking.size(); i++) {
                fused.merge(ranking.get(i), 1.0 / (RRF_K + i + 1), Double::sum);
            }
        }
        return fused.entrySet().stream().sorted(Map.Entry.<String, Double>comparingByValue().reversed()).limit(TOP)
                .map(e -> {
                    PastIncident p = history.get(tenant, e.getKey()).orElseThrow();
                    return new Match(p.id(), p.ciName(), p.category(), reasons.get(p.id()));
                }).toList();
    }

    /** Items the ticket's item depends on, and items that depend on it. */
    private Set<String> neighbours(String tenant, String ciName) {
        Set<String> result = new java.util.HashSet<>();
        for (ConfigItem item : store.items(tenant)) {
            if (item.name().equals(ciName)) {
                result.addAll(item.dependsOn());
            } else if (item.dependsOn().contains(ciName)) {
                result.add(item.name());
            }
        }
        return result;
    }

    /**
     * Retrieved past incident.
     *
     * @param id       review id
     * @param ciName   affected item
     * @param category category
     * @param why      reasons for the match
     */
    public record Match(String id, String ciName, String category, List<String> why) {
    }

    /**
     * Result.
     *
     * @param ticketId          open ticket
     * @param matches           retrieved reviews, best first
     * @param advice            grounded advice, or a statement that nothing helps
     * @param citations         reviews the advice is based on
     * @param grounded          true when all citations were verified
     * @param quarantinedPieces pieces withheld from the model as possible injections
     */
    public record Advice(String ticketId, List<Match> matches, String advice, List<String> citations, boolean grounded,
                         int quarantinedPieces) {
    }
}
