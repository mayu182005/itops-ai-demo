package dev.itops.demo.rag.incidents;

import static dev.langchain4j.store.embedding.filter.MetadataFilterBuilder.metadataKey;

import dev.itops.demo.domain.PastIncident;
import dev.langchain4j.data.document.Metadata;
import dev.langchain4j.data.segment.TextSegment;
import dev.langchain4j.model.embedding.EmbeddingModel;
import dev.langchain4j.store.embedding.EmbeddingSearchRequest;
import dev.langchain4j.store.embedding.inmemory.InMemoryEmbeddingStore;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * Vector index over the symptoms of past incidents. Only the symptom is embedded: a new incident is
 * known by its symptoms, while the resolution is what we want to find. Every search is tenant-scoped.
 */
@Component
public class IncidentHistoryIndex {

    private final EmbeddingModel embeddings;
    private final InMemoryEmbeddingStore<TextSegment> vectors = new InMemoryEmbeddingStore<>();
    private final Map<String, PastIncident> byId;

    /**
     * Loads and embeds the incident history.
     *
     * @param embeddings embedding model
     * @param json       JSON mapper
     * @throws java.io.IOException when the history cannot be read
     */
    public IncidentHistoryIndex(EmbeddingModel embeddings, JsonMapper json) throws java.io.IOException {
        this.embeddings = embeddings;
        List<PastIncident> history;
        try (var in = new ClassPathResource("incidents/history.json").getInputStream()) {
            history = json.readValue(in, new TypeReference<List<PastIncident>>() { });
        }
        byId = history.stream().collect(Collectors.toUnmodifiableMap(p -> p.tenantId() + "/" + p.id(), Function.identity()));
        List<TextSegment> segments = history.stream().map(p -> TextSegment.from(p.ciName() + ": " + p.symptom(),
                Metadata.from(Map.of("id", p.id(), "tenant", p.tenantId())))).toList();
        vectors.addAll(embeddings.embedAll(segments).content(), segments);
    }

    /**
     * Finds past incidents of a tenant with similar symptoms.
     *
     * @param tenant       tenant id
     * @param description  symptoms of the open incident
     * @param minRelevance minimum relevance ((cosine + 1) / 2)
     * @param limit        maximum number of candidates
     * @return candidates, most similar first
     */
    public List<Candidate> similar(String tenant, String description, double minRelevance, int limit) {
        return vectors.search(EmbeddingSearchRequest.builder().queryEmbedding(embeddings.embed(description).content())
                        .filter(metadataKey("tenant").isEqualTo(tenant)).minScore(minRelevance).maxResults(limit).build())
                .matches().stream()
                .map(m -> new Candidate(byId.get(tenant + "/" + m.embedded().metadata().getString("id")), m.score()))
                .toList();
    }

    /**
     * Reads one past incident.
     *
     * @param tenant tenant id
     * @param id     review id
     * @return the review, if the tenant owns it
     */
    public Optional<PastIncident> get(String tenant, String id) {
        return Optional.ofNullable(byId.get(tenant + "/" + id));
    }

    /**
     * Retrieved past incident.
     *
     * @param incident  the review
     * @param relevance vector relevance of its symptom
     */
    public record Candidate(PastIncident incident, double relevance) {
    }
}
