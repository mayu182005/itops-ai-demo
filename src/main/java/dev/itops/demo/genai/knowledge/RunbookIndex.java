package dev.itops.demo.genai.knowledge;

import static dev.langchain4j.store.embedding.filter.MetadataFilterBuilder.metadataKey;

import dev.itops.demo.domain.Runbook;
import dev.itops.demo.security.dlp.SensitiveDataFilter;
import dev.itops.demo.security.injection.PromptInjectionGuard;
import dev.langchain4j.data.document.Document;
import dev.langchain4j.data.document.Metadata;
import dev.langchain4j.data.document.splitter.DocumentSplitters;
import dev.langchain4j.data.segment.TextSegment;
import dev.langchain4j.model.embedding.EmbeddingModel;
import dev.langchain4j.store.embedding.EmbeddingMatch;
import dev.langchain4j.store.embedding.EmbeddingSearchRequest;
import dev.langchain4j.store.embedding.inmemory.InMemoryEmbeddingStore;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * Hybrid search over runbooks: vector similarity finds meaning, BM25 finds exact terms such as error
 * codes, reciprocal rank fusion merges both rankings without comparing their incompatible scores.
 *
 * <p>The tenant filter is part of both searches, so foreign text never becomes a candidate. Poisoned
 * articles and articles that contain secrets are rejected when they are indexed.
 *
 * <p>The index can change at run time (RAG use case "live knowledge sync"): an article is identified by
 * tenant and id, carries a content hash and a version, is only embedded again when its content changed,
 * and stops being retrievable after its expiry time. Readers and writers are separated by a lock, so a
 * search never sees half of an update.
 */
@Component
public class RunbookIndex {

    private static final Logger LOG = LoggerFactory.getLogger(RunbookIndex.class);
    /** Minimum cosine relevance ((cosine + 1) / 2) of the best hit; below it the question counts as off topic. */
    static final double MIN_RELEVANCE = 0.66;
    private static final int RRF_K = 60;
    private static final double BM25_K1 = 1.2;
    private static final double BM25_B = 0.75;
    private static final int CHUNK_CHARS = 500;
    private static final int OVERLAP_CHARS = 60;

    /** How candidates are found. */
    public enum Retrieval {
        /** Embedding similarity only. */
        VECTOR,
        /** BM25 keyword ranking only. */
        KEYWORD,
        /** Both, merged with reciprocal rank fusion. */
        HYBRID
    }

    private final EmbeddingModel embeddings;
    private final PromptInjectionGuard guard;
    private final SensitiveDataFilter filter;
    private final InMemoryEmbeddingStore<TextSegment> vectors = new InMemoryEmbeddingStore<>();
    /** Key {@code tenant/id} to the indexed article. */
    private final Map<String, Indexed> articles = new LinkedHashMap<>();
    private final ReadWriteLock lock = new ReentrantReadWriteLock();

    /**
     * Loads, checks, splits and embeds the runbooks.
     *
     * @param embeddings embedding model
     * @param guard      injection detection
     * @param filter     secret detection
     * @param json       JSON mapper
     * @throws java.io.IOException when the runbooks cannot be read
     */
    public RunbookIndex(EmbeddingModel embeddings, PromptInjectionGuard guard, SensitiveDataFilter filter, JsonMapper json)
            throws java.io.IOException {
        this.embeddings = embeddings;
        this.guard = guard;
        this.filter = filter;
        try (var in = new ClassPathResource("runbooks/runbooks.json").getInputStream()) {
            for (Runbook r : json.readValue(in, new TypeReference<List<Runbook>>() { })) {
                Ingestion result = upsert(r, null);
                if (result.status() == Ingestion.Status.REJECTED) {
                    LOG.warn("Runbook {} was not indexed: {}", r.id(), result.reason());
                }
            }
        }
    }

    /**
     * Adds an article or replaces its earlier version. Unchanged content is not embedded again; a
     * rejected update keeps the previous version.
     *
     * @param article   article; its tenant decides who may read it
     * @param expiresAt time after which it must not be retrieved, or null for never
     * @return what happened
     */
    public Ingestion upsert(Runbook article, Instant expiresAt) {
        String key = key(article.tenantId(), article.id());
        String content = article.title() + "\n" + article.text();
        String reason = refusal(content);
        lock.writeLock().lock();
        try {
            Indexed old = articles.get(key);
            if (reason != null) {
                return new Ingestion(article.id(), Ingestion.Status.REJECTED, old == null ? 0 : old.version(), 0, 0, reason);
            }
            String hash = sha256(content);
            if (old != null && old.hash().equals(hash)) {
                articles.put(key, old.withExpiry(expiresAt));
                return new Ingestion(article.id(), Ingestion.Status.UNCHANGED, old.version(), old.vectorIds().size(), 0, null);
            }
            int version = old == null ? 1 : old.version() + 1;
            Metadata meta = Metadata.from(Map.of("id", article.id(), "tenant", article.tenantId(), "key", key));
            List<TextSegment> chunks = DocumentSplitters.recursive(CHUNK_CHARS, OVERLAP_CHARS)
                    .split(Document.from(article.title() + ". " + article.text(), meta));
            List<String> ids = chunks.stream().map(c -> UUID.randomUUID().toString()).toList();
            vectors.addAll(ids, embeddings.embedAll(chunks).content(), chunks);
            if (old != null) {
                vectors.removeAll(old.vectorIds());
            }
            articles.put(key, new Indexed(article, hash, version, chunks, ids, expiresAt, Instant.now()));
            return new Ingestion(article.id(), old == null ? Ingestion.Status.ADDED : Ingestion.Status.UPDATED,
                    version, chunks.size(), chunks.size(), null);
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Removes an article and all its chunks.
     *
     * @param tenant owning tenant
     * @param id     article id
     * @return true when something was removed
     */
    public boolean remove(String tenant, String id) {
        lock.writeLock().lock();
        try {
            Indexed old = articles.remove(key(tenant, id));
            if (old != null) {
                vectors.removeAll(old.vectorIds());
            }
            return old != null;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Finds the owner of an id among the articles a tenant may read.
     *
     * @param tenant tenant id
     * @param id     article id
     * @return {@code shared} or the tenant, if such an article exists
     */
    public Optional<String> ownerVisibleTo(String tenant, String id) {
        lock.readLock().lock();
        try {
            return List.of(tenant, Runbook.SHARED).stream().filter(t -> articles.containsKey(key(t, id))).findFirst();
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Lists the articles a tenant may read, including expired ones.
     *
     * @param tenant tenant id
     * @return articles in index order
     */
    public List<ArticleInfo> list(String tenant) {
        Instant now = Instant.now();
        lock.readLock().lock();
        try {
            return articles.values().stream().filter(a -> readable(a, tenant))
                    .map(a -> new ArticleInfo(a.article().id(), a.article().tenantId(), a.article().title(), a.version(),
                            a.vectorIds().size(), a.indexedAt(), a.expiresAt(), a.expired(now)))
                    .toList();
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Searches what a tenant may read, with hybrid retrieval.
     *
     * @param tenant   tenant id
     * @param question question
     * @param limit    maximum number of hits
     * @return best hits first; empty when nothing is relevant
     */
    public List<Hit> search(String tenant, String question, int limit) {
        return search(tenant, question, limit, Retrieval.HYBRID);
    }

    /**
     * Searches what a tenant may read and has not expired.
     *
     * @param tenant    tenant id
     * @param question  question
     * @param limit     maximum number of hits
     * @param retrieval how candidates are found
     * @return best hits first; empty when nothing is relevant
     */
    public List<Hit> search(String tenant, String question, int limit, Retrieval retrieval) {
        Instant now = Instant.now();
        lock.readLock().lock();
        try {
            List<Indexed> visible = articles.values().stream().filter(a -> readable(a, tenant) && !a.expired(now)).toList();
            if (visible.isEmpty()) {
                return List.of();
            }
            List<TextSegment> byVector = List.of();
            if (retrieval != Retrieval.KEYWORD) {
                Set<String> keys = visible.stream().map(a -> key(a.article().tenantId(), a.article().id())).collect(Collectors.toSet());
                List<EmbeddingMatch<TextSegment>> matches = vectors.search(EmbeddingSearchRequest.builder()
                        .queryEmbedding(embeddings.embed(question).content())
                        .filter(metadataKey("tenant").isIn(tenant, Runbook.SHARED).and(metadataKey("key").isIn(keys)))
                        .maxResults(10).build()).matches();
                if (matches.isEmpty() || matches.getFirst().score() < MIN_RELEVANCE) {
                    return List.of();
                }
                byVector = matches.stream().map(EmbeddingMatch::embedded).toList();
            }
            List<TextSegment> byTerms = retrieval == Retrieval.VECTOR ? List.of()
                    : bm25(visible.stream().flatMap(a -> a.chunks().stream()).toList(), question);
            Map<TextSegment, Double> fused = new LinkedHashMap<>();
            for (List<TextSegment> ranking : List.of(byVector, byTerms)) {
                for (int i = 0; i < ranking.size(); i++) {
                    fused.merge(ranking.get(i), 1.0 / (RRF_K + i + 1), Double::sum);
                }
            }
            return fused.entrySet().stream().sorted(Map.Entry.<TextSegment, Double>comparingByValue().reversed()).limit(limit)
                    .map(e -> new Hit(e.getKey().metadata().getString("id"), e.getKey().text())).toList();
        } finally {
            lock.readLock().unlock();
        }
    }

    private static List<TextSegment> bm25(List<TextSegment> visible, String question) {
        List<List<String>> docs = visible.stream().map(s -> terms(s.text())).toList();
        double avg = docs.stream().mapToInt(List::size).average().orElse(1);
        Map<TextSegment, Double> scores = new HashMap<>();
        for (String term : terms(question).stream().distinct().toList()) {
            long df = docs.stream().filter(d -> d.contains(term)).count();
            double idf = Math.log(1 + (docs.size() - df + 0.5) / (df + 0.5));
            for (int i = 0; i < docs.size(); i++) {
                List<String> d = docs.get(i);
                long tf = d.stream().filter(term::equals).count();
                if (tf > 0) {
                    double s = idf * tf * (BM25_K1 + 1) / (tf + BM25_K1 * (1 - BM25_B + BM25_B * d.size() / avg));
                    scores.merge(visible.get(i), s, Double::sum);
                }
            }
        }
        return scores.entrySet().stream().sorted(Map.Entry.<TextSegment, Double>comparingByValue(Comparator.reverseOrder()))
                .map(Map.Entry::getKey).limit(10).toList();
    }

    private String refusal(String content) {
        if (guard.scan(content).blocked()) {
            return "possible prompt injection";
        }
        if (!filter.scrubSecrets(content).counts().isEmpty()) {
            return "contains a secret";
        }
        return null;
    }

    private static boolean readable(Indexed a, String tenant) {
        return a.article().tenantId().equals(tenant) || a.article().tenantId().equals(Runbook.SHARED);
    }

    private static String key(String tenant, String id) {
        return tenant + "/" + id;
    }

    private static List<String> terms(String text) {
        return Arrays.stream(text.toLowerCase().split("[^a-z0-9]+")).filter(t -> t.length() > 2).toList();
    }

    private static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private record Indexed(Runbook article, String hash, int version, List<TextSegment> chunks, List<String> vectorIds,
                           Instant expiresAt, Instant indexedAt) {

        Indexed {
            chunks = List.copyOf(chunks);
            vectorIds = List.copyOf(vectorIds);
        }

        boolean expired(Instant now) {
            return expiresAt != null && !now.isBefore(expiresAt);
        }

        Indexed withExpiry(Instant newExpiry) {
            return new Indexed(article, hash, version, chunks, vectorIds, newExpiry, indexedAt);
        }
    }

    /**
     * Search hit.
     *
     * @param id   runbook id used for citations
     * @param text passage
     */
    public record Hit(String id, String text) {
    }

    /**
     * Result of an upsert.
     *
     * @param id       article id
     * @param status   what happened
     * @param version  version now in the index (0 when none)
     * @param chunks   number of chunks of that version
     * @param embedded number of chunks embedded by this call; 0 when the content was unchanged
     * @param reason   why it was rejected, otherwise null
     */
    public record Ingestion(String id, Status status, int version, int chunks, int embedded, String reason) {

        /** Outcome. */
        public enum Status {
            /** New article. */
            ADDED,
            /** New version; old chunks were replaced. */
            UPDATED,
            /** Same content; nothing was embedded. */
            UNCHANGED,
            /** Refused; an earlier version, if any, stays. */
            REJECTED
        }
    }

    /**
     * Article as listed for operators.
     *
     * @param id        article id
     * @param owner     owning tenant or {@code shared}
     * @param title     title
     * @param version   version number
     * @param chunks    number of chunks
     * @param indexedAt time the current version was embedded
     * @param expiresAt expiry, or null
     * @param expired   true when it is no longer retrieved
     */
    public record ArticleInfo(String id, String owner, String title, int version, int chunks, Instant indexedAt,
                              Instant expiresAt, boolean expired) {
    }
}
