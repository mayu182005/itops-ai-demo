package dev.itops.demo.rag.sync;

import dev.itops.demo.domain.Runbook;
import dev.itops.demo.genai.knowledge.RunbookIndex;
import dev.itops.demo.identity.Caller;
import dev.itops.demo.identity.Role;
import dev.itops.demo.security.toolguard.AuditTrail;
import java.time.Instant;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.regex.Pattern;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;

/**
 * <b>RAG use case 2: live knowledge sync.</b>
 *
 * <p>A knowledge base changes every day, and a RAG answer is only as current as its index. Operators
 * add, change, expire and delete articles of their own tenant, and the runbook assistant answers from
 * the new state at once:
 * <ul>
 *   <li>content hash per article: an unchanged article is not embedded again;</li>
 *   <li>a changed article gets a new version, and all old chunks are removed, so no stale chunk remains;</li>
 *   <li>an expired article is kept for the record but no longer retrieved;</li>
 *   <li>poisoned articles and articles with secrets are refused and the previous version stays;</li>
 *   <li>shared articles are read only, and the tenant always comes from the login;</li>
 *   <li>every change is written to the audit trail.</li>
 * </ul>
 */
@Service
public class KnowledgeSyncService {

    private static final Pattern ID = Pattern.compile("KB-\\d{1,6}");

    private final RunbookIndex index;
    private final AuditTrail audit;

    /**
     * Creates the service.
     *
     * @param index runbook index
     * @param audit audit trail
     */
    public KnowledgeSyncService(RunbookIndex index, AuditTrail audit) {
        this.index = index;
        this.audit = audit;
    }

    /**
     * Adds or updates an article of the caller's tenant.
     *
     * @param caller    operator
     * @param id        article id such as {@code KB-100}
     * @param title     title
     * @param text      body
     * @param expiresAt time after which the article is not retrieved, or null
     * @return what happened
     * @throws AccessDeniedException    when the caller is not an operator or the id belongs to a shared article
     * @throws IllegalArgumentException when the id is malformed
     */
    public RunbookIndex.Ingestion upsert(Caller caller, String id, String title, String text, Instant expiresAt) {
        requireOperator(caller);
        if (!ID.matcher(id).matches()) {
            throw new IllegalArgumentException("Article id must look like KB-123");
        }
        if (index.ownerVisibleTo(caller.tenantId(), id).filter(Runbook.SHARED::equals).isPresent()) {
            throw new AccessDeniedException("Shared articles are read only");
        }
        RunbookIndex.Ingestion result = index.upsert(new Runbook(id, caller.tenantId(), title, text), expiresAt);
        audit.record(caller.tenantId(), caller.userId(), "KB:UPSERT", result.status().name(),
                id + " v" + result.version() + (result.reason() == null ? "" : ": " + result.reason()));
        return result;
    }

    /**
     * Deletes an article of the caller's tenant.
     *
     * @param caller operator
     * @param id     article id
     * @throws NoSuchElementException when the tenant owns no such article
     */
    public void delete(Caller caller, String id) {
        requireOperator(caller);
        if (!index.remove(caller.tenantId(), id)) {
            throw new NoSuchElementException("article not found");
        }
        audit.record(caller.tenantId(), caller.userId(), "KB:DELETE", "OK", id);
    }

    /**
     * Lists the articles the caller may read.
     *
     * @param caller user
     * @return articles, including expired ones
     */
    public List<RunbookIndex.ArticleInfo> list(Caller caller) {
        return index.list(caller.tenantId());
    }

    private static void requireOperator(Caller caller) {
        if (!caller.has(Role.OPERATOR)) {
            throw new AccessDeniedException("Changing knowledge needs the OPERATOR role");
        }
    }
}
