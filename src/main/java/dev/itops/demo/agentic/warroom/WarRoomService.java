package dev.itops.demo.agentic.warroom;

import dev.itops.demo.domain.Alert;
import dev.itops.demo.domain.ChangeRecord;
import dev.itops.demo.domain.ConfigItem;
import dev.itops.demo.domain.OperationsStore;
import dev.itops.demo.identity.Caller;
import dev.itops.demo.llm.GuardedSession;
import dev.itops.demo.llm.LlmGateway;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

/**
 * <b>Agentic AI use case 3: multi-agent war room.</b>
 *
 * <p>A supervisor correlates alerts, sends the largest group to three specialists that work in parallel
 * (impact, cause, communication), and a critic checks their answers. Each specialist has its own role
 * prompt and its own guarded session, so one compromised conversation cannot influence another.
 *
 * <p>The supervisor is code: the order of work is fixed, so a planning model would add cost and no value.
 * The critic is code as well: it rejects answers without citations or with citations that were not in
 * the input. A specialist that fails or is too slow is reported as such and does not stop the others.
 */
@Service
public class WarRoomService {

    private static final Logger LOG = LoggerFactory.getLogger(WarRoomService.class);
    private static final List<String> SPECIALISTS = List.of("warroom-impact", "warroom-cause", "warroom-comms");
    private static final Pattern CITATION = Pattern.compile("\\b(?:ALT|CHG)-\\d+\\b");
    private static final long TIMEOUT_SECONDS = 120;

    private final OperationsStore store;
    private final AlertCorrelator correlator;
    private final LlmGateway gateway;
    private final JsonMapper json;

    /**
     * Creates the service.
     *
     * @param store      operations back end
     * @param correlator alert grouping
     * @param gateway    model access
     * @param json       JSON mapper
     */
    public WarRoomService(OperationsStore store, AlertCorrelator correlator, LlmGateway gateway, JsonMapper json) {
        this.store = store;
        this.correlator = correlator;
        this.gateway = gateway;
        this.json = json;
    }

    /**
     * Opens a war room for the largest group of current alerts.
     *
     * @param caller user
     * @return consolidated briefing
     */
    public Briefing open(Caller caller) {
        List<List<Alert>> groups = correlator.correlate(store.alerts(caller.tenantId()), store.items(caller.tenantId()));
        if (groups.isEmpty()) {
            throw new NoSuchElementException("there are no alerts");
        }
        List<Alert> main = groups.getFirst();
        Set<String> names = main.stream().map(Alert::ciName).collect(Collectors.toSet());
        List<ConfigItem> items = store.items(caller.tenantId()).stream().filter(i -> names.contains(i.name())).toList();
        List<ChangeRecord> changes = names.stream().sorted().flatMap(n -> store.changes(caller.tenantId(), n).stream())
                .filter(c -> c.at().isAfter(main.getFirst().at().minusSeconds(3600))).toList();
        String facts = json.writeValueAsString(Map.of("alerts", main, "topology", items, "changes", changes));
        Set<String> known = Stream.concat(main.stream().map(Alert::id), changes.stream().map(ChangeRecord::id)).collect(Collectors.toSet());

        Map<String, Finding> findings = new LinkedHashMap<>();
        // Not try-with-resources: close() would wait for a specialist that is already past its timeout.
        ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor();
        try {
            Map<String, Future<String>> running = new LinkedHashMap<>();
            for (String role : SPECIALISTS) {
                running.put(role, pool.submit(() -> consult(caller, role, facts)));
            }
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS);
            running.forEach((role, f) -> findings.put(role, review(role, f, deadline, known)));
        } finally {
            pool.shutdownNow();
        }
        List<List<String>> others = new ArrayList<>();
        groups.stream().skip(1).forEach(g -> others.add(g.stream().map(Alert::id).toList()));
        return new Briefing(main.stream().map(Alert::id).toList(), others, findings);
    }

    private String consult(Caller caller, String role, String facts) {
        GuardedSession session = gateway.open(caller, role);
        session.addUntrusted("facts", facts);
        return session.ask();
    }

    private static Finding review(String role, Future<String> future, long deadline, Set<String> known) {
        try {
            String text = future.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            return critique(text, known);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Finding(false, "", List.of(), "interrupted");
        } catch (ExecutionException e) {
            LOG.warn("Specialist {} failed", role, e.getCause());
            return new Finding(false, "", List.of(), "specialist failed");
        } catch (TimeoutException e) {
            future.cancel(true);
            return new Finding(false, "", List.of(), "specialist timed out");
        }
    }

    /** The critic. */
    static Finding critique(String text, Set<String> known) {
        List<String> cited = CITATION.matcher(text).results().map(r -> r.group()).distinct().toList();
        if (cited.isEmpty()) {
            return new Finding(false, text, cited, "no evidence cited");
        }
        List<String> invented = cited.stream().filter(c -> !known.contains(c)).toList();
        return invented.isEmpty() ? new Finding(true, text, cited, "ok")
                : new Finding(false, text, cited, "cites unknown evidence " + invented);
    }

    /**
     * Reviewed answer of one specialist.
     *
     * @param accepted  verdict of the critic
     * @param text      answer
     * @param citations cited ids
     * @param review    reason of the verdict
     */
    public record Finding(boolean accepted, String text, List<String> citations, String review) {
    }

    /**
     * War-room result.
     *
     * @param incidentAlerts alerts of the main incident
     * @param otherGroups    remaining groups (unrelated)
     * @param findings       answer per specialist
     */
    public record Briefing(List<String> incidentAlerts, List<List<String>> otherGroups, Map<String, Finding> findings) {
    }
}
