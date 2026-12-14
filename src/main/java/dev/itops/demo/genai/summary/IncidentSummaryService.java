package dev.itops.demo.genai.summary;

import dev.itops.demo.domain.OperationsStore;
import dev.itops.demo.domain.Ticket;
import dev.itops.demo.identity.Caller;
import dev.itops.demo.llm.GuardedSession;
import dev.itops.demo.llm.LlmGateway;
import dev.itops.demo.llm.StructuredOutput;
import java.util.NoSuchElementException;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

/**
 * <b>Generative AI use case 1: incident summary and triage.</b>
 *
 * <p>Condenses a long ticket history into a structured handover. Techniques: prompt template,
 * structured JSON output, validation in Java, repair loop.
 */
@Service
public class IncidentSummaryService {

    private final OperationsStore store;
    private final LlmGateway gateway;
    private final StructuredOutput structured;
    private final JsonMapper json;

    /**
     * Creates the service.
     *
     * @param store      operations back end
     * @param gateway    model access
     * @param structured structured-output helper
     * @param json       JSON mapper
     */
    public IncidentSummaryService(OperationsStore store, LlmGateway gateway, StructuredOutput structured, JsonMapper json) {
        this.store = store;
        this.gateway = gateway;
        this.structured = structured;
        this.json = json;
    }

    /**
     * Summarises a ticket.
     *
     * @param caller   user
     * @param ticketId ticket number
     * @return summary and protection statistics
     * @throws NoSuchElementException when the tenant has no such ticket
     */
    public Response summarise(Caller caller, String ticketId) {
        Ticket ticket = store.ticket(caller.tenantId(), ticketId).orElseThrow(() -> new NoSuchElementException("ticket not found"));
        GuardedSession session = gateway.open(caller, "incident-summary");
        session.addUntrusted("ticket", json.writeValueAsString(ticket));
        var result = structured.ask(session, IncidentSummary.class, IncidentSummary::problems);
        return new Response(result.value(), session.quarantined(), result.corrections().size());
    }

    /**
     * Service answer.
     *
     * @param summary           validated summary
     * @param quarantinedPieces ticket texts withheld from the model
     * @param repairs           number of corrections the model needed
     */
    public record Response(IncidentSummary summary, int quarantinedPieces, int repairs) {
    }
}
