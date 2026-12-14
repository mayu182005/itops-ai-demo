package dev.itops.demo.llm;

import dev.itops.demo.identity.Caller;
import dev.itops.demo.security.dlp.SensitiveDataFilter;
import dev.itops.demo.security.injection.PromptInjectionGuard;
import dev.itops.demo.security.toolguard.AuditTrail;
import dev.langchain4j.model.chat.ChatModel;
import io.micrometer.core.instrument.MeterRegistry;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

/**
 * The only door to the model. No use case holds a {@link ChatModel} itself; each one opens a
 * {@link GuardedSession}, which applies all AI security controls.
 */
@Component
public class LlmGateway {

    private final ChatModel model;
    private final PromptInjectionGuard guard;
    private final SensitiveDataFilter filter;
    private final AuditTrail audit;
    private final MeterRegistry meters;
    private final JsonMapper json;

    /**
     * Creates the gateway.
     *
     * @param model  chat model
     * @param guard  injection detection
     * @param filter data-loss prevention
     * @param audit  audit trail
     * @param meters metrics registry
     * @param json   JSON mapper
     */
    public LlmGateway(ChatModel model, PromptInjectionGuard guard, SensitiveDataFilter filter, AuditTrail audit,
                      MeterRegistry meters, JsonMapper json) {
        this.model = model;
        this.guard = guard;
        this.filter = filter;
        this.audit = audit;
        this.meters = meters;
        this.json = json;
    }

    /**
     * Opens a conversation.
     *
     * @param caller human on whose behalf the model is used
     * @param task   prompt file name without extension, also used as metric tag
     * @return guarded conversation
     */
    public GuardedSession open(Caller caller, String task) {
        return new GuardedSession(caller, task, prompt(task), model, guard, filter, audit, meters, json);
    }

    private static String prompt(String task) {
        try {
            return new ClassPathResource("prompts/" + task + ".txt").getContentAsString(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("Missing prompt " + task, e);
        }
    }
}
