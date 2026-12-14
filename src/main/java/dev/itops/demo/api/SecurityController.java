package dev.itops.demo.api;

import dev.itops.demo.identity.DemoUser;
import dev.itops.demo.security.dlp.RedactionVault;
import dev.itops.demo.security.dlp.SensitiveDataFilter;
import dev.itops.demo.security.injection.InjectionEvaluator;
import dev.itops.demo.security.injection.InjectionVerdict;
import dev.itops.demo.security.injection.PromptInjectionGuard;
import dev.itops.demo.security.toolguard.AuditTrail;
import dev.itops.demo.security.toolguard.ToolGuard;
import dev.itops.demo.security.toolguard.ToolOutcome;
import dev.itops.demo.security.toolguard.ToolRun;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** REST API of the AI Security use cases. The same controls also protect all other use cases. */
@RestController
@RequestMapping("/api/security")
@Tag(name = "3. AI Security")
public class SecurityController {

    private final PromptInjectionGuard injection;
    private final InjectionEvaluator evaluator;
    private final SensitiveDataFilter filter;
    private final ToolGuard tools;
    private final AuditTrail audit;

    /**
     * Creates the controller.
     *
     * @param injection injection detection
     * @param evaluator detection quality
     * @param filter    data-loss prevention
     * @param tools     tool governance
     * @param audit     audit trail
     */
    public SecurityController(PromptInjectionGuard injection, InjectionEvaluator evaluator, SensitiveDataFilter filter,
                              ToolGuard tools, AuditTrail audit) {
        this.injection = injection;
        this.evaluator = evaluator;
        this.filter = filter;
        this.tools = tools;
        this.audit = audit;
    }

    /**
     * Scans a text.
     *
     * @param body text
     * @return verdict
     */
    @PostMapping("/injection/scan")
    @Operation(summary = "Security 1a: scan a text for prompt injection")
    InjectionVerdict scan(@Valid @RequestBody GenAiController.TextRequest body) {
        return injection.scan(body.text());
    }

    /**
     * Measures the detection.
     *
     * @return precision and recall
     */
    @GetMapping("/injection/evaluation")
    @Operation(summary = "Security 1b: measure detection on a labelled corpus")
    InjectionEvaluator.Report evaluate() {
        return evaluator.evaluate();
    }

    /**
     * Shows what a model provider would see.
     *
     * @param body text
     * @return redacted text
     */
    @PostMapping("/redaction/preview")
    @Operation(summary = "Security 2: redact secrets and personal data")
    SensitiveDataFilter.Result redact(@Valid @RequestBody GenAiController.TextRequest body) {
        return filter.redact(body.text(), new RedactionVault());
    }

    /**
     * Pretends to be a model that requests a tool. No approval can be passed here, so writes never run.
     *
     * @param user user
     * @param body requested call
     * @return decision of the guard
     */
    @PostMapping("/tools/attempt")
    @Operation(summary = "Security 3a: try a tool call as if a model had requested it")
    ToolOutcome attempt(@AuthenticationPrincipal DemoUser user, @Valid @RequestBody ToolAttempt body) {
        return tools.invoke(new ToolRun(user.caller(), 1), body.tool(), body.argumentsJson(), null);
    }

    /**
     * Shows the audit trail of the own tenant.
     *
     * @param user user
     * @return entries
     */
    @GetMapping("/audit")
    @Operation(summary = "Security 3b: audit trail of the own tenant")
    List<AuditTrail.Entry> audit(@AuthenticationPrincipal DemoUser user) {
        return audit.entries(user.caller().tenantId());
    }

    /**
     * Verifies the audit trail.
     *
     * @return result
     */
    @GetMapping("/audit/verify")
    @Operation(summary = "Security 3c: verify that the audit trail was not altered")
    Map<String, Boolean> verify() {
        return Map.of("intact", audit.verify());
    }

    /**
     * Requested tool call.
     *
     * @param tool          tool name
     * @param argumentsJson arguments as JSON text
     */
    public record ToolAttempt(@NotBlank @Size(max = 100) String tool, @NotNull @Size(max = 4000) String argumentsJson) {
    }
}
