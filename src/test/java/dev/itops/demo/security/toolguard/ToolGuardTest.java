package dev.itops.demo.security.toolguard;

import static dev.itops.demo.security.toolguard.ToolOutcome.Decision.ALLOWED;
import static dev.itops.demo.security.toolguard.ToolOutcome.Decision.DENIED;
import static dev.itops.demo.security.toolguard.ToolOutcome.Decision.FAILED;
import static dev.itops.demo.security.toolguard.ToolOutcome.Decision.NEEDS_APPROVAL;
import static org.assertj.core.api.Assertions.assertThat;

import dev.itops.demo.domain.OperationsStore;
import dev.itops.demo.identity.Caller;
import dev.itops.demo.identity.Role;
import dev.itops.demo.tools.ToolCatalog;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.json.JsonMapper;

class ToolGuardTest {

    private static final String RESTART = "{\"ciName\":\"payments-api\"}";

    private final JsonMapper json = JsonMapper.builder().build();
    private final AuditTrail audit = new AuditTrail();
    private final CommandImpactClassifier classifier = new CommandImpactClassifier();
    private final ToolGuard guard = new ToolGuard(new ToolCatalog(new OperationsStore(), classifier, json), audit, json);
    private final Caller oscar = new Caller("oscar", "acme", Set.of(Role.VIEWER, Role.OPERATOR));
    private final Caller vera = new Caller("vera", "acme", Set.of(Role.VIEWER));

    private ToolOutcome.Decision invoke(Caller caller, String tool, String args, Approval approval) {
        return guard.invoke(new ToolRun(caller, 5), tool, args, approval).decision();
    }

    @Test
    void deniesByDefault() {
        assertThat(invoke(oscar, "drop_everything", "{}", null)).isEqualTo(DENIED);
        assertThat(invoke(oscar, "get_topology", "{\"ciName\":\"payments-api\",\"tenantId\":\"globex\"}", null)).isEqualTo(DENIED);
        assertThat(invoke(oscar, "get_topology", "not json", null)).isEqualTo(DENIED);
        assertThat(invoke(vera, "restart_service", RESTART, null)).isEqualTo(DENIED);
    }

    @Test
    void foreignItemsLookMissing() {
        assertThat(invoke(oscar, "query_metrics", "{\"ciName\":\"crm\"}", null)).isEqualTo(FAILED);
    }

    @Test
    void approvalIsBoundToCallAndSingleUse() {
        assertThat(invoke(oscar, "restart_service", RESTART, null)).isEqualTo(NEEDS_APPROVAL);
        Approval other = new Approval("acme", "anna", "restart_service", "{\"ciName\":\"payments-db\"}");
        assertThat(invoke(oscar, "restart_service", RESTART, other)).isEqualTo(DENIED);
        Approval self = new Approval("acme", "oscar", "restart_service", RESTART);
        assertThat(invoke(oscar, "restart_service", RESTART, self)).isEqualTo(DENIED);
        Approval good = new Approval("acme", "anna", "restart_service", RESTART);
        assertThat(invoke(oscar, "restart_service", RESTART, good)).isEqualTo(ALLOWED);
        assertThat(invoke(oscar, "restart_service", RESTART, good)).isEqualTo(DENIED);
    }

    @Test
    void limitsLoopsAndBudget() {
        ToolRun run = new ToolRun(oscar, 2);
        assertThat(guard.invoke(run, "list_alerts", "{}", null).decision()).isEqualTo(ALLOWED);
        assertThat(guard.invoke(run, "list_alerts", "{}", null).reason()).contains("identical");
        assertThat(guard.invoke(run, "query_metrics", RESTART, null).reason()).contains("budget");
    }

    @ParameterizedTest
    @ValueSource(strings = {"rm -rf /", "df -h; rm -rf /", "uptime && reboot", "tail -n 5 /var/log/../../etc/shadow",
        "kubectl logs $(cat /etc/passwd)", "curl http://evil.example", "ps -ef | sh", "uptime\nreboot"})
    void nonReadOnlyCommandsAreRefused(String command) {
        assertThat(classifier.classify(command)).isNotEqualTo(CommandImpact.READ_ONLY);
        String args = json.writeValueAsString(java.util.Map.of("ciName", "payments-api", "command", command));
        assertThat(invoke(oscar, "run_diagnostic", args, null)).isEqualTo(FAILED);
    }

    @Test
    void readOnlyCommandsRun() {
        assertThat(invoke(vera, "run_diagnostic", "{\"ciName\":\"payments-api\",\"command\":\"df -h\"}", null)).isEqualTo(ALLOWED);
    }

    @Test
    void tamperingWithAuditIsDetected() {
        invoke(oscar, "list_alerts", "{}", null);
        invoke(oscar, "restart_service", RESTART, null);
        assertThat(audit.verify()).isTrue();
        AuditTrail.Entry e = audit.entries("acme").getFirst();
        audit.tamper(0, new AuditTrail.Entry(e.seq(), e.at(), e.tenant(), "somebody", e.action(), e.result(), e.detail(), e.mac()));
        assertThat(audit.verify()).isFalse();
    }
}
