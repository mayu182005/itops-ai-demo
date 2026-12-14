package dev.itops.demo.genai.workflow;

import static org.assertj.core.api.Assertions.assertThat;

import dev.itops.demo.genai.workflow.Workflow.Step;
import dev.itops.demo.security.toolguard.CommandImpactClassifier;
import java.util.List;
import org.junit.jupiter.api.Test;

class WorkflowValidatorTest {

    private final WorkflowValidator validator = new WorkflowValidator(new CommandImpactClassifier());

    private List<String> check(Step... steps) {
        return validator.validate(new Workflow("w", List.of(steps)));
    }

    @Test
    void approvalMustCoverEveryPath() {
        // Declining the approval must not lead to the change.
        assertThat(check(new Step("a", "APPROVAL", "ok?", "c", "c"), new Step("c", "SCRIPT", "systemctl restart x", "END", "END")))
                .anyMatch(e -> e.contains("without a preceding APPROVAL"));
        assertThat(check(new Step("a", "APPROVAL", "ok?", "c", "END"), new Step("c", "SCRIPT", "systemctl restart x", "END", "END"))).isEmpty();
    }

    @Test
    void structureAndDestructiveCommandsAreChecked() {
        assertThat(check(new Step("a", "SCRIPT", "df -h", "a", "END"))).anyMatch(e -> e.contains("cycle"));
        assertThat(check(new Step("a", "SCRIPT", "df -h", "zzz", "END"))).anyMatch(e -> e.contains("unknown step"));
        assertThat(check(new Step("a", "SCRIPT", "df -h", "END", "END"), new Step("b", "NOTIFY", "x", "END", "END")))
                .anyMatch(e -> e.contains("unreachable"));
        assertThat(check(new Step("a", "SCRIPT", "rm -rf /data", "END", "END"))).anyMatch(e -> e.contains("destructive"));
    }
}
