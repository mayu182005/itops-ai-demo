package dev.itops.demo.agentic.rca;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class RootCauseGroundingTest {

    @Test
    void inventedEvidenceIsRemovedAndLowersConfidence() {
        RootCauseReport r = new RootCauseReport("x", 0.9, List.of("CHG-1", "CHG-999"), new RootCauseReport.Action("none", ""));
        RootCauseReport grounded = RootCauseAgent.ground(r, Set.of("CHG-1"));
        assertThat(grounded.evidence()).containsExactly("CHG-1");
        assertThat(grounded.confidence()).isEqualTo(0.45);
    }
}
