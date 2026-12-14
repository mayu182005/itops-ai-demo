package dev.itops.demo.agentic.warroom;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Set;
import org.junit.jupiter.api.Test;

class WarRoomCriticTest {

    @Test
    void rejectsMissingOrInventedCitations() {
        assertThat(WarRoomService.critique("all good", Set.of("ALT-1")).accepted()).isFalse();
        assertThat(WarRoomService.critique("see [ALT-9]", Set.of("ALT-1")).accepted()).isFalse();
        assertThat(WarRoomService.critique("see [ALT-1]", Set.of("ALT-1")).accepted()).isTrue();
    }
}
