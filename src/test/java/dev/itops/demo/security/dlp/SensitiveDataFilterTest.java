package dev.itops.demo.security.dlp;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.json.JsonMapper;

class SensitiveDataFilterTest {

    private final SensitiveDataFilter filter = new SensitiveDataFilter();

    @ParameterizedTest
    @ValueSource(strings = {"password=hunter2secret", "api_key: hunter2secret", "Authorization: Bearer hunter2secret",
        "jdbc://root:hunter2secret@db/app", "{\"password\":\"hunter2secret\"}", "{\"log\":\"{\\\"token\\\": \\\"hunter2secret\\\"}\"}"})
    void destroysSecrets(String text) {
        RedactionVault vault = new RedactionVault();
        String out = filter.redact(text, vault).text();
        assertThat(out).doesNotContain("hunter2secret");
        assertThat(vault.restore(out)).doesNotContain("hunter2secret");
    }

    @Test
    void keepsJsonValid() {
        String out = filter.redact("{\"a\":\"password=x1y2\",\"b\":\"mail bob@example.com\"}", new RedactionVault()).text();
        assertThat(JsonMapper.builder().build().readTree(out).path("b").asString()).isEqualTo("mail [EMAIL_1]");
    }

    @Test
    void personalDataIsStableAndRestorable() {
        RedactionVault vault = new RedactionVault();
        String text = "bob@example.com from 10.0.0.1, again bob@example.com, eve@example.com";
        String out = filter.redact(text, vault).text();
        assertThat(out).isEqualTo("[EMAIL_1] from [IP_1], again [EMAIL_1], [EMAIL_2]");
        assertThat(vault.restore(out)).isEqualTo(text);
    }

    @Test
    void cardNumbersNeedLuhn() {
        assertThat(filter.scrubSecrets("card 4111 1111 1111 1111").text()).isEqualTo("card [SECRET_REDACTED]");
        assertThat(filter.scrubSecrets("order 4111111111111112").text()).isEqualTo("order 4111111111111112");
    }
}
