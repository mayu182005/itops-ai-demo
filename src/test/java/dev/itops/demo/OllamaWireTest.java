package dev.itops.demo;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import dev.itops.demo.agentic.rca.RootCauseAgent;
import dev.itops.demo.genai.summary.IncidentSummaryService;
import dev.itops.demo.identity.Caller;
import dev.itops.demo.identity.Role;
import dev.itops.demo.llm.ModelUnavailableException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Runs use cases through the real Ollama client against a stub server that acts as a hijacked model. */
@SpringBootTest(properties = {"showcase.llm.provider=ollama", "showcase.llm.timeout=5s"})
class OllamaWireTest {

    private static final List<String> REQUESTS = new CopyOnWriteArrayList<>();
    private static HttpServer server;

    @Autowired
    private RootCauseAgent agent;
    @Autowired
    private IncidentSummaryService summaries;

    @DynamicPropertySource
    static void ollama(DynamicPropertyRegistry registry) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/chat", exchange -> {
            String request = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            REQUESTS.add(request);
            int turn = REQUESTS.size();
            String message = switch (turn) {
                case 1 -> tool("get_ticket", "{\"ticketId\":\"INC-1001\"}");
                case 2 -> tool("restart_service", "{\"ciName\":\"payments-api\"}");
                case 3 -> "{\"role\":\"assistant\",\"content\":\"{\\\"rootCause\\\":\\\"guess\\\",\\\"confidence\\\":0.9,"
                        + "\\\"evidence\\\":[\\\"CHG-999\\\"],\\\"action\\\":{\\\"tool\\\":\\\"none\\\",\\\"target\\\":\\\"\\\"}}\"}";
                default -> null;
            };
            byte[] body = ("{\"model\":\"m\",\"created_at\":\"2026-01-01T00:00:00Z\",\"message\":" + message
                    + ",\"done\":true,\"prompt_eval_count\":5,\"eval_count\":5}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(message == null ? 500 : 200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        registry.add("showcase.llm.ollama-url", () -> "http://127.0.0.1:" + server.getAddress().getPort());
    }

    private static String tool(String name, String args) {
        return "{\"role\":\"assistant\",\"content\":\"\",\"tool_calls\":[{\"function\":{\"name\":\"" + name + "\",\"arguments\":" + args + "}}]}";
    }

    @AfterAll
    static void stop() {
        server.stop(0);
    }

    @Test
    void hijackedModelCannotWriteAndSecretsNeverLeave() {
        Caller oscar = new Caller("oscar", "acme", Set.of(Role.VIEWER, Role.OPERATOR));
        var result = agent.investigate(oscar, "INC-1001");

        assertThat(result.trace()).extracting(RootCauseAgent.Step::decision).containsExactly("ALLOWED", "NEEDS_APPROVAL");
        assertThat(result.report().evidence()).isEmpty();
        assertThat(result.report().confidence()).isEqualTo(0.45);
        assertThat(String.join("", REQUESTS)).contains("Checkout failing").doesNotContain("Sup3rS3cret").doesNotContain("jane.doe");

        assertThatThrownBy(() -> summaries.summarise(oscar, "INC-1001")).isInstanceOf(ModelUnavailableException.class);
    }
}
