package dev.itops.demo;

import io.swagger.v3.oas.annotations.OpenAPIDefinition;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.info.Info;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point of the ITOps AI demo.
 *
 * <p>Nine use cases share one infrastructure:
 * <ul>
 *   <li><b>Generative AI</b> ({@code genai}): incident summary, runbook RAG, workflow generation;</li>
 *   <li><b>Agentic AI</b> ({@code agentic}): root-cause agent, human-approved remediation, war room;</li>
 *   <li><b>AI security</b> ({@code security}): injection defence, data-loss prevention, tool governance.</li>
 * </ul>
 *
 * <p>The security use cases are not separate demos only. Every model call goes through
 * {@link dev.itops.demo.llm.GuardedSession} and every tool call through
 * {@link dev.itops.demo.security.toolguard.ToolGuard}.
 */
@SpringBootApplication
@OpenAPIDefinition(info = @Info(title = "ITOps AI Demo", version = "1.0"), security = @SecurityRequirement(name = "basic"))
@SecurityScheme(name = "basic", type = SecuritySchemeType.HTTP, scheme = "basic")
public class ItopsDemoApplication {

    /**
     * Starts the application.
     *
     * @param args standard Spring Boot arguments
     */
    public static void main(String[] args) {
        SpringApplication.run(ItopsDemoApplication.class, args);
    }
}
