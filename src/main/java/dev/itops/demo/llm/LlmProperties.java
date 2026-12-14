package dev.itops.demo.llm;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Model settings ({@code showcase.llm.*}).
 *
 * @param provider     offline, ollama, anthropic or gemini
 * @param model        model name; blank selects a default per provider
 * @param ollamaUrl    Ollama base URL
 * @param anthropicKey Anthropic API key
 * @param geminiKey    Google AI API key
 * @param timeout      request timeout
 */
@ConfigurationProperties("showcase.llm")
public record LlmProperties(String provider, String model, String ollamaUrl, String anthropicKey,
                            String geminiKey, Duration timeout) {

    /**
     * Resolves the model name.
     *
     * @param fallback default of the provider
     * @return configured model, or the fallback
     */
    String modelOr(String fallback) {
        return model == null || model.isBlank() ? fallback : model;
    }
}
