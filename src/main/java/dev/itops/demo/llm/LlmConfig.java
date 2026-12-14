package dev.itops.demo.llm;

import dev.langchain4j.model.anthropic.AnthropicChatModel;
import dev.langchain4j.model.chat.ChatModel;
import dev.langchain4j.model.embedding.EmbeddingModel;
import dev.langchain4j.model.embedding.onnx.allminilml6v2q.AllMiniLmL6V2QuantizedEmbeddingModel;
import dev.langchain4j.model.googleai.GoogleAiGeminiChatModel;
import dev.langchain4j.model.ollama.OllamaChatModel;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.json.JsonMapper;

/**
 * Chooses the chat model. Business code only sees the LangChain4j {@link ChatModel} interface, so the
 * provider is a configuration decision.
 */
@Configuration
@EnableConfigurationProperties(LlmProperties.class)
public class LlmConfig {

    /**
     * Creates the chat model.
     *
     * @param p    settings
     * @param json JSON mapper used by the offline model
     * @return chat model
     */
    @Bean
    ChatModel chatModel(LlmProperties p, JsonMapper json) {
        return switch (p.provider()) {
            case "offline" -> new OfflineChatModel(json);
            case "ollama" -> OllamaChatModel.builder().baseUrl(p.ollamaUrl())
                    .modelName(p.modelOr("qwen2.5:7b")).temperature(0.0).timeout(p.timeout()).build();
            case "anthropic" -> AnthropicChatModel.builder().apiKey(p.anthropicKey())
                    .modelName(p.modelOr("claude-opus-5-5")).maxTokens(4096).timeout(p.timeout()).build();
            case "gemini" -> GoogleAiGeminiChatModel.builder().apiKey(p.geminiKey())
                    .modelName(p.modelOr("gemini-3.5-flash")).timeout(p.timeout()).build();
            default -> throw new IllegalArgumentException("Unknown showcase.llm.provider: " + p.provider());
        };
    }

    /**
     * Creates the embedding model. It runs inside the JVM (ONNX Runtime), so documents never leave it.
     *
     * @return embedding model with 384 dimensions
     */
    @Bean
    EmbeddingModel embeddingModel() {
        return new AllMiniLmL6V2QuantizedEmbeddingModel();
    }
}
