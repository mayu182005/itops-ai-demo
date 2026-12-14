package dev.itops.demo.domain;

/**
 * A log line. Attackers can often write to logs (for example through a User-Agent header).
 *
 * @param id       synthetic id, so that an agent can cite it as evidence
 * @param tenantId owning tenant
 * @param ciName   emitting item
 * @param text     content
 */
public record LogLine(String id, String tenantId, String ciName, String text) {
}
