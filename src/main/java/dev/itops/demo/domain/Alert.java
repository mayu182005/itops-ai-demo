package dev.itops.demo.domain;

import java.time.Instant;

/**
 * A monitoring alert.
 *
 * @param id       alert id
 * @param tenantId owning tenant
 * @param ciName   configuration item that raised it
 * @param severity CRITICAL, MAJOR or WARNING
 * @param message  alert text
 * @param at       time raised
 */
public record Alert(String id, String tenantId, String ciName, String severity, String message, Instant at) {
}
