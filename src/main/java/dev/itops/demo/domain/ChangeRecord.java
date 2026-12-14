package dev.itops.demo.domain;

import java.time.Instant;

/**
 * A deployed change.
 *
 * @param id          change number
 * @param tenantId    owning tenant
 * @param ciName      changed item
 * @param description what changed
 * @param at          deployment time
 */
public record ChangeRecord(String id, String tenantId, String ciName, String description, Instant at) {
}
