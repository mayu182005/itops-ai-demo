package dev.itops.demo.domain;

import java.time.Instant;

/**
 * Review of a resolved incident. Symptom and resolution were typed by people: untrusted model input.
 *
 * @param id         citation id such as {@code PIR-1}
 * @param tenantId   owning tenant
 * @param ciName     affected configuration item
 * @param category   category chosen at closure
 * @param resolvedAt time of resolution
 * @param symptom    what was observed
 * @param resolution what was found and done
 */
public record PastIncident(String id, String tenantId, String ciName, String category, Instant resolvedAt,
                           String symptom, String resolution) {
}
