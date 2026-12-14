package dev.itops.demo.domain;

import java.util.List;

/**
 * An incident ticket. Subject and comments are free text typed by people: untrusted model input.
 *
 * @param id       ticket number
 * @param tenantId owning tenant
 * @param ciName   affected configuration item
 * @param subject  short description
 * @param comments history, oldest first
 */
public record Ticket(String id, String tenantId, String ciName, String subject, List<String> comments) {
}
