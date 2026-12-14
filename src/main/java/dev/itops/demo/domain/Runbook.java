package dev.itops.demo.domain;

/**
 * A knowledge article.
 *
 * @param id       citation id such as {@code KB-1}
 * @param tenantId owning tenant, or {@code shared} for every tenant
 * @param title    title
 * @param text     body
 */
public record Runbook(String id, String tenantId, String title, String text) {

    /** Tenant value of articles every tenant may read. */
    public static final String SHARED = "shared";
}
