package dev.itops.demo.domain;

import java.util.List;

/**
 * A CMDB configuration item.
 *
 * @param name          unique name within the tenant
 * @param tenantId      owning tenant
 * @param type          SERVICE or DATABASE
 * @param businessOwner business capability it serves
 * @param dependsOn     names of upstream items this one needs
 */
public record ConfigItem(String name, String tenantId, String type, String businessOwner, List<String> dependsOn) {
}
