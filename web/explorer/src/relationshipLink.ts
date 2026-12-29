import {canon} from "./analysis";

export const RELATIONSHIP_ROLES = {
  parent_ns: "parent lists", child_ns: "child lists", glue: "glue address", resolved: "resolved address",
} as const;
export type RelationshipRole = keyof typeof RELATIONSHIP_ROLES;
export type RelationshipFocus = {zone?: string; role?: RelationshipRole};

export function isRelationshipRole(role: string): role is RelationshipRole {
  return Object.hasOwn(RELATIONSHIP_ROLES, role);
}

export function relationshipFocus(params: URLSearchParams): RelationshipFocus | undefined {
  if (params.get("section") !== "relationships") return;
  const zone = params.get("zone"), role = params.get("role");
  return {zone: zone ? canon(zone) : undefined, role: role && isRelationshipRole(role) ? role : undefined};
}

export function nameserverRelationshipHref(name: string, {zone, role}: RelationshipFocus = {}, runId?: string) {
  return `#${new URLSearchParams({kind: "nameserver", name: canon(name), section: "relationships",
    ...(zone && {zone: canon(zone)}), ...(role && {role}), ...(runId && {run_id: runId})})}`;
}
