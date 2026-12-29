import {canon} from "./analysis";
import type {Entity} from "./api";

export const networkOverview = "#view=relationship-network";

export function networkHref({kind, name}: Entity, zone?: string, offset?: number) {
  return `#${new URLSearchParams({view: "relationship-network", kind, name: canon(name),
    ...(zone && kind === "nameserver" && {zone: canon(zone)}), ...(offset && {offset: String(offset)})})}`;
}

export function NetworkLink({entity, zone, label = "Network"}: {entity: Entity; zone?: string; label?: string}) {
  return <a className="network-link" href={networkHref(entity, zone)}
    aria-label={`${label}: ${entity.name} in Relationship Network`}>{label}</a>;
}
