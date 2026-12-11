import ipaddress
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

import re

ProbeType = Literal[
    "dns_trace", "zone_transfer", "resolver_behavior", "ns_rate_limit", "mx_lookup",
    "cname_lookup", "caa_policy", "spf_policy", "dmarc_policy", "dkim_key",
    "dnssec_inventory", "nameserver_content", "https_lookup", "rdap_enrich",
]
PolicyProbeType = Literal[
    "zone_transfer", "resolver_behavior", "ns_rate_limit", "mx_lookup", "cname_lookup",
    "caa_policy", "spf_policy", "dmarc_policy", "dkim_key", "dnssec_inventory",
    "nameserver_content", "https_lookup",
]
InitialProbeType = Literal["ns_rate_limit"]


def canonical_endpoint(value: str) -> str:
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        raise ValueError("Scoped IPv6 addresses are not supported")
    return str(address)


Endpoint = Annotated[str, AfterValidator(canonical_endpoint)]


class PolicyScope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    probe_type: PolicyProbeType
    endpoint: Endpoint
    parameters: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_parameters(self) -> "PolicyScope":
        if self.probe_type == "dkim_key":
            if set(self.parameters) != {"selector"} or not re.fullmatch(
                r"[A-Za-z0-9_-]{1,63}", self.parameters["selector"],
            ):
                raise ValueError("DKIM key lookup requires one valid selector")
        elif self.parameters:
            raise ValueError("This probe does not accept parameters")
        return self
