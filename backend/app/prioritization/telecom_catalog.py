"""Telecom node criticality - a built-in knowledge base of network functions and the method
that turns it into the 1-10 node_criticality signal.

Why this exists
---------------
The Node criticality page lets an admin hand-weight every inventory value, which is exact but
starts empty: until someone has rated every node type, an HSS and a lab printer both score the
5/10 default. This module supplies the telecom context up front - what each kind of network
element is and why it matters - so a Nessus scan of a telecom estate is ranked sensibly the
moment an inventory maps its node types.

How a criticality is derived (the part that has to be justifiable)
------------------------------------------------------------------
Every node type is rated 1-5 on five factors (FACTORS below), each a question an auditor can
check: how many subscribers lose service, what data sits on it, who can reach it, what it can
control, and what the licence obliges. With each rating rescaled from 1-5 to 0-1:

    average = sum(w_i * rating_i) / sum(w_i)          # the node across all five factors
    peak    = max(rating_i)                            # its single worst factor
    criticality = round(1 + 9 * ((1 - p) * average + p * peak))

The peak term (p = PEAK_SHARE, 40% by default) is there because a plain average hides
specialists: a lawful-intercept system is extreme on data and regulation but ordinary
elsewhere, and optical transport is extreme on service impact alone. A node that is at the
top of the scale on any one question is a critical node; the average then separates nodes
that are extreme on several.

Nothing else goes in. The factor weights are admin-editable, every built-in rating can be
overridden, and custom node types are rated on the same five factors - so any number on the
page can be traced to five ratings and five weights rather than to somebody's intuition.

Precedence (see app/prioritization/pipeline.py::resolve_node_criticality_detail): a per-asset
label beats an explicit Node criticality rule, which beats this catalog, which beats the 5/10
default. The catalog is therefore a starting point an admin can always overrule, never a
ceiling.

Matching
--------
Inventory node types are free text ("vHSS-FE", "Ericsson MME", "Core Router - P"). A value is
lower-cased and split into alphanumeric tokens; an alias matches when its tokens appear as a
contiguous run. The longest alias wins, so "signalling firewall" beats "firewall"; on a tie an
admin's custom entry beats a built-in one, then the more critical entry wins (over-rating a
node is the safer mistake). A leading "v"/"c"
(vMME, cMME - virtualised / cloud-native variants) is ignored when the remainder is an alias.
"""

import difflib
import re
from dataclasses import dataclass, field

FACTOR_KEYS = ("service_impact", "data_sensitivity", "exposure", "control_reach", "regulatory")

FACTOR_LABELS = {
    "service_impact": "Customer impact",
    "data_sensitivity": "Subscriber & PII data",
    "exposure": "Exposure",
    "control_reach": "Control over other nodes",
    "regulatory": "Regulatory & national importance",
}

# What each rating means, in telecom terms an auditor can check. The customer-impact anchors
# follow how regulators size outages - subscribers affected (ENISA / EECC Art. 40 incident
# thresholds, DoT outage reporting) - and the other four mirror the environmental questions
# used by CVSS (confidentiality / integrity / availability requirements), SSVC (mission
# prevalence, public well-being impact), Tenable ACR (business criticality, device function,
# internet exposure) and Qualys asset criticality (1-5), rewritten for network elements.
LEVEL_GUIDE: dict[str, tuple[str, str, str, str, str]] = {
    "service_impact": (
        "Under 10k subscribers, or no customer service (internal, lab, office IT)",
        "10k to 100k subscribers, or a non-essential service (voicemail, VAS, reporting)",
        "100k to 1 million subscribers, or one service in a region (SMS, data in a circle)",
        "1 to 10 million subscribers, or national voice or data degraded",
        "Over 10 million subscribers, a nationwide outage, or emergency calling (112)",
    ),
    "data_sensitivity": (
        "No subscriber data (configuration, counters only)",
        "Internal operational data (logs, topology, alarms)",
        "Usage or location data for some subscribers (CDRs, cell IDs)",
        "Subscriber identities and PII at scale (IMSI, MSISDN, KYC, billing)",
        "Authentication secrets or intercept data (Ki/OPc, keys, LI targets)",
    ),
    "exposure": (
        "Isolated management network, reachable through a jump host only",
        "Internal core network, reachable from other core nodes",
        "Reachable from the radio side, customer premises or enterprise customers",
        "Reachable from other operators (roaming, IPX/GRX, SS7/Diameter interconnect)",
        "Reachable from the internet",
    ),
    "control_reach": (
        "Only itself",
        "A few nodes at one site",
        "One network function pool, a region or one domain",
        "Many network functions or several domains (EMS, NFVI, AAA)",
        "Most of the network (orchestrator, OSS, PKI, route reflectors, jump hosts)",
    ),
    "regulatory": (
        "No specific obligation",
        "Internal policy or contractual SLA",
        "Licence quality-of-service or outage reporting",
        "Data-protection or data-retention law (DPDP Act, CDR retention)",
        "Lawful intercept, emergency services, or critical information infrastructure (CII)",
    ),
}

FACTOR_HELP = {
    "service_impact": (
        "How many customers lose service if this node is down or compromised: 1 = under 10k "
        "subscribers, 3 = 100k to 1 million or one regional service, 5 = over 10 million, "
        "nationwide or emergency calling."
    ),
    "data_sensitivity": (
        "What an attacker reads off it: 1 = no subscriber data, 3 = usage or location data, "
        "4 = identities and PII at scale, 5 = authentication keys or intercept data."
    ),
    "exposure": (
        "Who can reach it: 1 = isolated management network, 3 = radio side or customer "
        "premises, 4 = other operators (roaming, interconnect), 5 = the internet."
    ),
    "control_reach": (
        "What else it can change once taken over: 1 = only itself, 3 = a pool or region, "
        "5 = most of the network (OSS, orchestrators, PKI, jump hosts)."
    ),
    "regulatory": (
        "Legal and national weight: 1 = none, 3 = licence quality and outage reporting, "
        "4 = data-protection or retention law, 5 = lawful intercept, emergency services or CII."
    ),
}


def level_text(factor: str, rating: int) -> str:
    """"3 - 100k to 1 million subscribers ..." - the dropdown text in the workbook."""
    guide = LEVEL_GUIDE.get(factor)
    rating = clamp_rating(rating)
    return f"{rating} - {guide[rating - 1]}" if guide else str(rating)


def parse_rating(value) -> int | None:
    """A 1-5 rating from a number or a dropdown text ("4 - 1 to 10 million ..."); None if blank."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    m = re.match(r"^\s*(\d+(?:\.\d+)?)", text)
    if not m:
        raise ValueError(f"not a rating: {text!r}")
    return clamp_rating(m.group(1))


# Service impact leads because availability is what a telecom licence is judged on; the three
# security-specific factors share most of the rest so that a low-traffic but highly sensitive
# node (lawful intercept, OTA keys) is not buried by its small blast radius.
DEFAULT_FACTOR_WEIGHTS = {
    "service_impact": 30,
    "data_sensitivity": 20,
    "exposure": 20,
    "control_reach": 20,
    "regulatory": 10,
}

# How much of the criticality comes from the node's single highest factor rather than the
# weighted average - see the module docstring. 0 = pure average, 1 = worst factor only.
DEFAULT_PEAK_SHARE = 0.4

MIN_RATING = 1
MAX_RATING = 5


@dataclass(frozen=True)
class CatalogEntry:
    id: str
    name: str
    domain: str
    aliases: tuple[str, ...]
    # Ratings in FACTOR_KEYS order: service, data, exposure, control, regulatory.
    ratings: tuple[int, int, int, int, int]
    rationale: str
    builtin: bool = True

    def factors(self) -> dict[str, int]:
        return dict(zip(FACTOR_KEYS, self.ratings))


def _e(id, name, domain, aliases, ratings, rationale) -> CatalogEntry:
    return CatalogEntry(id, name, domain, tuple(aliases), tuple(ratings), rationale)


D_SUB = "Subscriber data & authentication"
D_CORE_CP = "Mobile core - control plane"
D_CORE_UP = "Mobile core - user plane"
D_SIG = "Signalling & interconnect"
D_IMS = "IMS & voice"
D_RAN = "Radio access"
D_TRANSPORT = "Transport & IP"
D_VAS = "Messaging & VAS"
D_CHARGING = "Policy & charging"
D_OSS = "OSS & management"
D_SEC = "Security & regulatory"
D_CLOUD = "Cloud & virtualisation"
D_FIXED = "Fixed access"
D_IT = "BSS & enterprise IT"

BUILTIN_CATALOG: tuple[CatalogEntry, ...] = (
    # --- Subscriber data & authentication --------------------------------------------------
    _e("hss", "HSS (Home Subscriber Server)", D_SUB,
       ["hss", "hss fe", "home subscriber server", "epc hss", "ims hss"], (5, 5, 4, 4, 5),
       "Holds every LTE/IMS subscriber's profile and authentication vectors. Down means no "
       "attach network-wide; compromised means subscriber keys and location for the whole "
       "base. Reachable from roaming partners over Diameter."),
    _e("hlr", "HLR / AuC (Home Location Register)", D_SUB,
       ["hlr", "hlr fe", "auc", "home location register", "authentication centre",
        "authentication center"], (5, 5, 4, 4, 5),
       "The 2G/3G subscriber database and the store of Ki authentication keys. Reachable "
       "from every roaming partner over SS7/MAP, the path used for location tracking and "
       "SMS interception."),
    _e("udm", "UDM / UDR / AUSF (5G subscriber data)", D_SUB,
       ["udm", "udr", "ausf", "cudb", "unified data management", "unified data repository",
        "subscriber data management", "sdm", "one nds"], (5, 5, 3, 4, 5),
       "The 5G equivalent of HSS/HLR: subscriber profiles, long-term keys and authentication. "
       "A single outage or breach affects every 5G subscriber."),
    _e("eir", "EIR (Equipment Identity Register)", D_SUB, ["eir"], (2, 3, 3, 2, 3),
       "IMEI allow/deny list. Loss degrades stolen-device blocking rather than service."),
    _e("provisioning", "Subscriber provisioning gateway", D_SUB,
       ["provisioning", "provisioning gateway", "emm provisioning", "pgw prov"], (3, 5, 2, 4, 3),
       "Writes subscriber records into HLR/HSS/UDM. Whoever controls it can create, clone or "
       "re-profile subscriptions."),
    _e("dns", "DNS / ENUM (operator and core DNS)", D_SUB,
       ["dns", "enum", "idns", "gdns", "tdns", "core dns", "dns server"], (4, 2, 4, 3, 2),
       "Core nodes find each other through it (APN, NAPTR, ENUM). Poisoning or outage "
       "redirects or stops sessions across the core."),
    # --- Mobile core, control plane ---------------------------------------------------------
    _e("mme", "MME", D_CORE_CP, ["mme", "sgsn mme", "cmm", "usn", "epc mme", "epc", "ugw mme"], (5, 4, 3, 4, 3),
       "Controls attach, mobility and paging for LTE. A pool outage drops every LTE user it "
       "serves; it sees IMSI and cell-level location."),
    _e("amf", "AMF (5G access & mobility)", D_CORE_CP, ["amf"], (5, 4, 3, 4, 3),
       "The 5G counterpart of the MME: terminates NAS from every 5G device and sees "
       "subscriber identity and location."),
    _e("smf", "SMF (5G session management)", D_CORE_CP, ["smf"], (5, 3, 2, 4, 3),
       "Sets up every 5G data session and programs the UPF. Down means no new data sessions."),
    _e("msc", "MSC / MSS / VLR", D_CORE_CP,
       ["msc", "mss", "msc s", "mscs", "gmsc", "vlr", "msoftx", "msc server"], (5, 4, 3, 4, 4),
       "Circuit-switched voice and SMS control, including emergency calls. Holds visitor "
       "location and is addressable over SS7."),
    _e("sgsn", "SGSN", D_CORE_CP, ["sgsn"], (4, 4, 3, 3, 3),
       "2G/3G packet mobility and session control; exposed to roaming GTP-C and MAP."),
    _e("nrf", "NRF (5G service registry)", D_CORE_CP, ["nrf"], (5, 3, 2, 5, 2),
       "Every 5G core function discovers and authorises the others through it. A rogue or "
       "missing NRF breaks or hijacks the whole service-based core."),
    _e("scp", "SCP (5G service communication proxy)", D_CORE_CP,
       ["scp", "service communication proxy"], (5, 3, 2, 5, 2),
       "Routes signalling between 5G core functions, so it can observe or redirect all of it."),
    _e("nssf", "NSSF (slice selection)", D_CORE_CP, ["nssf"], (3, 2, 2, 3, 1),
       "Chooses the network slice. Misuse moves users between slices; outage degrades attach."),
    _e("nef", "NEF / SCEF (exposure function)", D_CORE_CP,
       ["nef", "scef", "exposure function"], (3, 4, 5, 3, 2),
       "Publishes core capabilities to third-party applications over APIs - deliberately "
       "reachable from outside the core."),
    _e("mgw", "Media gateway", D_CORE_CP, ["mgw", "media gateway", "umg", "mgw server"],
       (4, 2, 2, 2, 3),
       "Carries the voice bearer between circuit and packet networks. Outage drops calls in "
       "its region."),
    # --- Mobile core, user plane ------------------------------------------------------------
    _e("packet_gw", "Packet gateway (PGW / SGW / GGSN / UPF)", D_CORE_UP,
       ["pgw", "p gw", "sgw", "s gw", "spgw", "saegw", "ggsn", "upf", "epg", "ugw", "cmg",
        "pgw u", "sgw u", "pgw c", "sgw c", "packet gateway", "epc gateway"], (5, 3, 5, 3, 3),
       "All subscriber data traffic passes through it, with one side on the internet "
       "(SGi/N6) and one on roaming GTP. Outage is a data blackout for its users."),
    _e("epdg", "ePDG / N3IWF / TWAG (untrusted access)", D_CORE_UP,
       ["epdg", "n3iwf", "twag", "wag", "vowifi gateway"], (3, 3, 5, 3, 2),
       "Terminates IPsec from handsets over the public internet for Wi-Fi calling - an "
       "internet-facing door into the core."),
    _e("cgnat", "CGNAT", D_CORE_UP, ["cgnat", "cgn", "carrier grade nat", "nat"],
       (4, 3, 5, 2, 4),
       "Translates subscriber traffic to the internet. Outage stops browsing; its logs are "
       "what answers legal requests to identify a subscriber."),
    _e("dpi", "DPI / PCEF / TDF", D_CORE_UP,
       ["dpi", "pcef", "tdf", "traffic detection", "deep packet inspection"], (3, 4, 3, 2, 2),
       "Inspects and shapes subscriber traffic inline, so it sees browsing metadata."),
    # --- Signalling & interconnect ----------------------------------------------------------
    _e("stp", "STP (SS7 signalling transfer point)", D_SIG,
       ["stp", "sigtran", "ss7", "itp", "signalling transfer point",
        "signaling transfer point"], (5, 4, 5, 4, 3),
       "Routes all SS7 between the operator and every other operator. Open to interconnect "
       "partners by design, and the entry point for SS7 location-tracking and interception."),
    _e("dra", "DRA / DEA (Diameter routing & edge agent)", D_SIG,
       ["dra", "dea", "dsc", "dsr", "diameter routing agent", "diameter edge agent",
        "diameter"], (5, 4, 5, 4, 3),
       "Routes all Diameter signalling, including roaming. Faces partner networks and fronts "
       "the HSS and PCRF."),
    _e("sepp", "SEPP (5G roaming edge)", D_SIG, ["sepp"], (4, 4, 5, 4, 3),
       "The security boundary for 5G roaming signalling between operators."),
    _e("sig_fw", "Signalling firewall (SS7 / Diameter / GTP)", D_SIG,
       ["signalling firewall", "signaling firewall", "ss7 firewall", "diameter firewall",
        "gtp firewall", "sfw"], (4, 3, 5, 3, 3),
       "The control that blocks hostile roaming signalling. If bypassed or disabled the "
       "core is exposed to every interconnect partner."),
    _e("roaming_gw", "Roaming / IPX / GRX gateway", D_SIG,
       ["grx", "ipx", "roaming gateway", "roaming", "gtp proxy"], (4, 3, 5, 3, 2),
       "Where partner operators' traffic enters. Trust is contractual, not technical."),
    _e("sbc", "SBC (session border controller)", D_SIG,
       ["sbc", "session border controller", "i sbc", "a sbc", "isbc", "asbc", "ibcf", "bgf"],
       (4, 3, 5, 3, 3),
       "Terminates SIP from handsets, enterprises and other carriers. Internet- or "
       "interconnect-facing, and the usual target for toll fraud."),
    # --- IMS & voice ------------------------------------------------------------------------
    _e("cscf", "CSCF (IMS core)", D_IMS,
       ["cscf", "p cscf", "s cscf", "i cscf", "pcscf", "scscf", "icscf", "ims core", "cfx", "ims"],
       (5, 4, 3, 4, 4),
       "Session control for VoLTE/VoNR, including emergency calls. Outage is a voice outage."),
    _e("tas", "TAS / MMTel (telephony application server)", D_IMS,
       ["tas", "mmtel", "mtas", "volte as", "sip as", "telephony application server"],
       (4, 3, 2, 3, 3),
       "Runs call services (forwarding, barring, conferencing) for VoLTE subscribers."),
    _e("mgcf", "MGCF / BGCF", D_IMS, ["mgcf", "bgcf"], (4, 2, 3, 3, 2),
       "Breakout between IMS and legacy/PSTN voice."),
    _e("mrf", "MRF (media resource function)", D_IMS, ["mrf", "mrfc", "mrfp"],
       (3, 1, 2, 2, 1), "Announcements and conferencing media. Degrades features, not basic calls."),
    # --- Radio access -----------------------------------------------------------------------
    _e("ran_controller", "BSC / RNC", D_RAN, ["bsc", "rnc"], (4, 2, 2, 3, 2),
       "Controls hundreds of 2G/3G cells. One failure removes coverage across a region."),
    _e("base_station", "Base station (BTS / NodeB / eNodeB / gNodeB)", D_RAN,
       ["enodeb", "enb", "gnodeb", "gnb", "nodeb", "bts", "rbs", "base station", "bbu", "rru",
        "du", "cu", "airscale", "cell site"], (2, 2, 3, 1, 2),
       "One site's coverage. Individually low impact, but physically exposed and deployed in "
       "the thousands - blast radius comes from host count, not from this weight."),
    _e("segw", "Security gateway (RAN IPsec)", D_RAN,
       ["segw", "secgw", "security gateway", "ipsec gateway"], (4, 3, 4, 3, 2),
       "Terminates IPsec from base stations over untrusted backhaul; the gate between the "
       "radio sites and the core."),
    _e("ric", "RAN intelligent controller / SMO (O-RAN)", D_RAN, ["ric", "smo", "son"],
       (4, 2, 2, 4, 1), "Automates configuration of many cells at once."),
    _e("femto_gw", "Small-cell / femto gateway", D_RAN,
       ["henb gw", "hnb gw", "femto", "femto gateway", "small cell gateway"], (2, 2, 4, 2, 2),
       "Aggregates customer-premises small cells arriving over the internet."),
    # --- Transport & IP ---------------------------------------------------------------------
    _e("igw", "Internet gateway / peering / border router", D_TRANSPORT,
       ["igw", "internet gateway", "peering", "border router", "asbr", "internet edge",
        "peering router"], (5, 2, 5, 4, 2),
       "Where the network meets the internet. Outage or BGP hijack cuts or redirects all "
       "internet traffic."),
    _e("core_router", "Core / backbone router (P)", D_TRANSPORT,
       ["core router", "p router", "backbone router", "backbone", "mpls core"],
       (5, 2, 2, 4, 2),
       "Carries every service between sites. Failure partitions the network."),
    _e("route_reflector", "Route reflector", D_TRANSPORT, ["route reflector", "rr", "bgp rr"],
       (5, 2, 2, 5, 1),
       "Distributes routing to the whole backbone. Whoever controls it controls where "
       "traffic goes."),
    _e("pe_router", "Provider-edge router (PE)", D_TRANSPORT,
       ["pe router", "pe", "edge router", "provider edge", "service edge", "asr", "asr9k"], (4, 2, 3, 3, 2),
       "Terminates customer and mobile-backhaul VPNs for a region."),
    _e("bng", "BNG / BRAS", D_TRANSPORT, ["bng", "bras", "broadband gateway"],
       (4, 3, 4, 3, 3),
       "Terminates fixed-broadband subscriber sessions; faces customer premises."),
    _e("firewall", "Firewall", D_TRANSPORT, ["firewall", "fw", "ngfw", "perimeter firewall"],
       (4, 3, 5, 4, 2),
       "A security boundary, usually with an untrusted side. Compromise removes the control "
       "protecting everything behind it."),
    _e("load_balancer", "Load balancer / ADC", D_TRANSPORT,
       ["load balancer", "lb", "adc", "f5", "slb"], (4, 2, 4, 3, 1),
       "Fronts services, often terminating TLS - so it sees the traffic in clear."),
    _e("optical", "Optical transport (DWDM / OTN / SDH)", D_TRANSPORT,
       ["dwdm", "otn", "roadm", "optical", "sdh", "wdm"], (5, 1, 1, 2, 1),
       "Carries everything above it. Very high outage impact but rarely reachable beyond "
       "its management network."),
    _e("sync", "Timing & synchronisation", D_TRANSPORT,
       ["ptp", "grandmaster", "ssu", "ntp", "sync", "timing server"], (4, 1, 2, 2, 1),
       "The RAN needs phase/frequency sync to operate; loss degrades radio across a region."),
    _e("agg_router", "Aggregation / cell-site router", D_TRANSPORT,
       ["aggregation", "aggregation router", "cell site router", "csr", "access router",
        "csg"], (2, 1, 2, 2, 1),
       "Backhaul for a small group of sites."),
    _e("microwave", "Microwave backhaul", D_TRANSPORT, ["microwave", "mw", "minilink"],
       (2, 1, 2, 1, 1), "A single backhaul link."),
    _e("router", "Router (unspecified role)", D_TRANSPORT, ["router"], (3, 2, 3, 3, 2),
       "Role unknown, so rated mid-range. Give the inventory a more specific node type "
       "(core, PE, aggregation) to rate it properly."),
    _e("switch", "Switch (unspecified role)", D_TRANSPORT,
       ["switch", "access switch", "lan switch"], (2, 1, 2, 2, 1),
       "Local connectivity for one site or rack."),
    # --- Messaging & VAS --------------------------------------------------------------------
    _e("smsc", "SMSC / SMSF", D_VAS,
       ["smsc", "sms c", "sms center", "sms centre", "smsf", "ip sm gw", "sms gateway"],
       (4, 4, 4, 2, 3),
       "Carries SMS, including banking one-time passwords - which is why it is attacked."),
    _e("ota", "SIM OTA platform", D_VAS, ["ota", "ota platform", "sim ota"], (3, 5, 3, 3, 2),
       "Holds the keys that update SIM cards over the air. Compromise allows remote SIM "
       "reprogramming at scale."),
    _e("esim", "eSIM platform (SM-DP+ / SM-SR)", D_VAS,
       ["esim", "sm dp", "smdp", "sm sr", "smsr", "rsp"], (3, 5, 5, 3, 3),
       "Issues eSIM profiles over the internet. Holds subscription credentials."),
    _e("ussd", "USSD gateway", D_VAS, ["ussd", "ussd gateway"], (3, 3, 3, 2, 2),
       "Balance checks and, in many markets, mobile-money menus."),
    _e("mmsc", "MMSC", D_VAS, ["mmsc"], (2, 3, 4, 2, 2), "Multimedia messaging; low usage."),
    _e("voicemail", "Voicemail", D_VAS, ["voicemail", "vms", "voice mail"], (2, 3, 3, 1, 2),
       "Stored subscriber messages."),
    _e("in_scp", "Intelligent network (IN / prepaid control)", D_VAS,
       ["intelligent network", "in scp", "camel", "prepaid in", "in node", "in platform", "in server", "scp"], (4, 3, 3, 3, 3),
       "Real-time call control for prepaid and number services."),
    _e("vas", "VAS platform (generic)", D_VAS, ["vas", "value added service", "rbt", "crbt"],
       (2, 2, 3, 2, 1), "A revenue add-on; outage rarely affects basic service."),
    # --- Policy & charging ------------------------------------------------------------------
    _e("ocs", "Online charging (OCS / CCS / CHF)", D_CHARGING,
       ["ocs", "ccs", "chf", "ocf", "online charging", "charging", "charging system", "cbs", "convergent billing", "convergent charging", "ocg"],
       (5, 4, 2, 3, 4),
       "Authorises usage in real time. Down means prepaid users cannot call or browse; "
       "tampering is direct revenue fraud."),
    _e("pcrf", "PCRF / PCF (policy control)", D_CHARGING,
       ["pcrf", "pcf", "sapc", "policy control", "policy server"], (4, 3, 2, 3, 2),
       "Decides QoS and data allowances for every session."),
    _e("billing", "Billing / mediation / CDR", D_CHARGING,
       ["billing", "mediation", "cdr", "cgf", "rating", "billing system"], (4, 5, 2, 3, 4),
       "Call detail records for every subscriber and the invoices built from them."),
    # --- OSS & management -------------------------------------------------------------------
    _e("ems", "EMS / NMS / OSS (element & network management)", D_OSS,
       ["ems", "nms", "oss", "element manager", "network management", "netact", "enm",
        "oss rc", "u2000", "u2020", "imanager", "m2000", "netnumen", "soem", "nsp", "omc",
        "omc r", "osm"], (5, 3, 2, 5, 2),
       "Holds credentials for, and pushes configuration to, hundreds or thousands of network "
       "elements. Owning it is owning the network it manages."),
    _e("orchestrator", "NFV orchestrator / VNF manager / SDN controller", D_OSS,
       ["nfvo", "vnfm", "mano", "orchestrator", "sdn controller", "cloudband", "nso",
        "service orchestrator", "vnf manager", "nfv manager", "cbam"], (5, 3, 2, 5, 1),
       "Creates, scales and reconfigures network functions automatically."),
    _e("jump_host", "Jump host / bastion / PAM", D_OSS,
       ["jump host", "jump server", "jumpserver", "jump", "bastion", "pam", "cyberark",
        "privileged access"], (4, 4, 3, 5, 2),
       "The administrative path into the network elements, with the credentials to use it."),
    _e("aaa", "AAA / TACACS+ / RADIUS (device admin)", D_OSS,
       ["aaa", "tacacs", "radius", "ise", "nps"], (4, 4, 3, 5, 2),
       "Authenticates administrators to network devices. Compromise grants access to all of "
       "them."),
    _e("automation", "Configuration & automation server", D_OSS,
       ["ansible", "automation", "config management", "cicd", "jenkins", "gitlab"],
       (4, 3, 2, 5, 1),
       "Stores device credentials and pushes change at scale."),
    _e("backup", "Backup server", D_OSS, ["backup", "backup server", "netbackup", "veeam"],
       (3, 4, 2, 3, 2),
       "Copies of configurations and databases, including whatever secrets they contain."),
    _e("monitoring", "Monitoring / probes / assurance", D_OSS,
       ["probe", "monitoring", "netcool", "zabbix", "assurance", "pm server", "fm server"],
       (2, 3, 2, 2, 1),
       "Observes the network. Signalling probes do hold subscriber-level traces."),
    # --- Security & regulatory --------------------------------------------------------------
    _e("li", "Lawful intercept", D_SEC,
       ["li", "lims", "lig", "lawful intercept", "lawful interception", "li mediation",
        "xcipio", "utimaco"], (3, 5, 3, 3, 5),
       "Holds the list of intercept targets and can tap any subscriber. Unauthorised access "
       "is a criminal-law and national-security incident, not just a breach."),
    _e("pki", "PKI / CA / HSM", D_SEC,
       ["pki", "ca", "hsm", "certificate authority", "ca server"], (4, 5, 2, 5, 3),
       "Issues the certificates and guards the keys that every other trust decision rests on."),
    _e("emergency", "Emergency & location services", D_SEC,
       ["gmlc", "smlc", "lmf", "e911", "e112", "psap", "location server", "emergency"],
       (4, 4, 3, 2, 5),
       "Locates emergency callers. A licence obligation, and a precise subscriber-location "
       "source."),
    _e("data_retention", "Data retention system", D_SEC, ["data retention", "drs"],
       (2, 5, 2, 2, 5), "Legally mandated archive of subscriber communications metadata."),
    _e("siem", "SIEM / log management", D_SEC, ["siem", "syslog", "log server", "splunk",
                                                "qradar"], (2, 4, 2, 2, 3),
       "The audit trail. Loss blinds detection and breaks log-retention obligations."),
    # --- Cloud & virtualisation -------------------------------------------------------------
    _e("nfvi", "Hypervisor / NFVI / VIM", D_CLOUD,
       ["esxi", "vmware", "vcenter", "openstack", "nfvi", "vim", "hypervisor", "kvm", "cee",
        "cbis", "ncs", "compute node"], (5, 3, 2, 5, 1),
       "Hosts the virtualised core. A hypervisor compromise is a compromise of every "
       "network function running on it."),
    _e("caas", "Kubernetes / container platform", D_CLOUD,
       ["kubernetes", "k8s", "openshift", "caas", "container platform", "tanzu"],
       (5, 3, 2, 5, 1),
       "Hosts cloud-native 5G functions; cluster-admin reaches all of them."),
    _e("bmc", "Server out-of-band management (iLO / iDRAC / BMC)", D_CLOUD,
       ["ilo", "idrac", "bmc", "ipmi", "imm", "out of band"], (4, 2, 2, 5, 1),
       "Full control of the physical server beneath the operating system."),
    _e("storage", "Storage (SAN / NAS / Ceph)", D_CLOUD,
       ["san", "nas", "storage", "ceph", "netapp", "storage array"], (4, 4, 1, 3, 2),
       "The disks under databases and virtual machines."),
    # --- Fixed access -----------------------------------------------------------------------
    _e("acs", "CPE management (TR-069 ACS)", D_FIXED,
       ["acs", "tr 069", "tr069", "cpe management"], (3, 3, 5, 4, 2),
       "Internet-reachable and able to reconfigure or reflash every customer router."),
    _e("olt", "Access node (OLT / DSLAM / MSAN / CMTS)", D_FIXED,
       ["olt", "dslam", "msan", "cmts", "gpon", "cpe", "ont", "onu", "home gateway"], (3, 2, 2, 2, 1),
       "Fixed-broadband access for a neighbourhood or exchange area."),
    # --- BSS & enterprise IT ----------------------------------------------------------------
    _e("crm", "CRM / self-care portal", D_IT,
       ["crm", "self care", "selfcare", "customer portal", "customer care", "web portal",
        "portal"], (3, 5, 5, 2, 4),
       "Customer personal data, often internet-facing, and the route to SIM-swap fraud."),
    _e("directory", "Active Directory / LDAP", D_IT,
       ["active directory", "domain controller", "ldap", "ad server", "dc server"],
       (4, 4, 2, 5, 2),
       "Authenticates corporate users and often the admins of OSS/BSS systems."),
    _e("database", "Database server", D_IT,
       ["database", "db", "db server", "oracle", "mysql", "postgres", "mssql", "sql server"],
       (4, 4, 2, 3, 3),
       "Role unknown but databases generally hold the data other systems protect."),
    _e("web_server", "Web / application server", D_IT,
       ["web server", "web", "apache", "nginx", "tomcat", "iis", "app server",
        "application server", "weblogic"], (3, 3, 4, 2, 2),
       "Often reachable from less-trusted networks; impact depends on what it fronts."),
    _e("mail", "Mail server", D_IT, ["mail", "exchange", "smtp", "mail server"],
       (2, 4, 4, 2, 2), "Corporate mail; internet-facing."),
    _e("server", "Server (unspecified role)", D_IT,
       ["server", "linux", "windows", "linux server", "windows server", "unix", "vm", "rhel", "centos",
        "ubuntu", "suse", "sles", "oracle linux", "aix", "solaris", "hp ux", "virtual machine", "host"],
       (3, 3, 2, 2, 1),
       "Role unknown, so rated mid-range. A more specific node type will rate it properly."),
    _e("workstation", "Workstation / laptop", D_IT,
       ["workstation", "desktop", "laptop", "endpoint", "client pc"], (1, 2, 3, 2, 1),
       "One user's device."),
    _e("peripheral", "Printer / camera / facility device", D_IT,
       ["printer", "camera", "cctv", "ups", "iot", "pdu", "bms"], (1, 1, 2, 1, 1),
       "No role in service delivery."),
    _e("lab", "Lab / test environment", D_IT,
       ["lab", "testbed", "test bed", "staging", "test environment", "sandbox"],
       (1, 1, 2, 2, 1),
       "No live subscribers. Rated low - raise it if the lab shares credentials or links "
       "with production."),
    # --- Added: more 5G core, emergency alerting, IP services and edge -------------------
    _e("nwdaf", "NWDAF (5G analytics)", D_CORE_CP, ["nwdaf", "network data analytics"],
       (2, 4, 2, 2, 3),
       "Collects per-subscriber analytics from 5G network functions. Loss degrades "
       "optimisation, not service; it holds usage and location data."),
    _e("bsf", "BSF (binding support function)", D_CHARGING, ["bsf", "binding support"],
       (3, 2, 2, 2, 2), "Binds sessions to the right PCF. An outage breaks policy for new "
       "sessions in its pool."),
    _e("cbc", "Cell broadcast centre (public warning)", D_SEC,
       ["cbc", "cbe", "cell broadcast", "pws", "public warning", "etws", "cmas", "eu alert"],
       (5, 1, 2, 4, 5),
       "Sends public-warning messages to every handset in an area. A false alert or a "
       "missed one is a national-safety event and a licence obligation."),
    _e("sms_firewall", "SMS firewall / A2P gateway", D_VAS,
       ["sms firewall", "sms fw", "a2p", "a2p gateway", "sms hub", "smpp gateway"],
       (3, 3, 5, 2, 3),
       "Filters SMS from other operators and A2P aggregators. Faces interconnect and the "
       "internet; bypass enables smishing and SMS fraud at scale."),
    _e("ims_app", "RCS / VoLTE / VoWiFi application servers", D_IMS,
       ["rcs", "joyn", "volte as", "vowifi as", "ip sm gw", "ipsmgw", "scc as"], (3, 3, 3, 2, 2),
       "IMS application services such as RCS messaging and SMS over IP. An outage removes "
       "one service for many subscribers."),
    _e("ivr", "IVR / contact-centre platform", D_IT, ["ivr", "contact centre", "contact center",
                                                       "call centre", "obd"], (2, 3, 3, 1, 2),
       "Customer care self-service; holds caller identities and some account data."),
    _e("dhcp_ipam", "DHCP / IPAM", D_TRANSPORT, ["dhcp", "ipam", "ip address management",
                                                  "infoblox"], (4, 2, 2, 3, 1),
       "Hands addresses to subscribers or network elements. An outage stops new sessions "
       "or new node bring-up for everything it serves."),
    _e("ntp_ptp", "NTP / PTP time servers", D_TRANSPORT, ["ntp server", "ptp grandmaster",
                                                           "grandmaster", "gnss receiver"],
       (4, 1, 2, 3, 2),
       "Time for the network. Bad time breaks TDD radio, certificates and charging records "
       "across many sites."),
    _e("vpn_gw", "Remote-access VPN gateway", D_IT, ["vpn", "vpn gateway", "ssl vpn",
                                                     "remote access", "anyconnect",
                                                     "globalprotect"], (2, 3, 5, 4, 2),
       "The front door for staff and vendors from the internet. Once owned it leads to the "
       "management network."),
    _e("mec", "MEC / edge computing platform", D_CLOUD, ["mec", "edge computing", "edge cloud",
                                                         "multi access edge"], (3, 3, 4, 2, 2),
       "Runs customer and partner workloads next to the user plane. Enterprise tenants can "
       "reach it."),
    _e("iot_platform", "IoT / M2M connectivity platform", D_VAS,
       ["iot platform", "m2m", "m2m platform", "cmp", "connectivity management",
        "jasper", "nb iot platform"], (3, 3, 4, 3, 3),
       "Manages SIMs and sessions for enterprise devices (meters, vehicles). Enterprise "
       "customers log in to it; it can suspend or re-profile many SIMs."),
    _e("cdn_cache", "CDN / content cache", D_TRANSPORT, ["cdn", "content cache", "cache server",
                                                         "transparent cache", "ggc"],
       (2, 1, 4, 1, 1), "Caches video and web content close to users. An outage slows "
       "service; it faces subscribers."),
    _e("wifi", "Wi-Fi controller / hotspot gateway", D_FIXED, ["wlc", "wifi controller",
                                                              "wireless lan controller",
                                                              "hotspot", "captive portal"],
       (2, 3, 4, 2, 2), "Public or enterprise Wi-Fi; customers connect to it directly."),
    _e("satellite_gw", "Satellite ground station / gateway", D_TRANSPORT,
       ["satellite", "teleport", "vsat hub", "ground station"], (3, 1, 3, 3, 3),
       "Backhaul for remote sites. An outage cuts every site behind it."),
    _e("noc_tools", "NOC tools / ticketing / ITSM", D_OSS, ["noc", "itsm", "servicenow",
                                                           "remedy", "ticketing"],
       (2, 3, 2, 3, 1), "Holds topology, credentials in tickets and vendor access workflows."),
    _e("bss", "BSS / CRM / order management", D_IT, ["bss", "order management", "product catalog"], (3, 4, 2, 3, 3),
       "Activates and changes subscriptions; holds customer KYC and account data."),
)

_BUILTIN_BY_ID = {entry.id: entry for entry in BUILTIN_CATALOG}

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_ID_RE = re.compile(r"[^a-z0-9]+")


_ALNUM_RE = re.compile(r"(?<=[a-z])(?=[0-9])|(?<=[0-9])(?=[a-z])")
# Words an inventory often glues to a node type ("MMEPOOL1", "HSSFE"): split them off so the
# node type itself still matches.
_GLUED_SUFFIXES = ("pool", "cluster", "node", "server", "srv", "fe", "be", "gw", "vm", "prod",
                   "dr", "ha", "primary", "secondary", "site", "core", "app", "db", "lb", "mgmt")


def tokenize(text: str | None) -> list[str]:
    """Lower-cased alphanumeric tokens, with letters and digits split apart
    ("HLR01" -> hlr 01, "USN9810" -> usn 9810), so a numbered node still matches its type."""
    raw = text or ""
    out: list[str] = []
    for word in _TOKEN_RE.findall(raw.lower()):
        parts = [p for p in _ALNUM_RE.split(word) if p]
        out.extend(parts)
    return out


def _glued_variants(tokens: list[str], known: set[str]) -> list[str]:
    """Split one glued suffix off a token when what is left is itself a node type:
    "mmepool" -> mme pool, "hssfe" -> hss fe (but "enodb" stays whole)."""
    out: list[str] = []
    for t in tokens:
        for suffix in _GLUED_SUFFIXES:
            if len(t) > len(suffix) + 2 and t.endswith(suffix) and t[: -len(suffix)] in known:
                out.extend([t[: -len(suffix)], suffix])
                break
        else:
            out.append(t)
    return out


def clamp_rating(value) -> int:
    try:
        return max(MIN_RATING, min(MAX_RATING, int(round(float(value)))))
    except (TypeError, ValueError):
        return 3


def normalize_factor_weights(weights: dict | None) -> dict[str, float]:
    """Fills gaps from the defaults and drops unknown keys. An all-zero set would divide by
    zero, so it falls back to the defaults rather than silently rating everything 1."""
    merged = dict(DEFAULT_FACTOR_WEIGHTS)
    for key, value in (weights or {}).items():
        if key in merged:
            try:
                merged[key] = max(0.0, float(value))
            except (TypeError, ValueError):
                continue
    if sum(merged.values()) <= 0:
        return {k: float(v) for k, v in DEFAULT_FACTOR_WEIGHTS.items()}
    return {k: float(v) for k, v in merged.items()}


def normalize_peak_share(value) -> float:
    try:
        return max(0.0, min(1.0, float(value)))
    except (TypeError, ValueError):
        return DEFAULT_PEAK_SHARE


def criticality_from_factors(
    factors: dict[str, int],
    factor_weights: dict[str, float],
    peak_share: float = DEFAULT_PEAK_SHARE,
) -> int:
    """The formula in the module docstring: a blend of the weighted average of the ratings
    and the single highest one, mapped to 1-10. A factor weighted 0 is ignored by both."""
    total = sum(factor_weights.values())
    if total <= 0:
        return 5
    scaled = {
        key: (clamp_rating(factors.get(key, 3)) - 1) / (MAX_RATING - 1) for key in FACTOR_KEYS
    }
    average = sum(factor_weights[key] * scaled[key] for key in FACTOR_KEYS) / total
    peak = max(scaled[key] for key in FACTOR_KEYS if factor_weights[key] > 0)
    blended = (1 - peak_share) * average + peak_share * peak
    return max(1, min(10, round(1 + 9 * blended)))


def slugify(name: str) -> str:
    return _ID_RE.sub("_", name.strip().lower()).strip("_") or "custom"


def normalize_custom_entries(entries: list | None) -> list[dict]:
    """Validates admin-authored node types into the stored shape. Entries without a name or
    without a single usable alias are dropped - they could never match anything."""
    cleaned: list[dict] = []
    seen: set[str] = set()
    for raw in entries or []:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "").strip()
        aliases = [
            " ".join(tokenize(a)) for a in (raw.get("aliases") or []) if tokenize(str(a))
        ]
        if name and not aliases:
            aliases = [" ".join(tokenize(name))]
        if not name or not aliases or not aliases[0]:
            continue
        entry_id = str(raw.get("id") or "").strip() or f"custom_{slugify(name)}"
        if not entry_id.startswith("custom_"):
            entry_id = f"custom_{slugify(entry_id)}"
        if entry_id in seen:
            continue
        seen.add(entry_id)
        factors = raw.get("factors") or {}
        cleaned.append(
            {
                "id": entry_id,
                "name": name[:120],
                "domain": str(raw.get("domain") or "Custom").strip()[:80] or "Custom",
                "aliases": sorted(set(aliases)),
                "factors": {key: clamp_rating(factors.get(key, 3)) for key in FACTOR_KEYS},
                "rationale": str(raw.get("rationale") or "").strip()[:1000],
            }
        )
    return cleaned


def normalize_factor_overrides(overrides: dict | None) -> dict[str, dict[str, int]]:
    """Admin re-ratings of built-in entries, keyed by entry id. Unknown ids and factors that
    merely restate the built-in rating are dropped so the store only holds real changes."""
    cleaned: dict[str, dict[str, int]] = {}
    for entry_id, factors in (overrides or {}).items():
        builtin = _BUILTIN_BY_ID.get(entry_id)
        if builtin is None or not isinstance(factors, dict):
            continue
        base = builtin.factors()
        changed = {
            key: clamp_rating(value)
            for key, value in factors.items()
            if key in base and clamp_rating(value) != base[key]
        }
        if changed:
            cleaned[entry_id] = changed
    return cleaned


def mapping_key(node_type: str | None) -> str:
    """How an inventory node type is keyed in the manual mappings: tokens, lower-cased, so
    "vHSS-FE" and "vhss fe" are the same key."""
    return " ".join(tokenize(node_type))


def normalize_mappings(mappings: dict | None, valid_ids: set[str]) -> dict[str, str]:
    """Manual "this inventory value is that node type" choices. A value mapped to an entry
    that no longer exists (a deleted custom node type) is dropped."""
    cleaned: dict[str, str] = {}
    for value, entry_id in (mappings or {}).items():
        key = mapping_key(value)
        if key and entry_id in valid_ids:
            cleaned[key] = entry_id
    return cleaned


def normalize_profile(profile: dict | None) -> dict:
    profile = profile or {}
    custom = normalize_custom_entries(profile.get("custom_entries"))
    valid_ids = set(_BUILTIN_BY_ID) | {c["id"] for c in custom}
    return {
        "mappings": normalize_mappings(profile.get("mappings"), valid_ids),
        "enabled": bool(profile.get("enabled", True)),
        "factor_weights": normalize_factor_weights(profile.get("factor_weights")),
        "peak_share": normalize_peak_share(profile.get("peak_share", DEFAULT_PEAK_SHARE)),
        "custom_entries": custom,
        "factor_overrides": normalize_factor_overrides(profile.get("factor_overrides")),
    }


@dataclass
class ResolvedEntry:
    """One catalog entry with the profile applied: effective ratings and the resulting weight."""

    id: str
    name: str
    domain: str
    aliases: list[str]
    factors: dict[str, int]
    rationale: str
    criticality: int
    builtin: bool
    overridden: bool = False
    default_factors: dict[str, int] | None = None
    _alias_tokens: list[tuple[str, ...]] = field(default_factory=list, repr=False)


class TelecomCatalog:
    """The catalog as it applies under one stored profile. Built once per scoring run."""

    def __init__(self, profile: dict | None = None):
        self.profile = normalize_profile(profile)
        self.enabled: bool = self.profile["enabled"]
        self.factor_weights: dict[str, float] = self.profile["factor_weights"]
        self.peak_share: float = self.profile["peak_share"]
        overrides = self.profile["factor_overrides"]

        self.entries: list[ResolvedEntry] = []
        # Custom entries go first so that on an exact alias collision the admin's own
        # definition of a node type wins over the built-in one.
        for raw in self.profile["custom_entries"]:
            self.entries.append(self._resolve(
                raw["id"], raw["name"], raw["domain"], raw["aliases"], raw["factors"],
                raw["rationale"], builtin=False,
            ))
        for entry in BUILTIN_CATALOG:
            factors = entry.factors()
            override = overrides.get(entry.id)
            self.entries.append(self._resolve(
                entry.id, entry.name, entry.domain, list(entry.aliases),
                {**factors, **(override or {})}, entry.rationale, builtin=True,
                overridden=bool(override), default_factors=factors,
            ))
        self._by_id: dict[str, ResolvedEntry] = {e.id: e for e in self.entries}

    def _resolve(self, id, name, domain, aliases, factors, rationale, *, builtin,
                 overridden=False, default_factors=None) -> ResolvedEntry:
        return ResolvedEntry(
            id=id, name=name, domain=domain, aliases=list(aliases), factors=dict(factors),
            rationale=rationale,
            criticality=criticality_from_factors(factors, self.factor_weights, self.peak_share),
            builtin=builtin, overridden=overridden, default_factors=default_factors,
            _alias_tokens=[tuple(tokenize(a)) for a in aliases if tokenize(a)],
        )

    def manual_match(self, node_type: str | None) -> ResolvedEntry | None:
        """The entry an admin explicitly mapped this inventory value to, if any."""
        entry_id = self.profile["mappings"].get(mapping_key(node_type))
        return self._by_id.get(entry_id) if entry_id else None

    def suggest(self, node_type: str | None, limit: int = 3) -> list[ResolvedEntry]:
        """Closest entries for a value nothing matched - for "did you mean" in the mapping
        table. Compares against every alias and name, so a typo ("HHS", "eNodB") or a
        vendor spelling ("USN9810") still surfaces the likely node type."""
        key = mapping_key(node_type)
        if not key:
            return []
        scored: dict[str, float] = {}
        compact = key.replace(" ", "")
        for entry in self.entries:
            candidates = [" ".join(a) for a in entry._alias_tokens] + [mapping_key(entry.name)]
            best = 0.0
            for cand in candidates:
                ratio = difflib.SequenceMatcher(None, compact, cand.replace(" ", "")).ratio()
                # A candidate contained in the value (or the reverse) is a strong hint even
                # when the lengths differ a lot: "usn9810" contains "usn".
                c = cand.replace(" ", "")
                if len(c) >= 3 and (c in compact or compact in c):
                    ratio = max(ratio, 0.75)
                best = max(best, ratio)
            if best >= 0.6:
                scored[entry.id] = best
        ranked = sorted(scored, key=lambda i: (-scored[i], -self._by_id[i].criticality))
        return [self._by_id[i] for i in ranked[:limit]]

    def match(self, node_type: str | None) -> ResolvedEntry | None:
        """The catalog entry a free-text node type refers to, or None. A manual mapping wins
        over the automatic match - see module docstring for the automatic rules.
        Memoized per catalog instance (the catalog is immutable once built): listing controls
        or scoring a LOB resolves the same few node types thousands of times."""
        cache = self.__dict__.setdefault("_match_cache", {})
        if node_type in cache:
            return cache[node_type]
        result = self._match_uncached(node_type)
        cache[node_type] = result
        return result

    def _match_uncached(self, node_type: str | None) -> ResolvedEntry | None:
        manual = self.manual_match(node_type)
        if manual is not None:
            return manual
        tokens = tokenize(node_type)
        if not tokens:
            return None
        # vMME / cMME -> also try the token without its virtualisation prefix.
        variants = [tokens]
        stripped = [t[1:] if len(t) > 3 and t[0] in "vc" else t for t in tokens]
        if stripped != tokens:
            variants.append(stripped)
        for v in list(variants):
            glued = _glued_variants(v, self._single_aliases())
            if glued != v:
                variants.append(glued)

        best: tuple | None = None
        best_entry: ResolvedEntry | None = None
        for position, entry in enumerate(self.entries):
            for alias in entry._alias_tokens:
                if not any(_contains_run(variant, alias) for variant in variants):
                    continue
                # Longest alias first (most specific), then more tokens, then an admin's own
                # entry over a built-in one, then the more critical, then list order.
                rank = (
                    sum(len(t) for t in alias), len(alias), not entry.builtin,
                    entry.criticality, -position,
                )
                if best is None or rank > best:
                    best, best_entry = rank, entry
        if best_entry is None:
            # Nothing matched word for word: take a close spelling ("HHS", "eNodB") when it
            # is clearly one node type.
            close = self._close_match(node_type)
            if close is not None:
                return close
        return best_entry

    def _single_aliases(self) -> set[str]:
        known = self.__dict__.get("_single_alias_set")
        if known is None:
            known = {a[0] for e in self.entries for a in e._alias_tokens if len(a) == 1 and len(a[0]) >= 3}
            self.__dict__["_single_alias_set"] = known
        return known

    def _close_match(self, node_type: str | None) -> ResolvedEntry | None:
        key = "".join(tokenize(node_type))
        if len(key) < 3:
            return None
        best, best_entry, second = 0.0, None, 0.0
        for entry in self.entries:
            score = 0.0
            for alias in entry._alias_tokens:
                cand = "".join(alias)
                if len(cand) < 3:
                    continue
                score = max(score, difflib.SequenceMatcher(None, key, cand).ratio())
            if score > best:
                best, best_entry, second = score, entry, best
            elif score > second:
                second = score
        # Confident and unambiguous only: a near-tie between two node types is left for a person.
        if best >= 0.86 and best - second >= 0.08:
            return best_entry
        return None

    def explain(self, entry: ResolvedEntry) -> str:
        ratings = ", ".join(
            f"{FACTOR_LABELS[key].lower()} {entry.factors[key]}/5" for key in FACTOR_KEYS
        )
        return f"telecom catalog: {entry.name} ({entry.domain}) - {ratings}"


def _contains_run(tokens: list[str], run: tuple[str, ...]) -> bool:
    n = len(run)
    if n == 0 or n > len(tokens):
        return False
    return any(tuple(tokens[i:i + n]) == run for i in range(len(tokens) - n + 1))
