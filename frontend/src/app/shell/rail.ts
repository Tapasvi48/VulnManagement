/** The left rail's destinations, shared by the shell and the command palette. */
export interface RailItem { label: string; to: string; icon: string; match: string[]; tour?: string }
export const RAIL: RailItem[] = [
  { label: "Home", to: "/", icon: "home", match: ["/"] },
  { label: "Dashboards", to: "/insights", icon: "grid", match: ["/insights"] },
  { label: "Assets", to: "/assets", icon: "compass", match: ["/assets"] },
  { label: "Search", to: "/search", icon: "search", match: ["/search"] },
  { label: "Alerts", to: "/alerts", icon: "bell", match: ["/alerts"] },
  { label: "Compliance", to: "/compliance", icon: "file", match: ["/compliance"] },
  { label: "Vulnerabilities", to: "/vulnerabilities", icon: "alert", match: ["/vulnerabilities"], tour: "rail-vulns" },
  { label: "Remediation", to: "/remediation", icon: "checkCircle", match: ["/remediation"], tour: "rail-remediation" },
  { label: "Lines of business", to: "/lobs", icon: "building", match: ["/lobs"] },
  { label: "Integrations", to: "/integrations", icon: "flow", match: ["/integrations"] },
  { label: "AI ASM", to: "/ai-asm", icon: "bot", match: ["/ai-asm"] },
];
