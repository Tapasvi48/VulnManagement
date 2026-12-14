/**
 * OWNER: assets area. SBOM components, smart classes, saved queries and query history,
 * LOB upload history and inventory column mappings.
 */
import { createSlice } from "./store";
import { mulberry32, pick, int, chance, sample, daysAgo } from "./rng";
import { assetsSlice, LOBS_SEED, PEOPLE } from "./core";

/* ============================== SBOM ============================== */
export type Ecosystem = "npm" | "maven" | "pypi" | "go" | "deb" | "rpm";
export const ECOSYSTEMS: Ecosystem[] = ["npm", "maven", "pypi", "go", "deb", "rpm"];
export interface SbomComponent {
  id: string;
  name: string;
  version: string;
  ecosystem: Ecosystem;
  purl: string;
  license: string;
  supplier: string;
  /** Vulnerability product name this component maps to (vulnsSlice.product), if any. */
  product?: string;
  /** Version that fixes the known vulnerabilities. */
  fixVersion?: string;
  latestVersion: string;
  direct: boolean;
  assetIds: string[];
  firstSeen: string;
}

type CompSeed = [name: string, version: string, eco: Ecosystem, license: string, supplier: string, product?: string, fix?: string, latest?: string];
const COMPONENTS: CompSeed[] = [
  // maven
  ["org.apache.logging.log4j:log4j-core", "2.14.1", "maven", "Apache-2.0", "Apache Software Foundation", "Log4j", "2.17.1", "2.24.3"],
  ["org.apache.logging.log4j:log4j-api", "2.14.1", "maven", "Apache-2.0", "Apache Software Foundation", undefined, undefined, "2.24.3"],
  ["org.springframework:spring-beans", "5.3.17", "maven", "Apache-2.0", "VMware", "Spring Framework", "5.3.18", "6.2.1"],
  ["org.springframework:spring-webmvc", "5.3.17", "maven", "Apache-2.0", "VMware", "Spring Framework", "5.3.18", "6.2.1"],
  ["org.springframework:spring-web", "6.1.3", "maven", "Apache-2.0", "VMware", "Spring Framework", "6.1.4", "6.2.1"],
  ["org.apache.struts:struts2-core", "6.3.0.1", "maven", "Apache-2.0", "Apache Software Foundation", "Struts", "6.3.0.2", "6.7.0"],
  ["org.apache.commons:commons-text", "1.9", "maven", "Apache-2.0", "Apache Software Foundation", "Commons Text", "1.10.0", "1.13.0"],
  ["org.apache.activemq:activemq-client", "5.18.2", "maven", "Apache-2.0", "Apache Software Foundation", "ActiveMQ", "5.18.3", "6.1.4"],
  ["org.apache.tomcat.embed:tomcat-embed-core", "10.1.30", "maven", "Apache-2.0", "Apache Software Foundation", "Tomcat", "10.1.35", "11.0.2"],
  ["org.apache.zookeeper:zookeeper", "3.8.1", "maven", "Apache-2.0", "Apache Software Foundation", "ZooKeeper", "3.9.1", "3.9.3"],
  ["org.geoserver:gs-main", "2.24.3", "maven", "GPL-2.0", "OSGeo", "GeoServer", "2.25.2", "2.26.1"],
  ["com.fasterxml.jackson.core:jackson-databind", "2.15.2", "maven", "Apache-2.0", "FasterXML", undefined, undefined, "2.18.2"],
  ["com.google.guava:guava", "32.1.2-jre", "maven", "Apache-2.0", "Google", undefined, undefined, "33.4.0-jre"],
  ["io.netty:netty-handler", "4.1.100.Final", "maven", "Apache-2.0", "Netty Project", undefined, undefined, "4.1.116.Final"],
  ["org.slf4j:slf4j-api", "2.0.9", "maven", "MIT", "QOS.ch", undefined, undefined, "2.0.16"],
  ["org.yaml:snakeyaml", "2.0", "maven", "Apache-2.0", "SnakeYAML", undefined, undefined, "2.3"],
  ["org.postgresql:postgresql", "42.6.0", "maven", "BSD-2-Clause", "PostgreSQL Global Development Group", undefined, undefined, "42.7.4"],
  ["com.oracle.database.jdbc:ojdbc8", "21.9.0.0", "maven", "Oracle FUTC", "Oracle", undefined, undefined, "23.6.0.24.10"],
  ["org.hibernate.orm:hibernate-core", "6.2.7.Final", "maven", "LGPL-2.1", "Red Hat", undefined, undefined, "6.6.4.Final"],
  ["org.bouncycastle:bcprov-jdk18on", "1.76", "maven", "MIT", "Legion of the Bouncy Castle", undefined, undefined, "1.79"],
  ["io.grpc:grpc-netty", "1.58.0", "maven", "Apache-2.0", "Google", undefined, undefined, "1.69.0"],
  ["org.apache.kafka:kafka-clients", "3.5.1", "maven", "Apache-2.0", "Apache Software Foundation", undefined, undefined, "3.9.0"],
  ["com.h2database:h2", "2.2.220", "maven", "MPL-2.0", "H2 Group", undefined, undefined, "2.3.232"],
  ["org.eclipse.jetty:jetty-server", "11.0.15", "maven", "EPL-2.0", "Eclipse Foundation", undefined, undefined, "12.0.16"],
  // npm
  ["jquery", "3.4.1", "npm", "MIT", "OpenJS Foundation", "jQuery", "3.5.0", "3.7.1"],
  ["lodash", "4.17.21", "npm", "MIT", "OpenJS Foundation", undefined, undefined, "4.17.21"],
  ["express", "4.18.2", "npm", "MIT", "OpenJS Foundation", undefined, undefined, "4.21.2"],
  ["react", "18.2.0", "npm", "MIT", "Meta", undefined, undefined, "19.0.0"],
  ["react-dom", "18.2.0", "npm", "MIT", "Meta", undefined, undefined, "19.0.0"],
  ["axios", "1.6.0", "npm", "MIT", "Axios", undefined, undefined, "1.7.9"],
  ["moment", "2.29.4", "npm", "MIT", "Moment.js", undefined, undefined, "2.30.1"],
  ["jsonwebtoken", "9.0.0", "npm", "MIT", "Auth0", undefined, undefined, "9.0.2"],
  ["ws", "8.13.0", "npm", "MIT", "ws", undefined, undefined, "8.18.0"],
  ["minimist", "1.2.8", "npm", "MIT", "substack", undefined, undefined, "1.2.8"],
  ["node-fetch", "2.6.9", "npm", "MIT", "node-fetch", undefined, undefined, "3.3.2"],
  ["semver", "7.5.2", "npm", "ISC", "npm", undefined, undefined, "7.6.3"],
  ["chart.js", "4.3.0", "npm", "MIT", "Chart.js", undefined, undefined, "4.4.7"],
  ["webpack", "5.88.2", "npm", "MIT", "OpenJS Foundation", undefined, undefined, "5.97.1"],
  ["socket.io", "4.7.1", "npm", "MIT", "Socket.IO", undefined, undefined, "4.8.1"],
  ["dompurify", "3.0.5", "npm", "MPL-2.0 OR Apache-2.0", "Cure53", undefined, undefined, "3.2.3"],
  ["uuid", "9.0.0", "npm", "MIT", "uuidjs", undefined, undefined, "11.0.3"],
  ["body-parser", "1.20.2", "npm", "MIT", "OpenJS Foundation", undefined, undefined, "1.20.3"],
  ["cookie", "0.5.0", "npm", "MIT", "jshttp", undefined, undefined, "1.0.2"],
  ["tar", "6.1.15", "npm", "ISC", "npm", undefined, undefined, "7.4.3"],
  ["handlebars", "4.7.7", "npm", "MIT", "Handlebars", undefined, undefined, "4.7.8"],
  ["xml2js", "0.5.0", "npm", "MIT", "Leonidas-from-XIV", undefined, undefined, "0.6.2"],
  ["pg", "8.11.1", "npm", "MIT", "brianc", undefined, undefined, "8.13.1"],
  ["redis", "4.6.7", "npm", "MIT", "Redis", undefined, undefined, "4.7.0"],
  ["sharp", "0.32.1", "npm", "Apache-2.0", "lovell", "libwebp", "0.32.6", "0.33.5"],
  // pypi
  ["requests", "2.31.0", "pypi", "Apache-2.0", "Python Software Foundation", undefined, undefined, "2.32.3"],
  ["django", "4.2.4", "pypi", "BSD-3-Clause", "Django Software Foundation", undefined, undefined, "5.1.4"],
  ["flask", "2.3.2", "pypi", "BSD-3-Clause", "Pallets", undefined, undefined, "3.1.0"],
  ["numpy", "1.25.2", "pypi", "BSD-3-Clause", "NumPy", undefined, undefined, "2.2.0"],
  ["pandas", "2.0.3", "pypi", "BSD-3-Clause", "pandas", undefined, undefined, "2.2.3"],
  ["cryptography", "41.0.3", "pypi", "Apache-2.0 OR BSD-3-Clause", "Python Cryptographic Authority", "OpenSSL", "42.0.0", "44.0.0"],
  ["pyyaml", "6.0.1", "pypi", "MIT", "PyYAML", undefined, undefined, "6.0.2"],
  ["urllib3", "1.26.16", "pypi", "MIT", "urllib3", undefined, undefined, "2.2.3"],
  ["jinja2", "3.1.2", "pypi", "BSD-3-Clause", "Pallets", undefined, undefined, "3.1.5"],
  ["paramiko", "3.3.1", "pypi", "LGPL-2.1", "Paramiko", undefined, undefined, "3.5.0"],
  ["boto3", "1.28.25", "pypi", "Apache-2.0", "Amazon Web Services", undefined, undefined, "1.35.80"],
  ["sqlalchemy", "2.0.19", "pypi", "MIT", "SQLAlchemy", undefined, undefined, "2.0.36"],
  ["fastapi", "0.101.0", "pypi", "MIT", "tiangolo", undefined, undefined, "0.115.6"],
  ["pydantic", "2.1.1", "pypi", "MIT", "Pydantic", undefined, undefined, "2.10.3"],
  ["celery", "5.3.1", "pypi", "BSD-3-Clause", "Celery Project", undefined, undefined, "5.4.0"],
  ["openai", "1.3.5", "pypi", "Apache-2.0", "OpenAI", undefined, undefined, "1.57.4"],
  ["anthropic", "0.7.4", "pypi", "MIT", "Anthropic", undefined, undefined, "0.40.0"],
  ["langchain", "0.0.330", "pypi", "MIT", "LangChain", undefined, undefined, "0.3.12"],
  ["pillow", "10.0.0", "pypi", "HPND", "Python Pillow", "libwebp", "10.0.1", "11.0.0"],
  ["setuptools", "68.0.0", "pypi", "MIT", "Python Packaging Authority", undefined, undefined, "75.6.0"],
  // go
  ["golang.org/x/crypto", "v0.28.0", "go", "BSD-3-Clause", "Go Authors", "x/crypto", "v0.31.0", "v0.31.0"],
  ["golang.org/x/net", "v0.17.0", "go", "BSD-3-Clause", "Go Authors", "HTTP/2 servers", "v0.17.1", "v0.33.0"],
  ["google.golang.org/grpc", "v1.58.2", "go", "Apache-2.0", "Google", "HTTP/2 servers", "v1.58.3", "v1.69.0"],
  ["github.com/gin-gonic/gin", "v1.9.1", "go", "MIT", "Gin", undefined, undefined, "v1.10.0"],
  ["github.com/prometheus/client_golang", "v1.16.0", "go", "Apache-2.0", "Prometheus", undefined, undefined, "v1.20.5"],
  ["github.com/spf13/cobra", "v1.7.0", "go", "Apache-2.0", "spf13", undefined, undefined, "v1.8.1"],
  ["k8s.io/client-go", "v0.28.2", "go", "Apache-2.0", "Kubernetes", undefined, undefined, "v0.32.0"],
  ["github.com/aws/aws-sdk-go-v2", "v1.21.0", "go", "Apache-2.0", "Amazon Web Services", undefined, undefined, "v1.32.7"],
  ["github.com/golang-jwt/jwt/v5", "v5.0.0", "go", "MIT", "golang-jwt", undefined, undefined, "v5.2.1"],
  ["go.uber.org/zap", "v1.25.0", "go", "MIT", "Uber", undefined, undefined, "v1.27.0"],
  ["github.com/hashicorp/vault/api", "v1.9.2", "go", "MPL-2.0", "HashiCorp", undefined, undefined, "v1.15.0"],
  ["github.com/redis/go-redis/v9", "v9.1.0", "go", "BSD-2-Clause", "Redis", undefined, undefined, "v9.7.0"],
  ["github.com/stretchr/testify", "v1.8.4", "go", "MIT", "stretchr", undefined, undefined, "v1.10.0"],
  ["github.com/docker/docker", "v24.0.5", "go", "Apache-2.0", "Docker", undefined, undefined, "v27.4.0"],
  // deb
  ["openssl", "3.0.2-0ubuntu1.10", "deb", "Apache-2.0", "Canonical", "OpenSSL", "3.0.2-0ubuntu1.18", "3.0.13-0ubuntu3.4"],
  ["libssl3", "3.0.2-0ubuntu1.10", "deb", "Apache-2.0", "Canonical", "OpenSSL", "3.0.2-0ubuntu1.18", "3.0.13-0ubuntu3.4"],
  ["libcurl4", "7.81.0-1ubuntu1.13", "deb", "curl", "Canonical", "libcurl", "7.81.0-1ubuntu1.14", "8.5.0-2ubuntu10.6"],
  ["curl", "7.81.0-1ubuntu1.13", "deb", "curl", "Canonical", "libcurl", "7.81.0-1ubuntu1.14", "8.5.0-2ubuntu10.6"],
  ["xz-utils", "5.6.0-0.2", "deb", "GPL-2.0", "Debian", "xz-utils", "5.4.5-0.3", "5.6.3-1"],
  ["liblzma5", "5.6.0-0.2", "deb", "Public Domain", "Debian", "xz-utils", "5.4.5-0.3", "5.6.3-1"],
  ["openssh-server", "1:8.9p1-3ubuntu0.6", "deb", "BSD-2-Clause", "Canonical", "OpenSSH", "1:8.9p1-3ubuntu0.10", "1:9.6p1-3ubuntu13.5"],
  ["libwebp7", "1.2.2-2", "deb", "BSD-3-Clause", "Canonical", "libwebp", "1.2.2-2ubuntu0.22.04.2", "1.3.2-0.4build3"],
  ["linux-image-5.15.0-86-generic", "5.15.0-86.96", "deb", "GPL-2.0", "Canonical", "Kernel", "5.15.0-101.111", "6.8.0-51.52"],
  ["apache2", "2.4.52-1ubuntu4.6", "deb", "Apache-2.0", "Canonical", "HTTP Server", "2.4.52-1ubuntu4.10", "2.4.58-1ubuntu8.5"],
  ["python3.10", "3.10.12-1~22.04.2", "deb", "PSF-2.0", "Canonical", "CPython", "3.10.12-1~22.04.3", "3.12.3-1ubuntu0.3"],
  ["bash", "5.1-6ubuntu1", "deb", "GPL-3.0", "Canonical", undefined, undefined, "5.2.21-2ubuntu4"],
  ["coreutils", "8.32-4.1ubuntu1", "deb", "GPL-3.0", "Canonical", undefined, undefined, "9.4-3ubuntu6"],
  ["libc6", "2.35-0ubuntu3.4", "deb", "LGPL-2.1", "Canonical", undefined, undefined, "2.39-0ubuntu8.3"],
  ["systemd", "249.11-0ubuntu3.10", "deb", "LGPL-2.1", "Canonical", undefined, undefined, "255.4-1ubuntu8.4"],
  ["sudo", "1.9.9-1ubuntu2.4", "deb", "ISC", "Canonical", undefined, undefined, "1.9.15p5-3ubuntu5"],
  ["zlib1g", "1:1.2.11.dfsg-2ubuntu9.2", "deb", "Zlib", "Canonical", undefined, undefined, "1:1.3.dfsg-3.1ubuntu2.1"],
  ["git", "1:2.34.1-1ubuntu1.10", "deb", "GPL-2.0", "Canonical", undefined, undefined, "1:2.43.0-1ubuntu7.1"],
  ["nginx", "1.18.0-6ubuntu14.4", "deb", "BSD-2-Clause", "Canonical", undefined, undefined, "1.24.0-2ubuntu7.1"],
  ["snmpd", "5.9.1+dfsg-1ubuntu2.6", "deb", "BSD-3-Clause", "Canonical", undefined, undefined, "5.9.4+dfsg-1.1ubuntu3"],
  // rpm
  ["openssl-libs", "1:1.1.1k-9.el8_7", "rpm", "OpenSSL", "Red Hat", "OpenSSL", "1:1.1.1k-12.el8_9", "1:3.0.7-28.el9_4"],
  ["curl", "7.61.1-30.el8_8.3", "rpm", "curl", "Red Hat", "libcurl", "7.61.1-33.el8", "7.76.1-29.el9_4.1"],
  ["kernel", "4.18.0-477.10.1.el8_8", "rpm", "GPL-2.0", "Red Hat", "Kernel", "4.18.0-513.24.1.el8_9", "5.14.0-503.15.1.el9_5"],
  ["httpd", "2.4.37-56.el8_8", "rpm", "Apache-2.0", "Red Hat", "HTTP Server", "2.4.37-62.el8", "2.4.62-1.el9"],
  ["xz-libs", "5.2.4-4.el8_6", "rpm", "Public Domain", "Red Hat", undefined, undefined, "5.2.5-8.el9_0"],
  ["openssh", "8.0p1-17.el8_7", "rpm", "BSD-2-Clause", "Red Hat", "OpenSSH", "8.0p1-24.el8", "8.7p1-43.el9"],
  ["glibc", "2.28-225.el8", "rpm", "LGPL-2.1", "Red Hat", undefined, undefined, "2.34-125.el9_5.1"],
  ["sudo", "1.9.5p2-1.el8_8", "rpm", "ISC", "Red Hat", undefined, undefined, "1.9.5p2-1.el9_3"],
  ["python39", "3.9.16-1.module+el8.8.0", "rpm", "PSF-2.0", "Red Hat", "CPython", "3.9.18-1.module+el8.9.0", "3.9.19-8.el9_5"],
  ["java-11-openjdk", "11.0.20.0.8-1.el8", "rpm", "GPL-2.0 WITH Classpath-exception-2.0", "Red Hat", undefined, undefined, "11.0.25.0.9-1.el9"],
  ["net-snmp", "5.8-27.el8", "rpm", "BSD-3-Clause", "Red Hat", undefined, undefined, "5.9.1-17.el9"],
  ["bind-libs", "9.11.36-8.el8", "rpm", "MPL-2.0", "Red Hat", undefined, undefined, "9.16.23-24.el9_5"],
  ["postgresql-server", "13.11-1.el8", "rpm", "PostgreSQL", "Red Hat", undefined, undefined, "16.4-1.el9"],
  ["chrony", "4.2-1.el8", "rpm", "GPL-2.0", "Red Hat", undefined, undefined, "4.5-3.el9"],
  ["polkit", "0.115-15.el8", "rpm", "LGPL-2.0", "Red Hat", undefined, undefined, "0.117-13.el9"],
];

function purlFor(c: CompSeed) {
  const [name, version, eco] = c;
  if (eco === "maven") { const [g, a] = name.split(":"); return `pkg:maven/${g}/${a}@${version}`; }
  if (eco === "deb") return `pkg:deb/ubuntu/${name}@${version}`;
  if (eco === "rpm") return `pkg:rpm/redhat/${name}@${version}`;
  if (eco === "go") return `pkg:golang/${name}@${version}`;
  return `pkg:${eco}/${name}@${version}`;
}

function genSbom(): SbomComponent[] {
  const r = mulberry32(4242);
  const assets = assetsSlice.get().filter((a) => a.class === "UnifiedDevice");
  const linux = assets.filter((a) => a.os === "Linux");
  const servers = assets.filter((a) => a.kind !== "workstation");
  if (!assets.length) return [];
  const out: SbomComponent[] = COMPONENTS.map((c, i) => {
    const [name, version, ecosystem, license, supplier, product, fixVersion, latest] = c;
    const pool = ecosystem === "deb" ? linux.filter((a) => /Ubuntu|Bottlerocket|Amazon/.test(a.osVersion ?? "")) : ecosystem === "rpm" ? linux.filter((a) => /RHEL|Oracle|SLES|Wind/.test(a.osVersion ?? "")) : ecosystem === "npm" ? servers.filter((a) => a.lob !== "Core Network") : servers;
    const n = Math.min(pool.length, product ? int(r, 6, 26) : int(r, 2, 34));
    return {
      id: `sb-${String(i + 1).padStart(3, "0")}`,
      name, version, ecosystem, purl: purlFor(c), license, supplier, product, fixVersion,
      latestVersion: latest ?? version, direct: chance(r, ecosystem === "deb" || ecosystem === "rpm" ? 0.3 : 0.55),
      assetIds: sample(r, pool.length ? pool : assets, Math.max(1, n)).map((a) => a.id),
      firstSeen: daysAgo(int(r, 5, 320)),
    };
  });
  // A few older duplicates in other versions, so version drift shows up.
  const extra: [string, string, boolean][] = [["org.apache.logging.log4j:log4j-core", "2.17.1", true], ["org.springframework:spring-beans", "5.3.31", true], ["lodash", "4.17.15", false], ["requests", "2.28.2", false], ["libssl3", "3.0.2-0ubuntu1.18", true], ["jquery", "3.6.0", true], ["golang.org/x/crypto", "v0.31.0", true]];
  for (const [nm, v, fixed] of extra) {
    const base = COMPONENTS.find((c) => c[0] === nm)!;
    const seed: CompSeed = [base[0], v, base[2], base[3], base[4], fixed ? undefined : base[5], fixed ? undefined : base[6], base[7]];
    out.push({
      id: `sb-${String(out.length + 1).padStart(3, "0")}`, name: base[0], version: v, ecosystem: base[2], purl: purlFor(seed), license: base[3], supplier: base[4],
      product: seed[5], fixVersion: seed[6], latestVersion: base[7] ?? v, direct: chance(r, 0.5),
      assetIds: sample(r, servers, int(r, 2, 12)).map((a) => a.id), firstSeen: daysAgo(int(r, 5, 200)),
    });
  }
  return out;
}
/** Live mode: no SBOM until an SBOM source is connected (the demo components are generated). */
export const sbomSlice = createSlice<SbomComponent[]>("sbom", genSbom, { persist: false, live: () => [] });

export const COPYLEFT = /GPL|LGPL|MPL|EPL/;
export function licenseRisk(l: string): "copyleft" | "weak" | "permissive" | "commercial" {
  if (/Oracle|FUTC/.test(l)) return "commercial";
  if (/LGPL|MPL|EPL|Classpath/.test(l)) return "weak";
  if (/GPL/.test(l)) return "copyleft";
  return "permissive";
}

/* ============================== smart classes ============================== */
export type RuleOp = "=" | "!=" | ">" | ">=" | "<" | "<=" | "~=" | "exists" | "missing";
export interface Rule { id: string; prop: string; op: RuleOp; value: string }
export interface SmartClass {
  id: string;
  name: string;
  description: string;
  target: "UnifiedDevice" | "UnifiedIdentity" | "*";
  match: "all" | "any";
  rules: Rule[];
  color: string;
  icon: string;
  owner: string;
  createdAt: string;
  updatedAt: string;
}
export const smartClassesSlice = createSlice<SmartClass[]>("smartClasses", () => [
  { id: "sc-internet", name: "Internet-facing servers", description: "Devices reachable from the internet. Anything here with a KEV vulnerability is an emergency.", target: "UnifiedDevice", match: "all",
    rules: [{ id: "r1", prop: "public", op: "=", value: "true" }, { id: "r2", prop: "kind", op: "!=", value: "workstation" }], color: "#ea580c", icon: "globe", owner: "sam.chen@telecomsec.io", createdAt: daysAgo(120), updatedAt: daysAgo(4) },
  { id: "sc-crown", name: "Crown jewels", description: "Criticality 5 assets: packet core, trading and billing systems the business cannot lose.", target: "UnifiedDevice", match: "all",
    rules: [{ id: "r1", prop: "criticality", op: ">=", value: "5" }], color: "#dc2626", icon: "star", owner: "priya.nair@telecomsec.io", createdAt: daysAgo(160), updatedAt: daysAgo(12) },
  { id: "sc-unmanaged", name: "Unmanaged endpoints", description: "Devices with no EDR or configuration management agent reporting in.", target: "UnifiedDevice", match: "any",
    rules: [{ id: "r1", prop: "managed", op: "=", value: "Unmanaged" }, { id: "r2", prop: "protected", op: "=", value: "Unprotected" }], color: "#6d5ce7", icon: "laptop", owner: "maria.lopez@telecomsec.io", createdAt: daysAgo(90), updatedAt: daysAgo(2) },
  { id: "sc-nomfa", name: "Privileged identities without MFA", description: "Human admins who can sign in with a password alone.", target: "UnifiedIdentity", match: "all",
    rules: [{ id: "r1", prop: "privileged", op: "=", value: "true" }, { id: "r2", prop: "mfa", op: "=", value: "false" }, { id: "r3", prop: "nhi", op: "=", value: "false" }], color: "#db2777", icon: "key", owner: "maria.lopez@telecomsec.io", createdAt: daysAgo(70), updatedAt: daysAgo(9) },
  { id: "sc-ai-nhi", name: "AI non-human identities", description: "Bots, service accounts and keys used by AI platforms and agents.", target: "UnifiedIdentity", match: "all",
    rules: [{ id: "r1", prop: "nhi", op: "=", value: "true" }, { id: "r2", prop: "aiPlatform", op: "exists", value: "" }], color: "#0f766e", icon: "bot", owner: "sam.chen@telecomsec.io", createdAt: daysAgo(30), updatedAt: daysAgo(1) },
  { id: "sc-kev-prod", name: "Production assets with KEV exposure", description: "Production devices carrying at least one open vulnerability from the CISA KEV catalog.", target: "UnifiedDevice", match: "all",
    rules: [{ id: "r1", prop: "environment", op: "=", value: "prod" }, { id: "r2", prop: "kevCount", op: ">", value: "0" }], color: "#2563eb", icon: "flag", owner: "tapasvi@telecomsec.io", createdAt: daysAgo(55), updatedAt: daysAgo(6) },
  { id: "sc-noedr", name: "Critical devices without EDR", description: "Criticality 4 and 5 devices with no EDR agent. They get no control discount, so their vulnerabilities keep full risk.", target: "UnifiedDevice", match: "all",
    rules: [{ id: "r1", prop: "edrInstalled", op: "=", value: "false" }, { id: "r2", prop: "criticality", op: ">=", value: "4" }], color: "#dc2626", icon: "shield", owner: "tapasvi@telecomsec.io", createdAt: daysAgo(14), updatedAt: daysAgo(1) },
  { id: "sc-stale", name: "Legacy operating systems", description: "Hosts on Windows Server 2016, Windows 10 or RHEL 7 that are approaching or past end of support.", target: "UnifiedDevice", match: "any",
    rules: [{ id: "r1", prop: "osVersion", op: "~=", value: "2016" }, { id: "r2", prop: "osVersion", op: "~=", value: "RHEL 7" }, { id: "r3", prop: "osVersion", op: "~=", value: "Windows 10" }], color: "#a16207", icon: "clock", owner: "dan.okafor@telecomsec.io", createdAt: daysAgo(40), updatedAt: daysAgo(20) },
], { live: () => [] });

/* ============================== saved queries + history ============================== */
export interface SavedQuery { id: string; name: string; description: string; query: string; tags: string[]; owner: string; createdAt: string; pinned?: boolean }
export const savedQueriesSlice = createSlice<SavedQuery[]>("savedQueries", () => [
  { id: "q-1", name: "Critical vulns on internet-facing devices", description: "Public devices that carry at least one critical vulnerability.", query: "FIND UnifiedDevice WITH public = true THAT HAS UnifiedVulnerability WITH severity = 'Critical' RETURN displayName, ip, lob, criticality", tags: ["exposure"], owner: "tapasvi@telecomsec.io", createdAt: daysAgo(40), pinned: true },
  { id: "q-2", name: "Crown jewels with KEV vulnerabilities", description: "Criticality 4+ devices with a vulnerability on the CISA KEV list.", query: "FIND UnifiedDevice WITH criticality >= 4 THAT HAS UnifiedVulnerability WITH kev = true AND status != 'resolved' RETURN displayName, lob, owner, kevCount LIMIT 100", tags: ["kev", "crown-jewels"], owner: "priya.nair@telecomsec.io", createdAt: daysAgo(31), pinned: true },
  { id: "q-3", name: "Admins without MFA", description: "Human identities with privileged access and no multi-factor authentication.", query: "FIND UnifiedIdentity WITH privileged = true AND mfa = false AND nhi = false RETURN displayName, email, lob", tags: ["identity"], owner: "maria.lopez@telecomsec.io", createdAt: daysAgo(25) },
  { id: "q-4", name: "AI agents with privileged access", description: "Non-human identities used by AI platforms that hold privileged permissions.", query: "FIND UnifiedIdentity WITH nhi = true AND aiPlatform != null AND privileged = true RETURN displayName, nhiType, aiPlatform, managed", tags: ["ai", "identity"], owner: "sam.chen@telecomsec.io", createdAt: daysAgo(12) },
  { id: "q-5", name: "Log4Shell exposure", description: "Every device affected by CVE-2021-44228.", query: "FIND UnifiedDevice THAT HAS UnifiedVulnerability WITH cve = 'CVE-2021-44228' RETURN displayName, ip, os, lob, owner", tags: ["log4j"], owner: "tapasvi@telecomsec.io", createdAt: daysAgo(60) },
  { id: "q-6", name: "Unmanaged production devices", description: "Production devices with no management agent.", query: "FIND UnifiedDevice WITH managed = 'Unmanaged' AND environment = 'prod' RETURN displayName, os, osVersion, lob, lastSeen", tags: ["hygiene"], owner: "dan.okafor@telecomsec.io", createdAt: daysAgo(18) },
  { id: "q-7", name: "High-risk open vulnerabilities", description: "Open vulnerabilities whose live risk score is 80 or more (out of 100).", query: "FIND UnifiedVulnerability WITH risk >= 80 AND status != 'resolved' RETURN cve, title, severity, risk, assetCount LIMIT 50", tags: ["risk"], owner: "tapasvi@telecomsec.io", createdAt: daysAgo(8) },
  { id: "q-9", name: "Critical devices without EDR", description: "Criticality 4+ devices with no EDR agent reporting.", query: "FIND UnifiedDevice WITH edrInstalled = false AND criticality >= 4 RETURN displayName, nodeType, oem, lob, hostType, openVulnCount, maxRisk", tags: ["edr", "hygiene"], owner: "tapasvi@telecomsec.io", createdAt: daysAgo(3), pinned: true },
  { id: "q-10", name: "Assets sharing an IP (kept separate)", description: "Devices whose IP is also reported by another asset: VMs on their KVM host's IP, or private ranges reused across lines of business. They are never merged.", query: "FIND UnifiedDevice WITH sharedIpCount > 0 RETURN displayName, ip, lob, hostType, hypervisor, identityKey", tags: ["identity"], owner: "tapasvi@telecomsec.io", createdAt: daysAgo(2) },
  { id: "q-8", name: "Windows servers in Enterprise IT", description: "Inventory of Windows Server hosts in Enterprise IT.", query: "FIND UnifiedDevice WITH osVersion ~= 'Windows Server' AND lob = 'Enterprise IT' RETURN displayName, osVersion, ip, managed", tags: ["inventory"], owner: "maria.lopez@telecomsec.io", createdAt: daysAgo(5) },
], { live: () => [] });
export interface QueryRun { id: string; query: string; at: string; count: number; ms: number; ok: boolean }
export const queryHistorySlice = createSlice<QueryRun[]>("queryHistory", () => [
  { id: "h-1", query: "FIND UnifiedDevice WITH public = true AND criticality >= 4 THAT HAS UnifiedVulnerability WITH severity = 'Critical' RETURN displayName, ip LIMIT 50", at: daysAgo(0.2), count: 9, ms: 4, ok: true },
  { id: "h-2", query: "FIND UnifiedIdentity WITH nhi = true AND aiPlatform = 'OpenAI'", at: daysAgo(1.1), count: 6, ms: 2, ok: true },
], { live: () => [] });

/* ============================== LOB uploads + inventory mapping ============================== */
export interface UploadRecord {
  id: string;
  lobId: string;
  fileName: string;
  kind: "scan" | "inventory";
  format: "nessus" | "csv" | "xlsx";
  sizeBytes: number;
  uploadedAt: string;
  uploadedBy: string;
  status: "completed" | "awaiting_mapping" | "mapped" | "failed";
  hosts: number;
  findings: number;
  newVulns: number;
  /** Inventory uploads: detected header columns and up to 500 parsed rows. */
  columns?: string[];
  rows?: string[][];
  matched?: number;
  note?: string;
}
export const INVENTORY_FIELDS: { key: string; label: string; hint: string }[] = [
  { key: "nodeType", label: "Node type", hint: "MME, SGW, eNodeB, web server…" },
  { key: "owner", label: "Owner", hint: "Owner email or name" },
  { key: "criticality", label: "Criticality", hint: "1 (low) to 5 (crown jewel)" },
  { key: "oem", label: "Hardware OEM", hint: "Ericsson, Nokia, Cisco…" },
  { key: "appOem", label: "Application OEM", hint: "Vendor of the software stack" },
  { key: "environment", label: "Environment", hint: "prod, uat or dev" },
  { key: "region", label: "Region / site", hint: "Data centre or cloud region" },
  { key: "domain", label: "Domain", hint: "Network domain or circle" },
];
export interface InventoryMapping {
  lobId: string;
  uploadId?: string;
  hostIdColumn: string;
  hostIdField: "hostname" | "ip" | "deviceId";
  fields: Record<string, string>;   // inventory field key -> column name
  updatedAt: string;
  appliedAt?: string;
}

function seedUploads(): UploadRecord[] {
  const r = mulberry32(777);
  const assets = assetsSlice.get();
  const out: UploadRecord[] = [];
  let n = 0;
  for (const l of LOBS_SEED) {
    const lobAssets = assets.filter((a) => a.lob === l.name && a.class === "UnifiedDevice");
    for (let i = 0; i < 3; i++) {
      n++;
      const hosts = Math.min(lobAssets.length, int(r, 12, 42));
      out.push({ id: `up-${n}`, lobId: l.id, fileName: `${l.id.replace("lob-", "")}-${pick(r, ["weekly", "monthly", "adhoc"])}-scan-${String(int(r, 1, 28)).padStart(2, "0")}.nessus`, kind: "scan", format: "nessus", sizeBytes: int(r, 900_000, 18_000_000),
        uploadedAt: daysAgo(i * 9 + int(r, 1, 6)), uploadedBy: pick(r, PEOPLE)[1], status: "completed", hosts, findings: hosts * int(r, 4, 14), newVulns: int(r, 0, 9) });
    }
    n++;
    const cols = ["Hostname", "IP Address", "Node Type", "Owner Email", "Business Criticality", "Hardware Vendor", "Software Vendor", "Env", "Site", "Circle"];
    const rows = lobAssets.slice(0, 40).map((a) => [a.hostname ?? a.displayName, a.ip ?? "", a.nodeType ?? (a.kind === "workstation" ? "Workstation" : "Server"), a.owner ?? "", String(a.criticality), a.oem ?? "", pick(r, ["Oracle", "SAP", "Amdocs", "In-house", "Microsoft"]), a.environment, a.region, pick(r, ["North", "South", "West", "East"])]);
    out.push({ id: `up-${n}`, lobId: l.id, fileName: `${l.id.replace("lob-", "")}-cmdb-export.csv`, kind: "inventory", format: "csv", sizeBytes: 4_000 + rows.length * 120, uploadedAt: daysAgo(int(r, 2, 40)), uploadedBy: l.owner,
      status: l.id === "lob-cloud" ? "awaiting_mapping" : "mapped", hosts: rows.length, findings: 0, newVulns: 0, columns: cols, rows, matched: l.id === "lob-cloud" ? undefined : rows.length });
  }
  return out.sort((a, b) => b.uploadedAt.localeCompare(a.uploadedAt));
}
export const uploadsSlice = createSlice<UploadRecord[]>("lobUploads", seedUploads, { live: () => [] });

export const inventoryMappingsSlice = createSlice<InventoryMapping[]>("inventoryMappings", () =>
  LOBS_SEED.filter((l) => l.id !== "lob-cloud").map((l) => ({
    lobId: l.id, hostIdColumn: "Hostname", hostIdField: "hostname" as const,
    fields: { nodeType: "Node Type", owner: "Owner Email", criticality: "Business Criticality", oem: "Hardware Vendor", appOem: "Software Vendor", environment: "Env", region: "Site", domain: "Circle" },
    updatedAt: daysAgo(20), appliedAt: daysAgo(20),
  })), { live: () => [] });

/** Query handed to the search console by other pages ("Open as query"); the console runs it on open. */
export const searchDraftSlice = createSlice<{ query: string; at: number } | null>("searchDraft", () => null, { live: "shared" });
export function openInSearch(query: string, navigate: (to: string) => void) {
  searchDraftSlice.set({ query, at: Date.now() });
  navigate("/search");
}
