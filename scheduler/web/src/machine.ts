// Which machine this page shows. The page is served by one daemon (this machine) and can show
// a peer's queue through it: the daemon forwards /v1/peers/NAME/v1/... to the peer, so the
// browser only ever talks to one address (no CORS) and a peer's address stays in the daemon's
// configuration. The choice is the address's ?machine=NAME and lasts for the life of the page:
// switching loads the page again, so nothing of the other machine's data is left on screen.
const NAME = /^[a-z0-9][a-z0-9-]{0,39}$/;

function chosen(): string {
  const n = new URLSearchParams(location.search).get("machine") ?? "";
  return NAME.test(n) ? n : "";
}

// "" is this daemon's own machine.
export const viewing = chosen();

let customPrefix = "";

// setApiPrefix overrides the URL prefix used for daemon API requests (used by the Scope host).
export function setApiPrefix(prefix: string) {
  customPrefix = prefix.replace(/\/+$/, "");
}

// apiPrefix returns the path prefix for Nexus API requests (/forts/<fort>/api/nexus when mounted
// under Scope, or "" when served standalone).
export function apiPrefix(): string {
  if (customPrefix) return customPrefix;
  const match = location.pathname.match(/^\/forts\/([^/]+)/);
  if (match) return `/forts/${match[1]}/api/nexus`;
  return "";
}

// apiHref prepends the active API prefix for host-relative paths that bypass peer forwarding.
export function apiHref(path: string): string {
  if (!path.startsWith("/v1/")) return path;
  return `${apiPrefix()}${path}`;
}

// at puts the API prefix and (when viewing a peer) the peer's prefix in front of a daemon path.
// The peers list itself and anything that is not an API path stay without the peer prefix.
export function at(path: string): string {
  if (!path.startsWith("/v1/")) return path;
  const prefix = apiPrefix();
  if (!viewing || path.startsWith("/v1/peers")) return `${prefix}${path}`;
  return `${prefix}/v1/peers/${encodeURIComponent(viewing)}${path}`;
}

// fortBase is the /forts/<fort>/nexus prefix the address is under (Nexus mounted in Scope), or "".
function fortBase(): string {
  return location.pathname.match(/^(\/forts\/[^/]+\/nexus)(?:\/|$)/)?.[1] ?? "";
}

// switchMachine shows another machine: "" for this one. The screen stays, except a job's own
// page and the machines list, which belong to the machine they were on.
export function switchMachine(name: string) {
  const url = new URL(location.href);
  if (name && NAME.test(name)) url.searchParams.set("machine", name);
  else url.searchParams.delete("machine");
  const base = fortBase();
  if (base) {
    const sub = url.pathname.slice(base.length);
    if (sub.startsWith("/job/") || sub === "/machines" || url.hash.startsWith("#/job/") || url.hash === "#/machines") url.pathname = base;
    url.hash = "";
  } else if (url.hash.startsWith("#/job/") || url.hash === "#/machines") url.hash = "#/";
  location.assign(url.toString());
}

// memberJobHref: a cluster member's job, shown through this daemon's peer proxy (a head's
// members are its peers).
export function memberJobHref(member: string, id: string): string {
  const base = fortBase();
  if (base) return `${base}/job/${encodeURIComponent(id)}?machine=${encodeURIComponent(member)}`;
  return `${location.pathname}?machine=${encodeURIComponent(member)}#/job/${encodeURIComponent(id)}`;
}
