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

// at puts the peer's prefix in front of a daemon path. The peers list itself and anything that
// is not an API path stay as they are.
export function at(path: string): string {
  if (!viewing || !path.startsWith("/v1/") || path.startsWith("/v1/peers")) return path;
  return `/v1/peers/${encodeURIComponent(viewing)}${path}`;
}

// switchMachine shows another machine: "" for this one. The hash (the screen) stays, except a
// job's own page, which belongs to the machine it was on.
export function switchMachine(name: string) {
  const url = new URL(location.href);
  if (name && NAME.test(name)) url.searchParams.set("machine", name);
  else url.searchParams.delete("machine");
  if (url.hash.startsWith("#/job/") || url.hash === "#/machines") url.hash = "#/";
  location.assign(url.toString());
}

// memberJobHref: a cluster member's job, shown through this daemon's peer proxy (a head's
// members are its peers).
export function memberJobHref(member: string, id: string): string {
  return `${location.pathname}?machine=${encodeURIComponent(member)}#/job/${encodeURIComponent(id)}`;
}
