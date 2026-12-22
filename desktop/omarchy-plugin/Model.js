// SPDX-License-Identifier: Apache-2.0

var kMaxText = 64
var kMaxItems = 12

function safeText(value, maxLen) {
  var s = typeof value === "string" ? value.slice(0, maxLen || kMaxText) : ""
  return s.replace(/[<>]/g, "")
}

function num(value, fallback) {
  return typeof value === "number" && isFinite(value) ? value : (fallback || 0)
}

function parse(raw, maxBytes) {
  var text = String(raw || "")
  if (text.length === 0 || text.length > (maxBytes || 256 * 1024)) return null
  try {
    var obj = JSON.parse(text)
    return obj && typeof obj === "object" && !Array.isArray(obj) ? obj : null
  } catch (e) {
    return null
  }
}

function status(parsed) {
  if (!parsed || typeof parsed.summary !== "object" || parsed.summary === null) return null
  var s = parsed.summary
  var n = parsed.node && typeof parsed.node === "object" ? parsed.node : {}
  var q = parsed.queue && typeof parsed.queue === "object" ? parsed.queue : {}
  var c = parsed.consensus && typeof parsed.consensus === "object" ? parsed.consensus : {}
  var mounts = []
  if (Array.isArray(parsed.nfs_mounts)) {
    for (var i = 0; i < parsed.nfs_mounts.length && mounts.length < kMaxItems; i++) {
      var m = parsed.nfs_mounts[i]
      if (!m || typeof m !== "object") continue
      mounts.push({
        name: safeText(m.name),
        transport: safeText(m.transport || "unmounted", 16),
        mounted: m.mounted === true
      })
    }
  }
  return {
    online: parsed.online === true,
    error: safeText(parsed.error, 160),
    endpointName: safeText(parsed.endpoint_name || "local"),
    endpointUrl: safeText(parsed.endpoint_url, 128),
    level: safeText(s.level || "offline", 16),
    nodeName: safeText(s.node_name || "local"),
    runningJobs: Math.max(0, Math.round(num(s.running_jobs, 0))),
    pendingJobs: Math.max(0, Math.round(num(s.pending_jobs, 0))),
    runningVms: Math.max(0, Math.round(num(s.running_vms, 0))),
    totalVms: Math.max(0, Math.round(num(s.total_vms, 0))),
    claimedGib: Math.max(0, num(s.claimed_gib, 0)),
    usableGib: Math.max(0, num(s.usable_gib, 0)),
    lending: n.lending === true,
    cordoned: n.cordoned === true,
    halted: safeText(q.halted, 64),
    consensusEnabled: c.enabled === true,
    leader: c.leader === true,
    mounts: mounts
  }
}

function inkOn(hex) {
  function linear(v) { return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4) }
  var r = parseInt(hex.slice(1, 3), 16) / 255
  var g = parseInt(hex.slice(3, 5), 16) / 255
  var b = parseInt(hex.slice(5, 7), 16) / 255
  var luminance = 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
  return luminance > 0.179 ? "black" : "white"
}

function palette(toml) {
  var c = {
    background: "#0e0e10",
    lighter_background: "#18181b",
    foreground: "#e6e6e6",
    dark_foreground: "#7a7a80",
    light_foreground: "#b8b8bc",
    selection: "#2a2a30",
    muted: "#34343a",
    red: "#e06c75",
    yellow: "#e5c07b",
    accent: "#FFD60A"
  }
  var re = /^\s*([a-z_]+)\s*=\s*["']?(#[0-9a-fA-F]{6})["']?/gm
  var m
  var text = String(toml || "").slice(0, 64 * 1024)
  while ((m = re.exec(text)) !== null) {
    if (Object.prototype.hasOwnProperty.call(c, m[1])) c[m[1]] = m[2]
  }
  return {
    background: c.background,
    surface: c.lighter_background,
    foreground: c.foreground,
    dim: c.dark_foreground,
    soft: c.light_foreground,
    selection: c.selection,
    muted: c.muted,
    danger: c.red,
    warning: c.yellow,
    accent: c.accent,
    accentForeground: inkOn(c.accent)
  }
}
