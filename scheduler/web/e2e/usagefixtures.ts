// Made-up reports for the Usage tab's screenshots: the page is given these instead of a
// daemon's own numbers, so that every state can be looked at (approximate records, down time,
// no records, energy). The names and hours are invented.

const H = 3600;

export interface DayIn {
  busy: number; // hours
  idle: number;
  down?: number;
  approxBusy?: number; // of busy
  approxIdle?: number; // of idle
  approxDown?: number; // of down
  bg?: number; // background busy hours (two slots)
  wh?: number | null; // the machine's energy that day, in Wh
  partial?: boolean;
}

function laneStat(lane: string, slots: number, wall: number, d: { busy: number; idle: number; down: number; ab: number; ai: number; ad: number }) {
  const unrec = Math.max(0, wall - d.busy - d.idle - d.down);
  const reasons: Record<string, number> = d.idle > 0 ? { idle_empty: d.idle * 0.85, idle_paused: d.idle * 0.1, idle_unknown: d.idle * 0.05 } : {};
  return {
    machine: "bench-1", lane, slots, wall_s: wall, busy_s: d.busy, paused_hold_s: 0, wait_resource_s: 0, idle_s: d.idle, idle_by_reason: reasons,
    down_s: d.down, unrecorded_s: unrec, approx_busy_s: d.ab, approx_idle_s: d.ai, approx_down_s: d.ad,
    utilization: wall > 0 ? d.busy / wall : null, utilization_active: d.busy + d.idle > 0 ? d.busy / (d.busy + d.idle) : null,
  };
}

const addDays = (date: string, n: number) => new Date(Date.UTC(+date.slice(0, 4), +date.slice(5, 7) - 1, +date.slice(8, 10) + n)).toISOString().slice(0, 10);

export function report(first: string, days: DayIn[], opts: { energy?: boolean; today?: string } = {}) {
  const sum = (a: number[]) => a.reduce((x, y) => x + y, 0);
  const dayList = days.map((d, i) => {
    const date = addDays(first, i);
    const main = laneStat("main", 1, 24 * H, { busy: (d.busy) * H, idle: d.idle * H, down: (d.down ?? 0) * H, ab: (d.approxBusy ?? 0) * H, ai: (d.approxIdle ?? 0) * H, ad: (d.approxDown ?? 0) * H });
    const bgBusy = (d.bg ?? 0) * H;
    const bg = laneStat("background", 2, 48 * H, { busy: bgBusy, idle: Math.max(0, 48 * H - bgBusy - (d.down ?? 0) * 2 * H - main.unrecorded_s * 2), down: (d.down ?? 0) * 2 * H, ab: 0, ai: 0, ad: 0 });
    return { start: date, end: date, lanes: [main, bg], energy: opts.energy ? [{ machine: "bench-1", wh: d.wh === undefined ? d.busy * 310 + d.idle * 95 : d.wh, partial: !!d.partial }] : [] };
  });
  const total = (lane: number) => {
    const ls = dayList.map((d) => d.lanes[lane]);
    const t = (k: keyof typeof ls[0]) => sum(ls.map((l) => l[k] as number));
    const busy = t("busy_s"), idle = t("idle_s");
    const reasons: Record<string, number> = {};
    for (const l of ls) for (const [k, v] of Object.entries(l.idle_by_reason)) reasons[k] = (reasons[k] ?? 0) + v;
    return { ...ls[0], wall_s: t("wall_s"), busy_s: busy, idle_s: idle, idle_by_reason: reasons, down_s: t("down_s"), unrecorded_s: t("unrecorded_s"),
      approx_busy_s: t("approx_busy_s"), approx_idle_s: t("approx_idle_s"), approx_down_s: t("approx_down_s"),
      utilization: t("wall_s") > 0 ? busy / t("wall_s") : null, utilization_active: busy + idle > 0 ? busy / (busy + idle) : null };
  };
  const mainTotal = total(0), bgTotal = total(1);
  const weeks = [] as any[];
  for (const d of dayList) {
    const wd = new Date(d.start + "T00:00:00Z").getUTCDay();
    if (weeks.length === 0 || wd === 1) weeks.push({ start: d.start, end: d.end, days: [d] });
    else { weeks[weeks.length - 1].end = d.end; weeks[weeks.length - 1].days.push(d); }
  }
  const weekList = weeks.map((w) => {
    const l = w.days.map((d: any) => d.lanes[0]);
    const t = (k: string) => sum(l.map((x: any) => x[k]));
    const busy = t("busy_s"), idle = t("idle_s");
    const main = { ...l[0], wall_s: t("wall_s"), busy_s: busy, idle_s: idle, down_s: t("down_s"), unrecorded_s: t("unrecorded_s"), approx_busy_s: t("approx_busy_s"), approx_idle_s: t("approx_idle_s"), approx_down_s: t("approx_down_s"),
      utilization: t("wall_s") > 0 ? busy / t("wall_s") : null, utilization_active: busy + idle > 0 ? busy / (busy + idle) : null };
    const wh = w.days.map((d: any) => d.energy[0]?.wh).filter((x: any) => x != null);
    return { start: w.start, end: w.end, lanes: [main], energy: opts.energy ? [{ machine: "bench-1", wh: wh.length ? sum(wh) : null, partial: w.days.some((d: any) => d.energy[0]?.partial) }] : [] };
  });
  const busyMain = mainTotal.busy_s, busyBg = bgTotal.busy_s;
  const share = (f: number, name: string, over = 0) => ({ name, busy_s: (busyMain + busyBg) * f, main_s: busyMain * f, background_s: busyBg * f, approx_s: ((mainTotal.approx_busy_s) * f), energy_wh: opts.energy ? busyMain * f / H * 310 : null, energy_partial: !!opts.energy && over > 0, energy_unknown_s: over });
  const to = addDays(first, days.length);
  const today = opts.today ?? addDays(first, days.length - 1);
  return {
    timezone: "Pacific/Auckland", from: `${first}T00:00:00.000+13:00`, to: `${to}T00:00:00.000+13:00`, now: `${today}T15:30:00.000+13:00`, machines: ["bench-1"],
    days: dayList, weeks: weekList, total: [mainTotal, bgTotal],
    energy: opts.energy ? [{ machine: "bench-1", wh: sum(dayList.map((d) => d.energy[0].wh as number)), partial: dayList.some((d) => d.energy[0].partial) }] : [],
    by_owner: [share(0.46, "alice"), share(0.31, "bob"), share(0.14, "carol", 1800), share(0.09, "overhead")].map((g, i) => (i === 3 ? { ...g, energy_wh: opts.energy ? g.energy_wh : null } : g)),
    by_kind: [share(0.52, "speed"), share(0.27, "quality"), share(0.12, "other"), share(0.09, "overhead")],
  };
}

export function idleStretches(first: string, ones: { day: number; from: string; to: string; kind: string; approx?: boolean }[]) {
  const iv = ones.map((o, i) => {
    const d = addDays(first, o.day);
    const a = new Date(`${d}T${o.from}:00+13:00`).getTime();
    const b = new Date(`${d}T${o.to}:00+13:00`).getTime();
    return { id: i + 1, machine: "bench-1", lane: "main", slot: 0, class: "idle", kind: o.kind, job_id: "", owner: "", start_local: `${d}T${o.from}:00.000+13:00`, end_local: `${d}T${o.to}:00.000+13:00`,
      seconds: (b - a) / 1000, open: false, source: o.approx ? "backfill" : "live", approx: !!o.approx, approx_reason: o.approx ? "backfill: no job record says what the lane did, or whether the daemon was running" : "" };
  });
  return { timezone: "Pacific/Auckland", intervals: iv };
}

export const scenes = {
  // seven ordinary days
  week: () => ({
    sum: report("2026-03-03", [{ busy: 15.2, idle: 8.8, bg: 21 }, { busy: 18.6, idle: 5.4, bg: 30 }, { busy: 21.9, idle: 2.1, bg: 12 }, { busy: 9.4, idle: 14.6, bg: 4 },
      { busy: 0.8, idle: 23.2 }, { busy: 3.1, idle: 20.9, bg: 8 }, { busy: 12.5, idle: 6.5, bg: 16 }].map((d, i) => (i === 6 ? { ...d, idle: 6.5 } : d)), { today: "2026-03-09" }),
    idle: idleStretches("2026-03-03", [{ day: 4, from: "00:00", to: "23:59", kind: "idle_empty" }, { day: 5, from: "04:10", to: "17:45", kind: "idle_empty" }, { day: 3, from: "09:30", to: "18:40", kind: "idle_paused" },
      { day: 0, from: "13:05", to: "17:20", kind: "idle_empty" }, { day: 2, from: "22:15", to: "23:59", kind: "idle_reserved" }]),
  }),
  // two weeks, the first five days rebuilt from job records
  approx: () => ({
    sum: report("2026-02-24", [
      { busy: 6.1, idle: 4.0, approxBusy: 6.1, approxIdle: 4.0, bg: 3 }, { busy: 11.4, idle: 12.6, approxBusy: 11.4, approxIdle: 12.6, bg: 9 }, { busy: 13.3, idle: 10.7, approxBusy: 13.3, approxIdle: 10.7 },
      { busy: 8.0, idle: 16.0, approxBusy: 8.0, approxIdle: 16.0, bg: 5 }, { busy: 17.2, idle: 6.8, approxBusy: 17.2, approxIdle: 6.8, bg: 14 },
      { busy: 16.4, idle: 7.6, bg: 20 }, { busy: 19.0, idle: 5.0, bg: 18 }, { busy: 20.8, idle: 2.7, down: 0.5, approxDown: 0.5, approxBusy: 0.4, bg: 22 }, { busy: 14.2, idle: 9.8 }, { busy: 10.6, idle: 13.4, bg: 7 },
      { busy: 2.2, idle: 21.8 }, { busy: 0, idle: 24 }, { busy: 17.9, idle: 6.1, bg: 11 }, { busy: 9.3, idle: 6.2, bg: 6 },
    ].map((d, i) => (i === 0 ? { ...d } : d)), { today: "2026-03-09" }),
    idle: idleStretches("2026-02-24", [{ day: 1, from: "02:00", to: "14:30", kind: "idle_unknown", approx: true }, { day: 3, from: "00:00", to: "16:00", kind: "idle_unknown", approx: true }, { day: 11, from: "00:00", to: "23:59", kind: "idle_empty" },
      { day: 10, from: "05:20", to: "23:59", kind: "idle_empty" }, { day: 8, from: "10:00", to: "19:50", kind: "idle_halted" }]),
  }),
  // nothing recorded
  empty: () => ({ sum: report("2026-03-03", [{ busy: 0, idle: 0 }, { busy: 0, idle: 0 }, { busy: 0, idle: 0 }, { busy: 0, idle: 0 }, { busy: 0, idle: 0 }, { busy: 0, idle: 0 }, { busy: 0, idle: 0 }], { today: "2026-03-09" }), idle: idleStretches("2026-03-03", []) }),
  // the daemon was down for hours, and a crash left an approximate end
  down: () => ({
    sum: report("2026-03-03", [{ busy: 14.0, idle: 10.0, bg: 10 }, { busy: 8.4, idle: 1.6, down: 14.0, approxDown: 0.3, approxBusy: 0.3, bg: 2 }, { busy: 0, idle: 0, down: 24.0 }, { busy: 2.1, idle: 5.9, down: 16.0, bg: 1 },
      { busy: 19.5, idle: 4.5, bg: 23 }, { busy: 17.1, idle: 6.9, bg: 15 }, { busy: 11.0, idle: 4.0, down: 0, bg: 9 }], { today: "2026-03-09" }),
    idle: idleStretches("2026-03-03", [{ day: 0, from: "01:15", to: "11:00", kind: "idle_empty" }, { day: 3, from: "00:20", to: "03:50", kind: "idle_empty" }, { day: 5, from: "21:00", to: "23:59", kind: "idle_halted" }]),
  }),
  // with the machine's energy counter: one day short of a reading at one end
  energy: () => ({
    sum: report("2026-03-03", [{ busy: 15.2, idle: 8.8, bg: 21 }, { busy: 18.6, idle: 5.4, bg: 30 }, { busy: 21.9, idle: 2.1, bg: 12, partial: true }, { busy: 9.4, idle: 14.6, bg: 4 },
      { busy: 0.8, idle: 23.2, wh: 2290 }, { busy: 3.1, idle: 20.9, bg: 8, wh: null }, { busy: 12.5, idle: 6.5, bg: 16, partial: true }], { energy: true, today: "2026-03-09" }),
    idle: idleStretches("2026-03-03", [{ day: 4, from: "00:00", to: "23:59", kind: "idle_empty" }, { day: 5, from: "04:10", to: "17:45", kind: "idle_empty" }]),
  }),
};
