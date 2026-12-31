import { For, Show, createEffect, createSignal } from "solid-js";
import { api, ApiError, type UsageEnergy, type UsageGroup, type UsageInterval, type UsageLaneStat, type UsagePeriod, type UsageSummary } from "./api";
import { seq } from "./store";
import { duration, hours, kwh, percent, usageKind } from "./format";
import { Empty, Icons, PageHead, Panel, listen } from "./ui";

const [summary, setSummary] = createSignal<UsageSummary | null>(null);
const [idle, setIdle] = createSignal<UsageInterval[]>([]);
const [range, setRange] = createSignal({ from: "", to: "" });
const [machine, setMachine] = createSignal("");
const [problem, setProblem] = createSignal("");

const localTime = (iso: string) => iso.slice(0, 16).replace("T", " ");
const addDays = (date: string, n: number) => new Date(Date.UTC(+date.slice(0, 4), +date.slice(5, 7) - 1, +date.slice(8, 10) + n)).toISOString().slice(0, 10);
const laneOf = (lanes: UsageLaneStat[] | undefined, lane: string, mach: string) => (lanes ?? []).find((l) => l.lane === lane && l.machine === mach);
const energyOf = (es: UsageEnergy[] | undefined, mach: string) => (es ?? []).find((e) => e.machine === mach);
const approxNote = (s: number) => (s > 0 ? `${hours(s)} h of it rests on approximate records` : undefined);
const mark = (s: number) => (s > 0 ? "~" : "");

// Hours with a ~ when part of the figure rests on approximate records (a crash, a backfill).
function Hours(props: { s: number; approx?: number }) {
  return (
    <span class="ls-num" title={approxNote(props.approx ?? 0)}>
      {hours(props.s)}
      {mark(props.approx ?? 0)}
    </span>
  );
}

function Energy(props: { e: UsageEnergy | undefined }) {
  return (
    <span class="ls-num" title={props.e?.partial ? "An end of the period lies between two readings of the counter, or readings were far apart: the figure is an estimate" : undefined}>
      {kwh(props.e?.wh)}
      {props.e?.wh != null && props.e.partial ? "~" : ""}
    </span>
  );
}

// Tile is one figure of the range.
function Tile(props: { label: string; field: string; hint?: string; children: any; sub?: any }) {
  return (
    <div class="ls-usage-tile" data-field={props.field} title={props.hint}>
      <span class="ls-label">{props.label}</span>
      <span class="ls-value ls-num">{props.children}</span>
      <Show when={props.sub}>
        <span class="ls-muted ls-small ls-num">{props.sub}</span>
      </Show>
    </div>
  );
}

// One day's bar: the lane's capacity for the day is the whole height; busy at the bottom, then
// idle, then down time; what no record covers stays empty. Records that are approximate are
// hatched.
function DayBar(props: { p: UsagePeriod; lane: string; mach: string }) {
  const st = () => laneOf(props.p.lanes, props.lane, props.mach);
  const pct = (s: number) => (st() && st()!.wall_s > 0 ? Math.min(100, (s / st()!.wall_s) * 100) : 0);
  const words = () => {
    const s = st();
    return s
      ? `${props.p.start}: busy ${hours(s.busy_s)} h, idle ${hours(s.idle_s)} h, daemon down ${hours(s.down_s)} h, not recorded ${hours(s.unrecorded_s)} h`
      : props.p.start;
  };
  const seg = (cls: string, s: number) => (
    <Show when={pct(s) > 0}>
      <i class={`ls-seg ls-seg-${cls}`} style={{ height: `${pct(s)}%` }} />
    </Show>
  );
  const day = () => props.p.start.slice(8, 10);
  return (
    <div class="ls-daybar" data-day={props.p.start} data-wall={st()?.wall_s ?? 0}>
      <div class="ls-daybar-col" role="img" aria-label={words()} title={words()}>
        {seg("busy", (st()?.busy_s ?? 0) - (st()?.approx_busy_s ?? 0))}
        {seg("busy-approx", st()?.approx_busy_s ?? 0)}
        {seg("idle", (st()?.idle_s ?? 0) - (st()?.approx_idle_s ?? 0))}
        {seg("idle-approx", st()?.approx_idle_s ?? 0)}
        {seg("down", (st()?.down_s ?? 0) - (st()?.approx_down_s ?? 0))}
        {seg("down-approx", st()?.approx_down_s ?? 0)}
      </div>
      <span class="ls-daybar-day ls-num">{day()}</span>
    </div>
  );
}

function Legend() {
  return (
    <ul class="ls-usage-legend ls-small" aria-label="Legend">
      <li>
        <i class="ls-seg-key ls-seg-busy" /> busy
      </li>
      <li>
        <i class="ls-seg-key ls-seg-idle" /> idle
      </li>
      <li>
        <i class="ls-seg-key ls-seg-down" /> daemon not running
      </li>
      <li>
        <i class="ls-seg-key ls-seg-none" /> not recorded
      </li>
      <li>
        <i class="ls-seg-key ls-seg-busy ls-seg-hatch" /> hatched: rests on approximate records
      </li>
    </ul>
  );
}

// The days of one lane as bars and as a table with the same numbers.
function LaneDays(props: { lane: string; mach: string; days: UsagePeriod[]; energy: boolean }) {
  const bg = () => props.lane !== "main";
  return (
    <>
      <div class="ls-daybars" data-lane={props.lane}>
        <For each={props.days}>{(d) => <DayBar p={d} lane={props.lane} mach={props.mach} />}</For>
      </div>
      <void-table class="ls-table ls-scroll ls-cards ls-usage-table" tabindex="0" role="region" aria-label="Table; scrolls sideways">
        <table>
          <thead>
            <tr>
              <th>Day</th>
              <th class="ls-right">Busy h</th>
              <th class="ls-right">Idle h</th>
              <th class="ls-right">Down h</th>
              <th class="ls-right" title="Time that no record covers (before the ledger began)">
                Not recorded h
              </th>
              <th class="ls-right" title="Busy over the whole day, down time included">
                Utilization
              </th>
              <th class="ls-right" title="Busy over busy plus idle: of the time the daemon watched">
                Of watched
              </th>
              <Show when={props.energy}>
                <th class="ls-right" title="The machine's energy counter over the day, in kWh">
                  kWh
                </th>
              </Show>
            </tr>
          </thead>
          <tbody>
            <For each={props.days}>
              {(d) => {
                const s = () => laneOf(d.lanes, props.lane, props.mach);
                return (
                  <tr data-day={d.start}>
                    <td class="ls-mono ls-small">{d.start}</td>
                    <td class="ls-right" data-field="day-busy" data-label="Busy h">
                      <Hours s={s()?.busy_s ?? 0} approx={s()?.approx_busy_s} />
                    </td>
                    <td class="ls-right" data-field="day-idle" data-label="Idle h">
                      <Hours s={s()?.idle_s ?? 0} approx={s()?.approx_idle_s} />
                    </td>
                    <td class="ls-right" data-field="day-down" data-label="Down h">
                      <Hours s={s()?.down_s ?? 0} approx={s()?.approx_down_s} />
                    </td>
                    <td class="ls-right ls-muted" data-field="day-unrecorded" data-label="Not recorded h">
                      <Hours s={s()?.unrecorded_s ?? 0} />
                    </td>
                    <td class="ls-right ls-num" data-field="day-utilization" data-label="Utilization">
                      {percent(s()?.utilization)}
                    </td>
                    <td class="ls-right ls-num" data-field="day-watched" data-label="Of watched">
                      {percent(s()?.utilization_active)}
                    </td>
                    <Show when={props.energy && !bg()}>
                      <td class="ls-right" data-field="day-energy" data-label="kWh">
                        <Energy e={energyOf(d.energy, props.mach)} />
                      </td>
                    </Show>
                  </tr>
                );
              }}
            </For>
          </tbody>
        </table>
      </void-table>
    </>
  );
}

function Groups(props: { title: string; card: string; rows: UsageGroup[]; energy: boolean }) {
  return (
    <Panel card={props.card} title={props.title} count={props.rows.length} flush>
      <Show when={props.rows.length > 0} fallback={<p class="ls-muted ls-pad">No busy time in this range.</p>}>
        <void-table class="ls-table ls-scroll ls-cards ls-usage-table" tabindex="0" role="region" aria-label="Table; scrolls sideways">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th class="ls-right">Busy h</th>
                <th class="ls-right">Main h</th>
                <th class="ls-right">Background h</th>
                <th class="ls-right" title="Hours that rest on approximate records">
                  Approximate h
                </th>
                <Show when={props.energy}>
                  <th class="ls-right" title="Energy of the main lane's time only: the background slots share the machine's one counter">
                    Main kWh
                  </th>
                </Show>
              </tr>
            </thead>
            <tbody>
              <For each={props.rows}>
                {(g) => (
                  <tr data-name={g.name}>
                    <td class="ls-mono ls-wrap">
                      {g.name}
                      <Show when={g.name === "overhead"}>
                        <span class="ls-muted ls-small ls-sans"> · server changes with no job</span>
                      </Show>
                    </td>
                    <td class="ls-right" data-field="group-busy" data-label="Busy h">
                      <Hours s={g.busy_s} approx={g.approx_s} />
                    </td>
                    <td class="ls-right ls-num" data-label="Main h">{hours(g.main_s)}</td>
                    <td class="ls-right ls-num" data-label="Background h">{hours(g.background_s)}</td>
                    <td class="ls-right ls-num ls-muted" data-label="Approximate h">{hours(g.approx_s)}</td>
                    <Show when={props.energy}>
                      <td class="ls-right" data-field="group-energy" data-label="Main kWh">
                        <span class="ls-num" title={g.energy_unknown_s > 0 ? `${hours(g.energy_unknown_s)} h of the main lane's time has no energy reading` : undefined}>
                          {kwh(g.energy_wh)}
                          {g.energy_wh != null && (g.energy_partial || g.energy_unknown_s > 0) ? "~" : ""}
                        </span>
                      </td>
                    </Show>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </void-table>
      </Show>
    </Panel>
  );
}

// Idle stretches shorter than this are not listed: the ledger keeps every one, down to the
// millisecond, and the totals above count them all.
const gapOptions: { s: number; label: string }[] = [
  { s: 0, label: "any length" },
  { s: 10, label: "10 seconds" },
  { s: 60, label: "1 minute" },
  { s: 300, label: "5 minutes" },
  { s: 900, label: "15 minutes" },
  { s: 3600, label: "1 hour" },
];
const [minGap, setMinGap] = createSignal(60);

// The longest stretches the main lane did nothing, from the ledger's own intervals.
function IdleStretches() {
  const all = () => idle().filter((i) => i.class === "idle" && !i.open && i.seconds != null);
  const shown = () => all().filter((i) => (i.seconds ?? 0) >= minGap());
  const rows = () => shown().sort((a, b) => (b.seconds ?? 0) - (a.seconds ?? 0)).slice(0, 8);
  const hidden = () => all().length - shown().length;
  const filter = (
    <label class="ls-inline ls-small">
      <span class="ls-label">Only at least</span>
      <select data-busy-ignore data-field="idle-min" aria-label="Shortest idle stretch listed" onChange={(e) => setMinGap(Number(e.currentTarget.value))}>
        <For each={gapOptions}>{(o) => <option value={o.s} selected={o.s === minGap()}>{o.label}</option>}</For>
      </select>
    </label>
  );
  return (
    <Panel card="usage-idle" title="Longest idle stretches" meta="main lane, whole stretches that overlap the range" actions={filter} count={rows().length} flush>
      <Show when={rows().length > 0} fallback={<p class="ls-muted ls-pad">No idle stretch of {minGap() === 0 ? "any length" : `at least ${gapOptions.find((o) => o.s === minGap())?.label ?? minGap() + " s"}`}.</p>}>
        <void-table class="ls-table ls-scroll ls-cards ls-usage-table ls-usage-stack" tabindex="0" role="region" aria-label="Table; scrolls sideways">
          <table>
            <thead>
              <tr>
                <th>From</th>
                <th>To</th>
                <th class="ls-right">Length</th>
                <th>Why</th>
              </tr>
            </thead>
            <tbody>
              <For each={rows()}>
                {(i) => (
                  <tr data-kind={i.kind} data-approx={String(i.approx)}>
                    <td class="ls-mono ls-small" data-label="From">{localTime(i.start_local)}</td>
                    <td class="ls-mono ls-small" data-label="To">{localTime(i.end_local)}</td>
                    <td class="ls-right ls-num" data-field="idle-length" data-label="Length">
                      {duration(i.seconds ?? 0)}
                      {i.approx ? "~" : ""}
                    </td>
                    <td data-field="idle-reason" title={i.approx ? i.approx_reason : undefined} data-label="Why">
                      {usageKind(i.kind)}
                      <Show when={i.approx}>
                        <span class="ls-muted ls-small"> · approximate</span>
                      </Show>
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </void-table>
      </Show>
      <Show when={hidden() > 0}>
        <p class="ls-muted ls-small ls-pad" data-field="idle-hidden">
          {hidden()} shorter {hidden() === 1 ? "stretch is" : "stretches are"} not listed; the totals count every one.
        </p>
      </Show>
    </Panel>
  );
}

function Report(props: { s: UsageSummary; mach: string }) {
  const s = () => props.s;
  const main = () => laneOf(s().total, "main", props.mach);
  const bg = () => laneOf(s().total, "background", props.mach);
  const builds = () => laneOf(s().total, "build", props.mach);
  const hasEnergy = () => (s().energy ?? []).some((e) => e.machine === props.mach) || (s().days ?? []).some((d) => (d.energy ?? []).some((e) => e.machine === props.mach && e.wh != null));
  const approx = () => (main()?.approx_busy_s ?? 0) + (main()?.approx_idle_s ?? 0) + (main()?.approx_down_s ?? 0);
  const noData = () => !main() || (main()!.busy_s + main()!.idle_s + main()!.down_s === 0);
  return (
    <>
      <Show when={noData()}>
        <Empty icon={<Icons.history />} title="Nothing is recorded for this range.">
          The ledger records every interval the lanes were busy or idle as it happens. History from before it was kept is rebuilt
          from the job records by <span class="ls-mono">nexus usage backfill</span>.
        </Empty>
      </Show>
      <Show when={!noData()}>
        <section class="ls-usage-tiles" aria-label="The range, main lane" data-card="usage-tiles">
          <Tile label="Busy" field="total-busy" sub={approxNote(main()?.approx_busy_s ?? 0)}>
            {hours(main()?.busy_s)} <small>h</small>
          </Tile>
          <Tile label="Idle" field="total-idle" sub={Object.entries(main()?.idle_by_reason ?? {}).filter(([, v]) => v > 0).map(([k, v]) => `${hours(v)} ${usageKind(k)}`).join(" · ")}>
            {hours(main()?.idle_s)} <small>h</small>
          </Tile>
          <Tile label="Daemon down" field="total-down" hint="Time the daemon was not running: nothing is known about the machine then, apart from a step that went on">
            {hours(main()?.down_s)} <small>h</small>
          </Tile>
          <Tile label="Not recorded" field="total-unrecorded" hint="Time no interval covers: before the ledger began">
            {hours(main()?.unrecorded_s)} <small>h</small>
          </Tile>
          <Tile label="Utilization" field="total-utilization" hint="Busy over the whole time, down time and unrecorded time included" sub={`of ${hours(main()?.wall_s)} h`}>
            {percent(main()?.utilization)}
          </Tile>
          <Tile label="Of watched time" field="total-watched" hint="Busy over busy plus idle: what the lane did of the time the daemon watched it">
            {percent(main()?.utilization_active)}
          </Tile>
          <Show when={hasEnergy()}>
            <Tile label="Energy" field="total-energy" hint="The machine's energy counter over the range (all lanes: the counter is the machine's)">
              <Energy e={energyOf(s().energy, props.mach)} /> <small>kWh</small>
            </Tile>
          </Show>
        </section>
        <Show when={approx() > 0}>
          <p class="ls-muted ls-small" data-field="usage-approx">
            ~ marks figures that rest on approximate records: {hours(approx())} h of this range, from a crash (an interval is closed at the last heartbeat) or from the history rebuilt from job records.
          </p>
        </Show>

        <Panel card="usage-main" title="Main lane, by day" meta={`${s().timezone} · days end at local midnight`} flush>
          <div class="ls-pad ls-usage-chart">
            <LaneDays lane="main" mach={props.mach} days={s().days} energy={hasEnergy()} />
            <Legend />
          </div>
        </Panel>

        <Panel
          card="usage-background"
          title="Background lane, by day"
          meta={bg() ? `${bg()!.slots} ${bg()!.slots === 1 ? "slot" : "slots"} · ${hours(bg()!.busy_s)} h busy of ${hours(bg()!.wall_s)} h` : undefined}
          flush
        >
          <div class="ls-pad ls-usage-chart">
            <LaneDays lane="background" mach={props.mach} days={s().days} energy={false} />
          </div>
        </Panel>

        <Show when={builds()}>
          <Panel
            card="usage-builds"
            title="Build lane, by day"
            meta={`${builds()!.slots} ${builds()!.slots === 1 ? "slot" : "slots"} · ${hours(builds()!.busy_s)} h busy of ${hours(builds()!.wall_s)} h`}
            flush
          >
            <div class="ls-pad ls-usage-chart">
              <LaneDays lane="build" mach={props.mach} days={s().days} energy={false} />
            </div>
          </Panel>
        </Show>

        <IdleStretches />

        <div class="ls-usage-groups">
          <Groups title="Busy time by owner" card="usage-owners" rows={s().by_owner} energy={hasEnergy()} />
          <Groups title="Busy time by job kind" card="usage-kinds" rows={s().by_kind} energy={hasEnergy()} />
        </div>

        <Show when={s().weeks.length > 0}>
          <Panel card="usage-weeks" title="By week" meta="Monday to Sunday, cut at the range's ends" count={s().weeks.length} flush>
            <void-table class="ls-table ls-scroll ls-cards ls-usage-table" tabindex="0" role="region" aria-label="Table; scrolls sideways">
              <table>
                <thead>
                  <tr>
                    <th>Week</th>
                    <th class="ls-right">Busy h</th>
                    <th class="ls-right">Idle h</th>
                    <th class="ls-right">Down h</th>
                    <th class="ls-right">Utilization</th>
                    <Show when={hasEnergy()}>
                      <th class="ls-right">kWh</th>
                    </Show>
                  </tr>
                </thead>
                <tbody>
                  <For each={s().weeks}>
                    {(w) => {
                      const l = () => laneOf(w.lanes, "main", props.mach);
                      return (
                        <tr data-week={w.start}>
                          <td class="ls-mono ls-small">
                            {w.start}
                            {w.end !== w.start ? ` to ${w.end}` : ""}
                          </td>
                          <td class="ls-right" data-label="Busy h">
                            <Hours s={l()?.busy_s ?? 0} approx={l()?.approx_busy_s} />
                          </td>
                          <td class="ls-right" data-label="Idle h">
                            <Hours s={l()?.idle_s ?? 0} approx={l()?.approx_idle_s} />
                          </td>
                          <td class="ls-right" data-label="Down h">
                            <Hours s={l()?.down_s ?? 0} approx={l()?.approx_down_s} />
                          </td>
                          <td class="ls-right ls-num" data-label="Utilization">{percent(l()?.utilization)}</td>
                          <Show when={hasEnergy()}>
                            <td class="ls-right" data-label="kWh">
                              <Energy e={energyOf(w.energy, props.mach)} />
                            </td>
                          </Show>
                        </tr>
                      );
                    }}
                  </For>
                </tbody>
              </table>
            </void-table>
          </Panel>
        </Show>
        <p class="ls-muted ls-small" data-field="usage-energy-note">
          Energy is the machine's own counter, read by the configured probe. The background slots share that one counter, so only the main lane's time has energy of its own; the by-owner and by-kind figures count the main lane only.
        </p>
      </Show>
    </>
  );
}

// Usage reports how the machine's hours were used, from the ledger the daemon keeps.
export function Usage() {
  const [from, setFrom] = createSignal("");
  const [to, setTo] = createSignal("");
  const load = async () => {
    const { from, to } = range();
    try {
      const sum = await api.usage(from, to, machine());
      setSummary(sum);
      setProblem("");
      // more than one machine: show the first until one is chosen, with its own tables
      if (!machine() && sum.machines.length > 1) setMachine(sum.machines[0]);
      setIdle((await api.usageIdle(from || sum.from.slice(0, 10), to || sum.to.slice(0, 10), machine() || sum.machines[0] || "")).intervals);
    } catch (e) {
      setProblem((e as ApiError).message);
    }
  };
  createEffect(() => [range(), machine(), seq()], () => void load());

  const preset = (days: number) => {
    const today = (summary()?.now ?? new Date().toISOString()).slice(0, 10);
    setRange({ from: addDays(today, 1 - days), to: today });
    setFrom(addDays(today, 1 - days));
    setTo(today);
  };
  const custom = () => {
    if (from() && to()) setRange({ from: from(), to: to() });
  };
  const s = () => summary();
  const mach = () => machine() || s()?.machines[0] || "";
  const days = () => (s() ? Math.round((new Date(s()!.to.slice(0, 10)).getTime() - new Date(s()!.from.slice(0, 10)).getTime()) / 86400000) : 0);
  return (
    <>
      <PageHead crumb="Usage" title="Machine hours">
        <Show when={s()}>
          <span class="ls-muted ls-small ls-num" data-field="usage-range">
            {s()!.from.slice(0, 10)} to {addDays(s()!.to.slice(0, 10), -1)} · {days()} {days() === 1 ? "day" : "days"} · {s()!.timezone}
          </span>
        </Show>
      </PageHead>

      <section class="ls-usage-controls" aria-label="Range">
        <div class="ls-row">
          <void-button data-action="usage-7" size="sm" ref={listen("void-click", () => preset(7))}>
            7 days
          </void-button>
          <void-button data-action="usage-14" size="sm" ref={listen("void-click", () => preset(14))}>
            14 days
          </void-button>
          <void-button data-action="usage-30" size="sm" ref={listen("void-click", () => preset(30))}>
            30 days
          </void-button>
        </div>
        <label class="ls-usage-date">
          <span class="ls-label">From</span>
          <input type="date" data-busy-ignore data-field="usage-from" value={from() || (s() ? s()!.from.slice(0, 10) : "")} onInput={(e) => setFrom(e.currentTarget.value)} />
        </label>
        <label class="ls-usage-date">
          <span class="ls-label">To</span>
          <input type="date" data-busy-ignore data-field="usage-to" value={to() || (s() ? addDays(s()!.to.slice(0, 10), -1) : "")} onInput={(e) => setTo(e.currentTarget.value)} />
        </label>
        <void-button data-action="usage-apply" size="sm" variant="filled" ref={listen("void-click", custom)}>
          Show
        </void-button>
        <Show when={(s()?.machines.length ?? 0) > 1}>
          <label class="ls-usage-date">
            <span class="ls-label">Machine</span>
            <select data-busy-ignore data-field="usage-machine" onChange={(e) => setMachine(e.currentTarget.value)}>
              <For each={s()!.machines}>{(m) => <option value={m} selected={m === mach()}>{m}</option>}</For>
            </select>
          </label>
        </Show>
        <Show when={s()}>
          <div class="ls-row">
            <a class="ls-small" data-action="usage-csv" href={api.usageCSV(range().from, range().to, machine())} download="usage.csv">
              Report as CSV
            </a>
            <a class="ls-small" data-action="usage-intervals-csv" href={api.usageIntervalsCSV(range().from, range().to, machine())} download="usage-intervals.csv">
              Every interval as CSV
            </a>
          </div>
        </Show>
      </section>

      <Show when={problem()}>
        <void-alert color="error" data-field="usage-error">
          <span>The report could not be read: {problem()}</span>
        </void-alert>
      </Show>
      <Show when={s()}>
        <Report s={s()!} mach={mach()} />
      </Show>
    </>
  );
}
