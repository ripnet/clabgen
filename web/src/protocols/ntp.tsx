import type { JsonObject } from "@bufbuild/protobuf";
import { ValueView } from "../components/ValueView";
import { inPlaceNote, registerView, type Summary } from "./registry";

// The NTP server: the time it gives, its faults, and who asked.

type Client = {
  client: string;
  requests: number;
  answered: number;
  version: number;
  last: string;
};
type Status = {
  time: string;
  stratum: number;
  offset_ms?: number;
  unsynchronized?: boolean;
  paused?: boolean;
  paused_for_s?: number;
  clients?: Client[];
  counters?: Record<string, number>;
};

const as = (s: JsonObject) => s as unknown as Status;

function agoText(iso: string): string {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return `${Math.max(0, Math.round(s))} s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  return new Date(iso).toLocaleTimeString();
}

function offsetText(ms: number): string {
  const a = Math.abs(ms);
  const t =
    a >= 3600000
      ? `${(a / 3600000).toFixed(1)} h`
      : a >= 1000
        ? `${(a / 1000).toFixed(1)} s`
        : `${a} ms`;
  return ms < 0 ? `${t} behind` : `${t} ahead`;
}

// faults names what's wrong with the time it gives, "" if nothing.
function faults(s: Status): string {
  const p: string[] = [];
  if (s.unsynchronized) p.push("says it's unsynchronized");
  if (s.offset_ms) p.push(offsetText(s.offset_ms));
  return p.join(" · ");
}

function summary(st: JsonObject): Summary {
  const s = as(st);
  const n = s.clients?.length ?? 0;
  const who = n ? `${n} client${n === 1 ? "" : "s"}` : "no requests yet";
  if (s.paused) return { health: "warn", text: `paused · ${who}` };
  const f = faults(s);
  return {
    health: f ? "warn" : "ok",
    text: [`stratum ${s.stratum}`, f, who].filter(Boolean).join(" · "),
  };
}

function Status({ status }: { status: JsonObject }) {
  const s = as(status);
  const clients = s.clients ?? [];
  const f = faults(s);
  return (
    <div>
      {s.paused && (
        <p className="warn-text">
          {s.paused_for_s
            ? `paused for ${Math.ceil(s.paused_for_s)} s`
            : "paused"}
          : no answers
        </p>
      )}
      <dl className="kv">
        <div className="kv-row">
          <dt>time given</dt>
          <dd className="mono">
            {new Date(s.time)
              .toISOString()
              .replace("T", " ")
              .replace(/\.\d+Z$/, " UTC")}
          </dd>
        </div>
        <div className="kv-row">
          <dt>stratum</dt>
          <dd className="mono">{s.stratum}</dd>
        </div>
        {f && (
          <div className="kv-row">
            <dt>faults</dt>
            <dd className="warn-text">{f}</dd>
          </div>
        )}
      </dl>
      <h4>Clients ({clients.length})</h4>
      {clients.length > 0 && (
        <div className="table-wrap">
          <table className="table dense">
            <thead>
              <tr>
                <th>client</th>
                <th>requests</th>
                <th>answered</th>
                <th>version</th>
                <th>last</th>
              </tr>
            </thead>
            <tbody>
              {clients.map((c) => (
                <tr key={c.client}>
                  <td className="mono">{c.client}</td>
                  <td className="mono">{c.requests}</td>
                  <td
                    className={`mono${c.answered < c.requests ? " warn-text" : ""}`}
                  >
                    {c.answered}
                  </td>
                  <td className="mono">NTPv{c.version}</td>
                  <td className="mono">{agoText(c.last)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <ValueView value={{ counters: s.counters ?? {} }} />
    </div>
  );
}

registerView("ntp-server", {
  summary,
  Status,
  applyNote: inPlaceNote(
    ["stratum", "refid", "offset_ms", "unsynchronized"],
    {},
    "Applies in place: the clients and counters stay.",
  ),
});
