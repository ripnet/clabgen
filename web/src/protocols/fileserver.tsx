import type { JsonObject } from "@bufbuild/protobuf";
import { ValueView } from "../components/ValueView";
import { copyText, useToast } from "../ui";
import { inPlaceNote, registerView, type Summary } from "./registry";

// The file server (HTTP, FTP): who fetched what, what it serves (with the
// checksums a provisioning file needs), and the transfer log.

type Transfer = {
  time: string;
  protocol: string;
  client: string;
  client_id?: string;
  path: string;
  method?: string;
  result: string;
  code: number;
  bytes: number;
  size: number;
  duration_ms: number;
  fault?: string;
  error?: string;
};
type FileStatus = {
  path: string;
  source: string;
  size: number;
  sized?: boolean;
  sha256?: string;
  md5?: string;
  template?: boolean;
  faults?: string;
  error?: string;
};
type ClientStatus = {
  client: string;
  client_id?: string;
  requests: number;
  sent: number;
  failed: number;
  bytes: number;
  last: string;
  last_path: string;
  last_result: string;
};
type CA = {
  subject: string;
  sha256: string;
  not_after: string;
  pem?: string;
  file?: string;
  crl_file?: string;
  own?: boolean;
};
type Status = {
  listening?: string[];
  tls?: CA;
  paused?: boolean;
  paused_for_s?: number;
  files?: FileStatus[];
  clients?: ClientStatus[];
  transfers?: Transfer[];
  counters?: Record<string, number>;
};

const as = (s: JsonObject) => s as unknown as Status;

function bytesText(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 ** 3) return `${(n / 1024 / 1024).toFixed(1)} MiB`;
  return `${(n / 1024 ** 3).toFixed(2)} GiB`;
}

function agoText(iso: string): string {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return `${Math.max(0, Math.round(s))} s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  return new Date(iso).toLocaleTimeString();
}

const who = (c: { client: string; client_id?: string }) => (c.client_id && c.client_id !== c.client ? `${c.client_id} (${c.client})` : c.client);

function summary(st: JsonObject): Summary {
  const s = as(st);
  const on = (s.listening ?? []).join(" · ");
  if (s.paused) return { health: "warn", text: `paused · ${on}` };
  const last = s.clients?.[0];
  if (!last) return { health: "ok", text: `${on} · no requests yet` };
  const text = `${on} · ${s.clients!.length} client${s.clients!.length === 1 ? "" : "s"} · last ${who(last)} ${last.last_path} ${last.last_result}`;
  return { health: last.last_result === "ok" ? "ok" : "warn", text };
}

function Hash({ value }: { value?: string }) {
  const toast = useToast();
  if (!value) return <span className="muted">—</span>;
  return (
    <button
      type="button"
      className="link mono"
      title={`${value} (click to copy)`}
      onClick={async () => ((await copyText(value)) ? toast("ok", "Copied") : toast("error", "Copy failed"))}
    >
      {value.slice(0, 12)}…
    </button>
  );
}

// The HTTPS certificate: the generated CA to trust (copy it, or fetch it
// from where it's served), or the certificate from files.
function TLS({ ca }: { ca: CA }) {
  const toast = useToast();
  return (
    <>
      <div className="kv-row">
        <dt>{ca.own ? "certificate" : "CA"}</dt>
        <dd className="mono">
          {ca.subject}
          <div className="muted">valid until {ca.not_after}</div>
        </dd>
      </div>
      <div className="kv-row">
        <dt>sha256</dt>
        <dd>
          <Hash value={ca.sha256} />
        </dd>
      </div>
      {ca.pem && (
        <div className="kv-row">
          <dt>trust it</dt>
          <dd>
            served at <span className="mono">{ca.file}</span>
            {ca.crl_file && (
              <>
                , its CRL at <span className="mono">{ca.crl_file}</span>
              </>
            )}{" "}
            <button
              type="button"
              className="link"
              onClick={async () => ((await copyText(ca.pem!)) ? toast("ok", "CA certificate copied") : toast("error", "Copy failed"))}
            >
              copy PEM
            </button>
          </dd>
        </div>
      )}
    </>
  );
}

function Status({ status }: { status: JsonObject }) {
  const s = as(status);
  const clients = s.clients ?? [];
  const files = s.files ?? [];
  const log = s.transfers ?? [];
  return (
    <div>
      {s.paused && <p className="warn-text">{s.paused_for_s ? `paused for ${Math.ceil(s.paused_for_s)} s` : "paused"}: every request is refused</p>}
      <dl className="kv">
        <div className="kv-row">
          <dt>serving</dt>
          <dd className="mono">{(s.listening ?? []).join(" · ")}</dd>
        </div>
        {s.tls && <TLS ca={s.tls} />}
      </dl>
      <h4>Clients ({clients.length})</h4>
      {clients.length > 0 && (
        <div className="table-wrap">
          <table className="table dense">
            <thead>
              <tr>
                <th>client</th>
                <th>requests</th>
                <th>sent</th>
                <th>failed</th>
                <th>bytes</th>
                <th>last</th>
              </tr>
            </thead>
            <tbody>
              {clients.map((c) => (
                <tr key={c.client}>
                  <td className="mono">{who(c)}</td>
                  <td className="mono">{c.requests}</td>
                  <td className="mono">{c.sent}</td>
                  <td className={`mono${c.failed ? " warn-text" : ""}`}>{c.failed}</td>
                  <td className="mono">{bytesText(c.bytes)}</td>
                  <td className="mono">
                    {c.last_path} <span className={c.last_result === "ok" ? "muted" : "warn-text"}>{c.last_result}</span>
                    <div className="muted">{agoText(c.last)}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <h4>Files ({files.length})</h4>
      {files.length > 0 && (
        <div className="table-wrap">
          <table className="table dense">
            <thead>
              <tr>
                <th>path</th>
                <th>from</th>
                <th>size</th>
                <th>sha256</th>
                <th>md5</th>
                <th>faults</th>
              </tr>
            </thead>
            <tbody>
              {files.map((f) => (
                <tr key={f.path + f.source}>
                  <td className="mono">
                    {f.path}
                    {f.template && <div className="muted">template: per client</div>}
                  </td>
                  <td className="mono">{f.source}</td>
                  <td className="mono">{f.error ? (
                      <span className="warn-text">{f.error}</span>
                    ) : f.sized === false ? (
                      <span className="muted">per client</span>
                    ) : (
                      bytesText(f.size)
                    )}</td>
                  <td>
                    <Hash value={f.sha256} />
                  </td>
                  <td>
                    <Hash value={f.md5} />
                  </td>
                  <td className={f.faults ? "warn-text" : "muted"}>{f.faults || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <h4>Transfers ({log.length})</h4>
      {log.length > 0 && (
        <div className="table-wrap">
          <table className="table dense">
            <thead>
              <tr>
                <th>when</th>
                <th>client</th>
                <th>path</th>
                <th>result</th>
                <th>bytes</th>
                <th>time</th>
              </tr>
            </thead>
            <tbody>
              {log.map((t, i) => (
                <tr key={i}>
                  <td className="mono">{agoText(t.time)}</td>
                  <td className="mono">{who(t)}</td>
                  <td className="mono">
                    {t.protocol} {t.method && <span className="muted">{t.method} </span>}
                    {t.path}
                  </td>
                  <td className={t.result === "ok" ? "" : "warn-text"} title={t.error}>
                    {t.result}
                    {t.code ? ` (${t.code})` : ""}
                    {t.fault && <div className="muted">fault: {t.fault}</div>}
                  </td>
                  <td className="mono">
                    {t.method === "HEAD" ? (
                      <span className="muted">size {bytesText(t.size)}</span>
                    ) : (
                      <>
                        {bytesText(t.bytes)}
                        {t.size > 0 && t.bytes !== t.size && <span className="muted"> of {bytesText(t.size)}</span>}
                      </>
                    )}
                  </td>
                  <td className="mono">{t.duration_ms < 1000 ? `${t.duration_ms.toFixed(0)} ms` : `${(t.duration_ms / 1000).toFixed(1)} s`}</td>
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

registerView("file-server", {
  summary,
  Status,
  applyNote: inPlaceNote(
    ["dir", "files", "vars", "clients", "users", "ca_file", "crl_file", "tls_names", "tls_fault", "delay_ms", "rate_kbps", "fail", "fail_first", "truncate_at", "corrupt"],
    {},
    "Files, variables and faults (the certificate's too) apply in place: the transfer log and counters stay.",
  ),
});
