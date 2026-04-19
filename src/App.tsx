import { useMemo, useState } from "react";
import { analyzeEmail } from "./lib/analyzeEmail";
import { SAMPLES } from "./data/samples";
import type { AnalysisResult, AuthResult } from "./types";

type Tab = "overview" | "demo" | "architecture" | "evaluation";

function AuthPill({ label, value }: { label: string; value: AuthResult }) {
  return (
    <span className={`pill ${value}`}>
      {label}: {value}
    </span>
  );
}

function RiskMeter({ risk }: { risk: number }) {
  const pct = Math.round(risk * 100);
  return (
    <div className="meter-wrap">
      <div className="meter">
        <span style={{ width: `${pct}%` }} />
      </div>
      <div className="meter-labels">
        <span>Benign</span>
        <span>
          Calibrated risk: <strong>{risk.toFixed(2)}</strong> ({pct}%)
        </span>
        <span>Phishing</span>
      </div>
    </div>
  );
}

function RepBar({ label, value }: { label: string; value: number }) {
  const pct = Math.round(value * 100);
  return (
    <div style={{ marginBottom: "0.85rem" }}>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.85rem" }}>
        <span>{label}</span>
        <span style={{ color: "var(--muted)" }}>{pct}% trusted</span>
      </div>
      <div className="bar">
        <span style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

function tierClass(t: AnalysisResult["tier"]) {
  if (t === "high") return "tag tier-high";
  if (t === "medium") return "tag tier-medium";
  return "tag tier-low";
}

function Dashboard({ r }: { r: AnalysisResult }) {
  return (
    <div className="panel">
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "0.5rem", marginBottom: "0.5rem" }}>
        <h2 style={{ margin: 0, flex: "1 1 auto" }}>Reputation dashboard</h2>
        <span className={tierClass(r.tier)}>Tier: {r.tier}</span>
        <span className="tag">From domain: {r.fromDomain}</span>
        <span className="tag" style={{ fontFamily: "var(--mono)", fontSize: "0.7rem" }}>
          {r.messageId}
        </span>
      </div>
      <RiskMeter risk={r.risk} />
      <div className="auth-strip">
        <AuthPill label="SPF" value={r.spf} />
        <AuthPill label="DKIM" value={r.dkim} />
        <AuthPill label="DMARC" value={r.dmarc} />
      </div>
      <RepBar label="Sender / domain reputation (aggregate)" value={r.senderReputation} />
      <RepBar label="URL reputation (worst embedded link)" value={r.urlReputationWorst} />
      <h3 style={{ margin: "1rem 0 0.35rem", fontSize: "0.95rem" }}>Embedded URLs</h3>
      {r.urls.length === 0 ? (
        <p className="lead" style={{ margin: 0 }}>
          No HTTP(S) links detected in the pasted snippet.
        </p>
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Host</th>
                <th>Reputation</th>
                <th>Redirect depth</th>
              </tr>
            </thead>
            <tbody>
              {r.urls.map((u) => (
                <tr key={u.host}>
                  <td style={{ fontFamily: "var(--mono)", fontSize: "0.78rem" }}>{u.host}</td>
                  <td>{u.reputation.toFixed(2)}</td>
                  <td>{u.redirectDepth}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <h3 style={{ margin: "1rem 0 0.35rem", fontSize: "0.95rem" }}>Rationale (explainability)</h3>
      <ul className="rationale">
        {r.rationale.map((x) => (
          <li key={x}>{x}</li>
        ))}
      </ul>
      <p className="disclaimer">
        Browser-only demo heuristic for M.Tech presentation — not production threat intelligence. Thesis metrics in the
        Evaluation tab are illustrative per your document.
      </p>
    </div>
  );
}

export default function App() {
  const [tab, setTab] = useState<Tab>("overview");
  const [raw, setRaw] = useState(SAMPLES[0].raw);
  const [result, setResult] = useState<AnalysisResult>(() => analyzeEmail(SAMPLES[0].raw));

  const sampleOptions = useMemo(() => SAMPLES, []);

  const run = () => setResult(analyzeEmail(raw));

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">PG</div>
          <div>
            <h1>PhishGuard</h1>
            <p>Phishing email detection · multi-signal reputation · risk scoring (thesis demo)</p>
          </div>
        </div>
        <nav className="tabs" aria-label="Primary">
          {(
            [
              ["overview", "Overview"],
              ["demo", "Live analyzer"],
              ["architecture", "Architecture"],
              ["evaluation", "Evaluation"],
            ] as const
          ).map(([id, label]) => (
            <button key={id} type="button" className={tab === id ? "active" : ""} onClick={() => setTab(id)}>
              {label}
            </button>
          ))}
        </nav>
      </header>

      {tab === "overview" && (
        <div className="grid-2">
          <section className="panel">
            <h2>Project snapshot</h2>
            <p className="lead">
              <strong>PhishGuard</strong> fuses transport authentication (SPF, DKIM, DMARC), lexical and structural
              features, and URL/domain reputation under latency and privacy constraints — then presents a calibrated
              risk score with interpretable breakdowns (IIIT Kottayam, M.Tech Cyber Security).
            </p>
            <ul className="rationale" style={{ color: "var(--text)" }}>
              <li>Threat model: spoofing, look-alikes, compromised senders, malicious URLs.</li>
              <li>Outputs: ŷ(m) ∈ [0,1], tiers {low, medium, high}, rationale bullets.</li>
              <li>Ingestion sketch: IMAP / Graph / Gmail API / gateway handoff.</li>
            </ul>
            <div className="hero-stats">
              <div className="stat">
                <div className="k">Supervisor</div>
                <div className="v" style={{ fontSize: "0.95rem" }}>
                  Dr. Amit Kumar Roy
                </div>
              </div>
              <div className="stat">
                <div className="k">Student</div>
                <div className="v" style={{ fontSize: "0.95rem" }}>
                  Debjit Mukherjee
                </div>
              </div>
              <div className="stat">
                <div className="k">Roll</div>
                <div className="v" style={{ fontSize: "0.85rem" }}>
                  2024MCS210006
                </div>
              </div>
            </div>
          </section>
          <section className="panel">
            <h2>Illustrative API payload (Appendix A)</h2>
            <pre className="mermaid-note" style={{ margin: 0 }}>
{`{
  "message_id": "sha256:...",
  "risk": 0.82,
  "tier": "high",
  "sender_reputation": 0.21,
  "url_reputation_worst": 0.15,
  "spf": "pass",
  "dkim": "fail",
  "dmarc": "fail",
  "rationale": [
    "DMARC fail",
    "Low URL reputation",
    "Urgency keywords"
  ]
}`}
            </pre>
            <p className="lead" style={{ marginTop: "0.85rem", marginBottom: 0 }}>
              Use the <strong>Live analyzer</strong> tab to drive an interactive panel shaped like this contract.
            </p>
          </section>
        </div>
      )}

      {tab === "demo" && (
        <div className="grid-2" style={{ gridTemplateColumns: "1fr" }}>
          <section className="panel">
            <h2>Analyze a message snippet</h2>
            <p className="lead">
              Paste raw headers + body (include an <code style={{ color: "var(--accent)" }}>Authentication-Results</code>{" "}
              line if you want SPF/DKIM/DMARC badges). URLs are extracted automatically.
            </p>
            <textarea className="input-raw" value={raw} onChange={(e) => setRaw(e.target.value)} spellCheck={false} />
            <div className="row-actions">
              <select
                className="sample-select"
                aria-label="Load sample"
                onChange={(e) => {
                  const s = SAMPLES.find((x) => x.id === e.target.value);
                  if (s) {
                    setRaw(s.raw);
                    setResult(analyzeEmail(s.raw));
                  }
                }}
                value={SAMPLES.find((s) => s.raw === raw)?.id ?? ""}
              >
                <option value="" disabled>
                  Load thesis-style sample…
                </option>
                {sampleOptions.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.title}
                  </option>
                ))}
              </select>
              <button type="button" className="btn-primary" onClick={run}>
                Run PhishGuard analysis
              </button>
            </div>
            <p className="lead" style={{ marginTop: "0.75rem", fontSize: "0.82rem" }}>
              {SAMPLES.find((s) => s.raw === raw)?.description ?? "Custom paste — click Run to score."}
            </p>
          </section>
          <Dashboard r={result} />
        </div>
      )}

      {tab === "architecture" && (
        <section className="panel">
          <h2>Logical architecture (Chapter 5)</h2>
          <p className="lead">
            Ingestion → authentication summarizer → feature + URL extraction → reputation services → fusion ƒ<sub>θ</sub>{" "}
            → dashboard.
          </p>
          <div className="pipeline">
            {[
              ["Ingestion", "IMAP / API / gateway — MIME + headers"],
              ["Auth", "SPF / DKIM / DMARC alignment"],
              ["Features", "ϕ_hdr, ϕ_auth, ϕ_body, ϕ_url"],
              ["Reputation", "Domains + URLs (cached TTL)"],
              ["UI", "Risk meter + bars + rationale"],
            ].map(([t, d]) => (
              <div className="pipe-step" key={t}>
                <strong>{t}</strong>
                {d}
              </div>
            ))}
          </div>
          <h3 style={{ marginTop: "1.25rem" }}>Deployment view</h3>
          <p className="lead" style={{ marginBottom: "0.5rem" }}>
            User mailbox ↔ PhishGuard service ↔ threat intel APIs ↔ optional SOC/SIEM export.
          </p>
          <pre className="mermaid-note">{`User/Analyst ──read──> Mailbox (M365/Gmail)
       │
       └──ingest──> PhishGuard service ──lookups──> Threat intel
                           │
                           └──export──> SOC / SIEM (optional)`}</pre>
        </section>
      )}

      {tab === "evaluation" && (
        <section className="panel">
          <h2>Illustrative evaluation (Chapter 8)</h2>
          <p className="lead">
            Tables reproduced from your thesis for viva discussion. Dataset names are constructed for exposition, as
            stated in the document.
          </p>
          <h3 style={{ marginTop: "0.5rem", fontSize: "0.95rem" }}>Table 8.1 — PG-Email-Bench A (headline)</h3>
          <div className="table-wrap" style={{ marginTop: "0.5rem" }}>
            <table className="data">
              <thead>
                <tr>
                  <th>Model</th>
                  <th>P</th>
                  <th>R</th>
                  <th>F1</th>
                  <th>FPRb</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>B1 Reputation-only</td>
                  <td>0.905</td>
                  <td>0.672</td>
                  <td>0.772</td>
                  <td>0.005</td>
                </tr>
                <tr>
                  <td>B2 Content-only</td>
                  <td>0.881</td>
                  <td>0.751</td>
                  <td>0.811</td>
                  <td>0.008</td>
                </tr>
                <tr>
                  <td>B3 PhishGuard fusion</td>
                  <td>0.898</td>
                  <td>0.827</td>
                  <td>0.861</td>
                  <td>0.006</td>
                </tr>
              </tbody>
            </table>
          </div>
          <h3 style={{ marginTop: "1rem", fontSize: "0.95rem" }}>Table 8.2 — Ablation (F1)</h3>
          <div className="table-wrap" style={{ marginTop: "0.5rem" }}>
            <table className="data">
              <thead>
                <tr>
                  <th>Variant</th>
                  <th>F1</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>Full fusion</td>
                  <td>0.861</td>
                </tr>
                <tr>
                  <td>w/o URL reputation</td>
                  <td>0.819</td>
                </tr>
                <tr>
                  <td>w/o auth features</td>
                  <td>0.835</td>
                </tr>
                <tr>
                  <td>w/o body features</td>
                  <td>0.798</td>
                </tr>
              </tbody>
            </table>
          </div>
          <p className="disclaimer">
            p95 latency (illustrative): 1.4 s with warm cache vs. NFR p95 &lt; 2 s interactive review.
          </p>
        </section>
      )}
    </div>
  );
}
