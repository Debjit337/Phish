import type { AnalysisResult, AuthResult, RiskTier, UrlRow } from "../types";

const URGENCY = /\b(verify|urgent|immediately|suspended|locked|click here|wire transfer|invoice|password reset)\b/gi;

function fnv1a(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function unitFloat(seed: string, salt: string): number {
  return (fnv1a(seed + salt) % 10000) / 10000;
}

function parseAuthLine(text: string, key: string): AuthResult {
  const re = new RegExp(`${key}\\s*=\\s*(pass|fail|neutral|none|softfail|permerror)`, "i");
  const m = text.match(re);
  if (!m) return "none";
  const v = m[1].toLowerCase();
  if (v === "pass") return "pass";
  if (v === "fail" || v === "permerror") return "fail";
  if (v === "softfail") return "neutral";
  return "neutral";
}

function extractUrls(text: string): string[] {
  const out = new Set<string>();
  const re = /https?:\/\/[^\s<>)"']+/gi;
  let m;
  while ((m = re.exec(text)) !== null) {
    try {
      const u = new URL(m[0].replace(/[.,;]+$/, ""));
      out.add(u.hostname);
    } catch {
      /* skip */
    }
  }
  return [...out];
}

function hashId(text: string): string {
  return `sha256:demo_${fnv1a(text).toString(16).padStart(8, "0")}`;
}

function repFromHost(host: string): { rep: number; depth: number } {
  const suspicious =
    /bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly|login-|secure-update|paypa1|rnicrosoft|amaz0n/i.test(
      host
    );
  const agePenalty = /-verify|account-|-support$/i.test(host) ? 0.25 : 0;
  const u = unitFloat(host, "urlrep");
  const base = suspicious ? 0.12 + u * 0.18 : 0.62 + u * 0.34;
  const rep = Math.max(0.05, Math.min(0.98, base - agePenalty));
  const depth = suspicious ? (fnv1a(host + "depth") % 3) + 1 : fnv1a(host + "depth") % 2;
  return { rep, depth };
}

function tierFromRisk(r: number): RiskTier {
  if (r >= 0.65) return "high";
  if (r >= 0.35) return "medium";
  return "low";
}

export function analyzeEmail(raw: string): AnalysisResult {
  const text = raw.trim();
  const lower = text.toLowerCase();

  const fromMatch = text.match(/from:\s*[^\n<]*<([^>]+)>|from:\s*(\S+@\S+)/i);
  let fromDomain = "unknown";
  if (fromMatch) {
    const addr = (fromMatch[1] || fromMatch[2] || "").trim();
    const at = addr.lastIndexOf("@");
    if (at > 0) fromDomain = addr.slice(at + 1).toLowerCase();
  }

  const arLine = text.split(/\r?\n/).find((l) => /^authentication-results:/i.test(l)) || "";
  const authBlob = (arLine + " " + lower).toLowerCase();

  const spf = parseAuthLine(authBlob, "spf");
  const dkim = parseAuthLine(authBlob, "dkim");
  const dmarc = parseAuthLine(authBlob, "dmarc");

  const hosts = extractUrls(text);
  const urlRows: UrlRow[] = hosts.slice(0, 8).map((host) => {
    const { rep, depth } = repFromHost(host);
    return { host, reputation: rep, redirectDepth: depth };
  });
  const urlReputationWorst =
    urlRows.length === 0 ? 0.85 : Math.min(...urlRows.map((u) => u.reputation));

  const authFailCount = [spf, dkim, dmarc].filter((x) => x === "fail").length;
  const authNeutral = [spf, dkim, dmarc].filter((x) => x === "neutral" || x === "none").length;

  const urgencyHits = (text.match(URGENCY) || []).length;
  const lookalike =
    /paypa1|rnicrosoft|amaz0n|app1e|googIe|iiitkm\.org\.fake/i.test(text) ||
    /[^\x00-\x7F]/.test(fromDomain);

  let senderReputation = 0.72;
  if (authFailCount >= 2) senderReputation -= 0.35;
  if (authFailCount === 1) senderReputation -= 0.15;
  if (lookalike) senderReputation -= 0.4;
  if (/gmail\.com|outlook\.com|iiitkottayam\.ac\.in|iiitkottayam\.in/i.test(fromDomain))
    senderReputation += 0.08;
  senderReputation += (unitFloat(text, "snd") - 0.5) * 0.08;
  senderReputation = Math.max(0.05, Math.min(0.95, senderReputation));

  const phiBody =
    urgencyHits * 0.08 +
    (urlRows.length > 3 ? 0.06 : 0) +
    (lookalike ? 0.2 : 0) +
    authFailCount * 0.12 +
    (1 - urlReputationWorst) * 0.35 +
    (1 - senderReputation) * 0.25 +
    authNeutral * 0.02;

  const z = phiBody * 2.4 - 0.35;
  const T = 1.15;
  const risk = 1 / (1 + Math.exp(-z / T));
  const tier = tierFromRisk(risk);

  const rationale: string[] = [];
  if (dmarc === "fail") rationale.push("DMARC alignment failed");
  if (spf === "fail") rationale.push("SPF did not pass for the visible From domain");
  if (dkim === "fail") rationale.push("DKIM verification failed or signature missing");
  if (urlReputationWorst < 0.35) rationale.push("Low aggregate URL reputation (worst link)");
  if (urgencyHits >= 2) rationale.push("Urgency or credential-harvest language patterns");
  if (urlRows.some((u) => u.redirectDepth >= 2)) rationale.push("Redirect chain depth elevated on at least one URL");
  if (lookalike) rationale.push("Possible look-alike or homograph domain in From/URL");
  if (rationale.length === 0) rationale.push("Authentication signals and links appear broadly consistent");

  return {
    messageId: hashId(text),
    risk,
    tier,
    senderReputation,
    urlReputationWorst,
    spf,
    dkim,
    dmarc,
    rationale,
    urls: urlRows,
    fromDomain,
  };
}
