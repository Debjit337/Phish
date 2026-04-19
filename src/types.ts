export type AuthResult = "pass" | "fail" | "neutral" | "none";

export type RiskTier = "low" | "medium" | "high";

export type UrlRow = {
  host: string;
  reputation: number;
  redirectDepth: number;
};

export type AnalysisResult = {
  messageId: string;
  risk: number;
  tier: RiskTier;
  senderReputation: number;
  urlReputationWorst: number;
  spf: AuthResult;
  dkim: AuthResult;
  dmarc: AuthResult;
  rationale: string[];
  urls: UrlRow[];
  fromDomain: string;
};
