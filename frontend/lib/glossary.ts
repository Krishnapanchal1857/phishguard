/** Glossary / InfoTip copy (docs/09 §6). Definitions are 1–2 plain-language sentences. */

export interface GlossaryEntry {
  term: string;
  definition: string;
  learnMoreHref?: string;
}

export const GLOSSARY: Record<string, GlossaryEntry> = {
  risk_score: {
    term: "Risk score (0–100)",
    definition:
      "A deterministic summary of the reliable signals found. It is not a probability and not an AI guess. If evidence coverage is low, the result is marked inconclusive or provisional instead of being treated as safe.",
  },
  ml_probability: {
    term: "ML probability",
    definition:
      "The machine-learning model's estimated likelihood that the artifact is phishing, kept separate from the rule-based risk score. It can be unavailable, out of scope, or disabled, and it never decides permissions or actions on its own.",
  },
  confidence: {
    term: "Confidence",
    definition:
      "How much trust to place in the verdict, based on how many checks succeeded and how reliable and fresh their sources are. Low confidence means more checks were missing or conflicting.",
  },
  coverage: {
    term: "Evidence coverage",
    definition:
      "The share of planned checks that actually completed. Checks that were skipped, disabled or unreachable reduce coverage and appear under \u201cWhat we couldn\u2019t check\u201d.",
  },
  provisional: {
    term: "Provisional result",
    definition:
      "Some checks were skipped, unavailable or conflicting, so the verdict may change as more evidence arrives. A provisional low score is not a clean bill of health.",
  },
  spf: {
    term: "SPF",
    definition:
      "Sender Policy Framework: a DNS record that lists which mail servers may send email for a domain. A failing or missing SPF result is one warning sign, not proof on its own.",
    learnMoreHref: "/awareness#phishing-email",
  },
  dkim: {
    term: "DKIM",
    definition:
      "DomainKeys Identified Mail: a cryptographic signature added by the sending mail server. A valid signature shows parts of the message were not altered in transit.",
    learnMoreHref: "/awareness#phishing-email",
  },
  dmarc: {
    term: "DMARC",
    definition:
      "A domain policy that tells receiving mail servers how to treat messages that fail SPF and DKIM alignment, and where to send reports.",
    learnMoreHref: "/awareness#phishing-email",
  },
  rdap: {
    term: "RDAP",
    definition:
      "Registration Data Access Protocol: the structured successor to WHOIS. It shows when a domain was registered and where, which can reveal very new or privacy-shielded domains.",
    learnMoreHref: "/awareness#lookalike-domains",
  },
  redirect_chain: {
    term: "Redirect chain",
    definition:
      "The sequence of URLs a link passes through before reaching its final page. Attackers often use redirects on reputable services to hide the real destination.",
  },
  homoglyph: {
    term: "Homoglyph / lookalike domain",
    definition:
      "A domain that imitates a real brand using similar-looking characters, swapped letters or extra words, such as 'rn' for 'm' or a different top-level domain.",
    learnMoreHref: "/awareness#lookalike-domains",
  },
  upi_collect: {
    term: "UPI collect request",
    definition:
      "A payment request sent through UPI. Approving a collect request usually sends money out of your account; a genuine refund never asks you to enter a PIN to receive money.",
    learnMoreHref: "/awareness#smishing-upi",
  },
  provider_verdict: {
    term: "Provider verdict",
    definition:
      "What an external threat-intelligence provider says about an indicator. Each verdict keeps its provider, reliability and timestamp, and providers that are not configured are reported as 'not configured' rather than treated as clean.",
  },
  approval_policy: {
    term: "Approval policy",
    definition:
      "Actions that change organization systems (blocking domains, quarantining mailboxes, disabling accounts) require a second authorized person. The requester can never approve their own action, and some actions need a recent MFA step-up.",
  },
  step_up: {
    term: "Step-up verification (MFA)",
    definition:
      "A fresh proof of identity, such as re-entering your password and an authenticator code, required right before sensitive decisions. A normal session refresh does not count as step-up.",
    learnMoreHref: "/mfa",
  },
  threat_graph: {
    term: "Threat graph",
    definition:
      "A map of relationships between investigations, indicators, campaigns and incidents. An edge only exists when the platform stored supporting evidence; no relationship is guessed.",
  },
  campaign: {
    term: "Campaign",
    definition:
      "A cluster of indicators and investigations that appear to share infrastructure or tactics. Confidence reflects how strong that link is; it does not change any investigation's own risk score.",
  },
  sse: {
    term: "Live updates",
    definition:
      "The Command Center subscribes to a server-sent event stream so phase and evidence updates appear as they happen. If the stream is unreachable, the page switches to periodic refresh and says so.",
  },
  insufficient_data: {
    term: "Insufficient data",
    definition:
      "There are not enough labelled or recorded cases to calculate a reliable metric yet. Instead of showing a misleading percentage, the platform shows the sample size it has.",
  },
  detection_rule: {
    term: "Detection rule",
    definition:
      "A versioned condition (keyword, regex or allowlist) that adds org-specific signals. Built-in system rules are immutable; organizations add their own tuning rules alongside them.",
  },
};

export function glossary(key: string): GlossaryEntry | undefined {
  return GLOSSARY[key];
}
