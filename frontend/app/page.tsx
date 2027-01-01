import type { Metadata } from "next";
import Link from "next/link";
import {
  ArrowRight,
  Bot,
  ClipboardCheck,
  Eye,
  FileSearch,
  Fingerprint,
  Flag,
  Gavel,
  GraduationCap,
  Link2,
  ListChecks,
  Mail,
  MessageSquare,
  QrCode,
  Radar,
  Search,
  ShieldAlert,
  ShieldCheck,
  Users,
  type LucideIcon,
} from "lucide-react";
import { LandingHeader } from "@/components/site/landing-header";

export const metadata: Metadata = {
  title: "PhishGuard AI — Multi-agent phishing investigation",
  description:
    "Investigate suspicious URLs, emails, SMS/WhatsApp messages, QR codes and files with coordinated AI agents, evidence-backed risk scoring and human-approved response actions.",
};

const CAPABILITIES: Array<{ icon: LucideIcon; title: string; body: string }> = [
  {
    icon: Link2,
    title: "URL investigations",
    body: "Follow redirect chains safely, inspect hosting and domain age, and check reputation sources without ever visiting a link with your own browser.",
  },
  {
    icon: Mail,
    title: "Email analysis",
    body: "Upload a .eml file or paste the content. Headers, links, attachments and sender authentication (SPF, DKIM, DMARC) are checked, with missing checks named explicitly.",
  },
  {
    icon: MessageSquare,
    title: "Message checks",
    body: "Paste an SMS, WhatsApp or RCS message. Language cues, link patterns and payment or OTP requests are reviewed in English, Hindi, Marathi and code-mixed text.",
  },
  {
    icon: QrCode,
    title: "QR code decoding",
    body: "Photograph or upload a QR image. The code is decoded in an isolated sandbox and the destination is investigated like any other link.",
  },
  {
    icon: FileSearch,
    title: "File analysis",
    body: "Attachments are inspected in an isolated sandbox. Encrypted or unsupported files are reported as a coverage gap rather than treated as clean.",
  },
  {
    icon: Radar,
    title: "Threat intelligence",
    body: "Indicators, campaigns and a relationship graph connect repeat offenders — each link backed by stored evidence, never guessed.",
  },
];

const STEPS: Array<{ icon: LucideIcon; title: string; body: string }> = [
  { icon: Eye, title: "Submit an artifact", body: "Paste a link or message, upload an email, QR image or file. Nothing is opened on your device." },
  { icon: ListChecks, title: "Agents observe and plan", body: "A coordinator picks the checks that fit the artifact and the organization's detection rules." },
  { icon: Search, title: "Evidence is collected and weighed", body: "Specialist agents run allowed tools and record every result with its source, time and reliability." },
  { icon: Gavel, title: "A verdict is explained", body: "A deterministic risk score is shown with what drove it, what couldn't be checked, and what to do next." },
  { icon: ClipboardCheck, title: "Response needs a human", body: "Actions that change systems — blocking a domain, quarantining a mailbox — are requested, approved by a second person and verified." },
];

const TRUST: Array<{ icon: LucideIcon; title: string; body: string }> = [
  {
    icon: ShieldAlert,
    title: "Permission-gated response",
    body: "Nothing is blocked, quarantined or disabled automatically by an AI guess. High-impact actions need a separate authorized approver, and requesters can never approve their own request.",
  },
  {
    icon: Fingerprint,
    title: "Evidence-backed scoring",
    body: "The 0–100 risk score is deterministic and separate from any machine-learning probability. Low evidence coverage is shown as provisional or inconclusive — never as safe.",
  },
  {
    icon: Users,
    title: "Organization isolation",
    body: "Every investigation, indicator and report belongs to one organization. Switching organizations switches everything you can see.",
  },
  {
    icon: GraduationCap,
    title: "Built for non-specialists",
    body: "Every technical term has a plain-language explanation, and every result ends with concrete next steps you can actually follow.",
  },
];

const ARTIFACTS = [
  { icon: Link2, label: "URL" },
  { icon: Mail, label: "Email" },
  { icon: MessageSquare, label: "Message" },
  { icon: QrCode, label: "QR code" },
  { icon: FileSearch, label: "File" },
];

export default function LandingPage() {
  return (
    <div className="relative min-h-dvh">
      <LandingHeader />

      <main id="main">
        {/* Hero */}
        <section className="relative overflow-hidden" aria-labelledby="hero-title">
          <div className="mx-auto grid w-full max-w-[1200px] items-center gap-10 px-4 pt-12 pb-16 sm:px-6 sm:pt-16 lg:grid-cols-[1.05fr_0.95fr] lg:gap-12 lg:pt-20 lg:pb-24">
            <div>
              <p className="inline-flex items-center gap-2 rounded-full border border-line bg-glass-1 px-3 py-1.5 text-[13px] font-medium text-fg-2">
                <ShieldCheck aria-hidden="true" className="h-4 w-4 text-accent-text" />
                Private investigation platform for your organization
              </p>
              <h1 id="hero-title" className="type-display-lg mt-5 text-fg">
                Know what a suspicious link, email or file is really asking of you.
              </h1>
              <p className="prose-readable mt-5 max-w-[56ch] text-base leading-7 text-fg-2 sm:text-lg sm:leading-8">
                PhishGuard AI coordinates specialist agents to investigate phishing artifacts, collects evidence you
                can inspect, explains the risk in plain language, and routes any response action through a human
                approver.
              </p>
              <div className="mt-7 flex flex-col gap-3 sm:flex-row">
                <Link
                  href="/register"
                  className="inline-flex min-h-12 items-center justify-center gap-2 rounded-control bg-accent px-6 text-[15px] font-semibold text-on-accent shadow-[var(--shadow-md)] hover:brightness-110 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
                >
                  Create account
                  <ArrowRight aria-hidden="true" className="h-4 w-4" />
                </Link>
                <Link
                  href="/login"
                  className="inline-flex min-h-12 items-center justify-center rounded-control border border-line-strong bg-glass-1 px-6 text-[15px] font-medium text-fg hover:bg-glass-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
                >
                  Sign in
                </Link>
              </div>
              <p className="mt-4 text-[13px] leading-5 text-fg-3">
                This is a private platform: you won&apos;t find usage counts, customer logos or testimonials here —
                only what the product actually does.
              </p>
            </div>

            {/* Explanatory panel: how a result is presented. No fabricated metrics. */}
            <div className="glass-1 relative rounded-card p-5 sm:p-6" aria-label="How every result is presented">
              <p className="text-xs font-semibold tracking-wide text-fg-3">EVERY RESULT, IN THIS ORDER</p>
              <ol className="mt-4 space-y-3.5">
                {[
                  { n: "1", title: "Verdict first", body: "Risk level, score out of 100 and whether the result is provisional." },
                  { n: "2", title: "Why it was flagged", body: "The top contributing factors, each linked to the evidence behind it." },
                  { n: "3", title: "What we couldn't check", body: "Skipped checks, unavailable providers and low coverage are always listed." },
                  { n: "4", title: "What you should do", body: "Concrete next steps, plus response actions only when you're authorized." },
                  { n: "5", title: "Technical evidence", body: "Timeline, agent trace and downloadable reports when you want the detail." },
                ].map((item) => (
                  <li key={item.n} className="flex items-start gap-3">
                    <span className="tabular inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-line bg-glass-2 text-xs font-bold text-accent-text">
                      {item.n}
                    </span>
                    <span>
                      <span className="block text-sm font-semibold text-fg">{item.title}</span>
                      <span className="block text-[13px] leading-5 text-fg-2">{item.body}</span>
                    </span>
                  </li>
                ))}
              </ol>
              <div className="mt-5 flex flex-wrap items-center gap-2 border-t border-line pt-4">
                {ARTIFACTS.map((artifact) => (
                  <span key={artifact.label} className="inline-flex items-center gap-1.5 rounded-full border border-line bg-glass-1 px-2.5 py-1 text-xs font-medium text-fg-2">
                    <artifact.icon aria-hidden="true" className="h-3.5 w-3.5 text-accent-text" />
                    {artifact.label}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* Capabilities */}
        <section id="capabilities" aria-labelledby="capabilities-title" className="scroll-mt-20 border-t border-line/70 py-16 sm:py-20">
          <div className="mx-auto w-full max-w-[1200px] px-4 sm:px-6">
            <p className="text-xs font-semibold tracking-wider text-accent-text">CAPABILITIES</p>
            <h2 id="capabilities-title" className="type-h2 mt-2 max-w-[24ch] text-fg">
              One workflow for every artifact your team gets sent.
            </h2>
            <p className="prose-readable mt-3 max-w-[62ch] text-[15px] leading-7 text-fg-2">
              Each scanner creates the same kind of investigation, so a verdict on a QR code reads exactly like a
              verdict on an email attachment.
            </p>
            <ul className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {CAPABILITIES.map((capability) => (
                <li key={capability.title} className="glass-1 rounded-card p-5 sm:p-6">
                  <span className="inline-flex h-10 w-10 items-center justify-center rounded-control border border-line bg-glass-2 text-accent-text">
                    <capability.icon aria-hidden="true" className="h-5 w-5" />
                  </span>
                  <h3 className="type-title mt-4 text-fg">{capability.title}</h3>
                  <p className="mt-2 text-sm leading-6 text-fg-2">{capability.body}</p>
                </li>
              ))}
              <li className="glass-1 rounded-card p-5 sm:p-6">
                <span className="inline-flex h-10 w-10 items-center justify-center rounded-control border border-line bg-glass-2 text-accent-text">
                  <Bot aria-hidden="true" className="h-5 w-5" />
                </span>
                <h3 className="type-title mt-4 text-fg">Multi-agent investigation</h3>
                <p className="mt-2 text-sm leading-6 text-fg-2">
                  A coordinator plans the work while specialist agents run scoped tools under budgets. You can open any
                  agent run to see every task and tool call it made.
                </p>
              </li>
            </ul>
          </div>
        </section>

        {/* How it works */}
        <section id="how-it-works" aria-labelledby="how-title" className="scroll-mt-20 border-t border-line/70 py-16 sm:py-20">
          <div className="mx-auto w-full max-w-[1200px] px-4 sm:px-6">
            <p className="text-xs font-semibold tracking-wider text-accent-text">HOW IT WORKS</p>
            <h2 id="how-title" className="type-h2 mt-2 max-w-[24ch] text-fg">
              Five steps from &ldquo;is this safe?&rdquo; to a verified outcome.
            </h2>
            <ol className="mt-8 grid gap-4 md:grid-cols-5">
              {STEPS.map((step, index) => (
                <li key={step.title} className="glass-1 relative rounded-card p-5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex h-10 w-10 items-center justify-center rounded-control border border-line bg-glass-2 text-accent-text">
                      <step.icon aria-hidden="true" className="h-5 w-5" />
                    </span>
                    <span className="tabular text-xs font-semibold text-fg-3">Step {index + 1} of 5</span>
                  </div>
                  <h3 className="mt-4 text-sm font-semibold text-fg">{step.title}</h3>
                  <p className="mt-1.5 text-[13px] leading-5 text-fg-2">{step.body}</p>
                </li>
              ))}
            </ol>
          </div>
        </section>

        {/* Trust */}
        <section id="security" aria-labelledby="trust-title" className="scroll-mt-20 border-t border-line/70 py-16 sm:py-20">
          <div className="mx-auto w-full max-w-[1200px] px-4 sm:px-6">
            <p className="text-xs font-semibold tracking-wider text-accent-text">TRUST &amp; SECURITY</p>
            <h2 id="trust-title" className="type-h2 mt-2 max-w-[26ch] text-fg">
              Honest answers are a security feature.
            </h2>
            <div className="mt-8 grid gap-4 md:grid-cols-2">
              {TRUST.map((item) => (
                <div key={item.title} className="glass-1 flex items-start gap-4 rounded-card p-5 sm:p-6">
                  <span className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-control border border-line bg-glass-2 text-accent-text">
                    <item.icon aria-hidden="true" className="h-5 w-5" />
                  </span>
                  <div className="min-w-0">
                    <h3 className="type-title text-fg">{item.title}</h3>
                    <p className="mt-1.5 text-sm leading-6 text-fg-2">{item.body}</p>
                  </div>
                </div>
              ))}
            </div>
            <p className="mt-5 max-w-[72ch] text-[13px] leading-5 text-fg-3">
              PhishGuard AI does not display unverified certifications or compliance badges. A result describes only the
              checks that actually ran, and a missing check is shown as missing — never as a pass.
            </p>
          </div>
        </section>

        {/* Learn / CTA */}
        <section id="learn" aria-labelledby="learn-title" className="scroll-mt-20 border-t border-line/70 py-16 sm:py-20">
          <div className="mx-auto w-full max-w-[1200px] px-4 sm:px-6">
            <div className="glass-1 rounded-card p-6 sm:p-10">
              <div className="grid gap-8 lg:grid-cols-[1.1fr_0.9fr] lg:items-center">
                <div>
                  <p className="text-xs font-semibold tracking-wider text-accent-text">LEARN</p>
                  <h2 id="learn-title" className="type-h2 mt-2 text-fg">
                    Not sure what looks suspicious? Start with the Awareness center.
                  </h2>
                  <p className="prose-readable mt-3 max-w-[58ch] text-[15px] leading-7 text-fg-2">
                    Short guides on phishing email, smishing and UPI requests, QR/quishing, lookalike domains and
                    malicious attachments, plus a printable checklist and a quiz with instant explanations. No account
                    required.
                  </p>
                  <div className="mt-6 flex flex-col gap-3 sm:flex-row">
                    <Link
                      href="/awareness"
                      className="inline-flex min-h-12 items-center justify-center gap-2 rounded-control border border-line-strong bg-glass-1 px-5 text-sm font-semibold text-fg hover:bg-glass-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
                    >
                      <GraduationCap aria-hidden="true" className="h-4 w-4" />
                      Open the Awareness center
                    </Link>
                  </div>
                </div>
                <ul className="grid gap-2.5">
                  {["Phishing email", "Smishing & UPI requests", "QR / quishing", "Lookalike domains", "Attachments", "What to do if you're hooked"].map((topic) => (
                    <li key={topic} className="flex items-center gap-2.5 rounded-control border border-line bg-glass-1 px-3.5 py-2.5 text-sm font-medium text-fg-2">
                      <Flag aria-hidden="true" className="h-4 w-4 shrink-0 text-accent-text" />
                      {topic}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-line py-10">
        <div className="mx-auto flex w-full max-w-[1200px] flex-col gap-6 px-4 sm:px-6 md:flex-row md:items-start md:justify-between">
          <div>
            <div className="flex items-center gap-2.5">
              <span className="inline-flex h-8 w-8 items-center justify-center rounded-[10px] bg-accent text-on-accent">
                <ShieldCheck aria-hidden="true" className="h-4 w-4" />
              </span>
              <span className="text-sm font-bold text-fg">PhishGuard AI</span>
            </div>
            <p className="mt-2 max-w-[44ch] text-[13px] leading-5 text-fg-3">
              Multi-agent phishing investigation with evidence-backed scoring and human-approved response. Private
              platform — no public metrics, logos or testimonials.
            </p>
          </div>
          <div className="grid grid-cols-2 gap-x-10 gap-y-2 text-[13px] sm:grid-cols-3">
            <div>
              <p className="font-semibold text-fg-2">Product</p>
              <p className="mt-1.5 text-fg-3">Capabilities</p>
              <p className="text-fg-3">How it works</p>
              <p className="text-fg-3">Security</p>
            </div>
            <div>
              <p className="font-semibold text-fg-2">Docs</p>
              <p className="mt-1.5 text-fg-3">Not yet published</p>
            </div>
            <div>
              <p className="font-semibold text-fg-2">Privacy</p>
              <p className="mt-1.5 text-fg-3">Not yet published</p>
              <p className="font-semibold text-fg-2 mt-3">Contact</p>
              <p className="mt-1.5 text-fg-3">Via your organization admin</p>
            </div>
          </div>
        </div>
        <div className="mx-auto mt-8 w-full max-w-[1200px] border-t border-line px-4 pt-5 text-xs text-fg-3 sm:px-6">
          PhishGuard AI. Results describe only the checks that ran; they are not a guarantee that content is safe.
        </div>
      </footer>
    </div>
  );
}
