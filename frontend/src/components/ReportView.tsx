"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
    ShieldCheck, GitBranch, X, Sparkles,
    LockKeyhole, Search, Filter, AlertCircle, FileCode2
} from "lucide-react";
import FixProposal, { type Proposal } from "./FixProposal";
import { PackagePanel, PushResult, ScanCoverage, type ExecutionSummary, type PackageFile, type Push } from "./ReportPanels";

type Finding = {
    id: string;
    title: string;
    description?: string;
    severity: string;
    category?: string;
    path?: string;
    line?: number;
    recommendation?: string;
    scanner?: string;
    evidence?: string;
};

type Scan = {
    project_id: string;
    scan_id: string;
    repository_url: string;
    provider: string;
    branch: string;
    commit_sha?: string;
    scan_status: string;
    created_at: string;
    not_fixable?: Record<string, string>;
    packages?: PackageFile[];
    report: {
        finding_count?: number;
        counts?: Record<string, number>;
        findings: Finding[];
        execution_summary?: ExecutionSummary;
        coverage?: Array<{ id: string; status: string }>;
    };
};

type SessionState = { session_id: string; pending: number; proposals: Proposal[]; pushes: Push[] };

const API = (process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000").replace(/\/$/, "");
const severityOrder = ["critical", "high", "medium", "low", "info"];
function normalized(value?: string) {
    return (value || "").trim().toLowerCase().replaceAll("_", "-").replaceAll(" ", "-");
}

async function api<T>(path: string, viewer: string, method = "GET", body?: unknown): Promise<T> {
    let response: Response;
    try {
        response = await fetch(`${API}/api/v1${path}`, {
            method, cache: "no-store",
            headers: { "X-AIShield-Viewer-Token": viewer, ...(body ? { "Content-Type": "application/json" } : {}) },
            body: body ? JSON.stringify(body) : undefined,
        });
    } catch {
        throw new Error("The dashboard server could not be reached. Try again in a minute.");
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : `The request failed (${response.status}).`);
    return data as T;
}

const covers = (p: Proposal, findingId: string) => p.finding_id === findingId || !!p.finding_ids?.includes(findingId);

function severityCount(findings: Finding[], level: string) {
    return findings.filter((f) => normalized(f.severity) === level).length;
}

function finishedMessage(proposals: Proposal[]) {
    const ready = proposals.filter((p) => p.status === "proposed").length;
    const failed = proposals.filter((p) => p.status === "failed").length;
    const problem = failed ? `${failed} ${failed === 1 ? "fix" : "fixes"} could not be generated. The reason is shown on each one.` : "";
    return [ready ? `${ready} ${ready === 1 ? "fix is" : "fixes are"} ready. Review each change before accepting it.` : "", problem].filter(Boolean).join(" ") || "Finished. See the result of each finding.";
}

export default function ReportView({ token }: { token: string }) {
    const [scan, setScan] = useState<Scan | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");
    const [consent, setConsent] = useState(false);
    const [sessionId, setSessionId] = useState("");
    const [proposals, setProposals] = useState<Proposal[]>([]);
    const [busy, setBusy] = useState(false);
    const [message, setMessage] = useState("");
    const [pat, setPat] = useState("");
    const [branch, setBranch] = useState("");
    const [pushes, setPushes] = useState<Push[]>([]);
    const [severity, setSeverity] = useState("all");
    const [category, setCategory] = useState("all");
    const [scanner, setScanner] = useState("all");
    const [search, setSearch] = useState("");
    const [activeFinding, setActiveFinding] = useState<Finding | null>(null);
    const [pending, setPending] = useState(0);

    useEffect(() => {
        let active = true;
        (async () => {
            try {
                const r = await fetch(`${API}/api/v1/public/scans/${encodeURIComponent(token)}`, { cache: "no-store" });
                if (!r.ok) throw new Error(r.status === 404 ? "This dashboard link is invalid or expired." : "Could not load the scan report.");
                const data = await r.json();
                if (active) {
                    setScan(data);
                    setBranch(`aishield/fix-${data.scan_id.slice(-8)}`);
                }
            } catch (e) {
                if (active) setError(e instanceof Error ? e.message : "Unexpected error");
            } finally {
                if (active) setLoading(false);
            }
        })();
        return () => { active = false; };
    }, [token]);

    const findings = useMemo(() => scan?.report.findings || [], [scan]);
    const reasonFor = (f: Finding) => scan?.not_fixable?.[f.id] || "";
    const eligible = useMemo(() => findings.filter((f) => !scan?.not_fixable?.[f.id]), [findings, scan]);
    const storageKey = scan ? `aishield-session-${scan.scan_id}` : "";

    const show = useCallback((state: SessionState) => {
        setProposals(state.proposals);
        setPending(state.pending);
        setPushes(state.pushes);
    }, []);

    // Bring back the proposals of an earlier visit in this browser.
    useEffect(() => {
        const saved = storageKey && window.localStorage.getItem(storageKey);
        if (!saved) return;
        api<SessionState>(`/remediation/sessions/${saved}`, token)
            .then((state) => { setSessionId(saved); setConsent(true); show(state); })
            .catch(() => window.localStorage.removeItem(storageKey));
    }, [storageKey, token, show]);

    // Follow the background work until every fix has a result.
    useEffect(() => {
        if (!sessionId || !pending) return;
        let active = true, timer: number;
        const poll = async () => {
            try {
                const state = await api<SessionState>(`/remediation/sessions/${sessionId}`, token);
                if (!active) return;
                show(state);
                if (!state.pending) { setMessage(finishedMessage(state.proposals)); return; }
            } catch { /* a short interruption; the next poll tries again */ }
            if (active) timer = window.setTimeout(poll, 2500);
        };
        timer = window.setTimeout(poll, 2000);
        return () => { active = false; window.clearTimeout(timer); };
    }, [sessionId, pending, token, show]);

    // A new scan of the pushed branch arrives from the pipeline some minutes later.
    const awaitingScan = pushes.some((p) => !p.recheck);
    useEffect(() => {
        if (!sessionId || pending || !awaitingScan) return;
        const started = Date.now();
        const timer = window.setInterval(async () => {
            if (Date.now() - started > 60 * 60 * 1000) { window.clearInterval(timer); return; }
            if (document.hidden) return;
            try { setPushes((await api<SessionState>(`/remediation/sessions/${sessionId}`, token)).pushes); } catch { /* the next check tries again */ }
        }, 20_000);
        return () => window.clearInterval(timer);
    }, [sessionId, pending, awaitingScan, token]);

    const categories = useMemo(() => [...new Set(findings.map((f) => f.category || "Uncategorised"))].sort(), [findings]);
    const scanners = useMemo(() => [...new Set(findings.map((f) => f.scanner || "Unknown scanner"))].sort(), [findings]);
    const filteredFindings = useMemo(() => findings.filter((f) => {
        const matchesSeverity = severity === "all" || normalized(f.severity) === severity;
        const matchesCategory = category === "all" || (f.category || "Uncategorised") === category;
        const matchesScanner = scanner === "all" || (f.scanner || "Unknown scanner") === scanner;
        const haystack = [f.title, f.description, f.category, f.scanner, f.path, f.evidence, f.recommendation].join(" ").toLowerCase();
        return matchesSeverity && matchesCategory && matchesScanner && haystack.includes(search.toLowerCase());
    }), [findings, severity, category, scanner, search]);

    async function run(action: () => Promise<void>, fallback: string) {
        setBusy(true);
        try { await action(); } catch (e) { setMessage(e instanceof Error ? e.message : fallback); } finally { setBusy(false); }
    }

    function startRemediation(findingIds: string[]) {
        if (!consent || !scan || !findingIds.length) return;
        return run(async () => {
            let id = sessionId;
            if (!id) {
                const made = await api<{ session_id: string }>(`/public/scans/${encodeURIComponent(token)}/remediation/sessions`, token, "POST", { consent: true, finding_ids: findingIds });
                id = made.session_id;
                setSessionId(id);
                window.localStorage.setItem(storageKey, id);
            }
            const state = await api<SessionState & { queued: number }>(`/remediation/sessions/${id}/generate`, token, "POST", { finding_ids: findingIds, git_token: pat || null });
            show(state);
            setMessage(state.queued ? `Preparing ${state.queued} ${state.queued === 1 ? "fix" : "fixes"}. You can keep reading the report.` : "These findings already have a proposal.");
        }, "The fixes could not be generated.");
    }

    // Decisions are saved at once, so a reload never loses them.
    function decide(decisions: Record<string, Proposal["decision"]>) {
        return run(async () => {
            await api(`/remediation/sessions/${sessionId}/decisions`, token, "PATCH", { decisions });
            setProposals((current) => current.map((p) => decisions[p.fix_id] ? { ...p, decision: decisions[p.fix_id] } : p));
            setMessage("");
        }, "The decision could not be saved.");
    }

    function acceptAll() {
        const decisions: Record<string, Proposal["decision"]> = {};
        let left = 0;
        for (const p of proposals.filter((x) => x.status === "proposed" && x.decision !== "rejected")) {
            const clash = p.conflicts_with?.some((id) => decisions[id] === "accepted" || proposals.some((x) => x.fix_id === id && x.decision === "accepted" && x.status === "proposed"));
            if (clash && p.decision !== "accepted") left += 1; else decisions[p.fix_id] = "accepted";
        }
        return decide(decisions).then(() => { if (left) setMessage(`${left} ${left === 1 ? "fix was" : "fixes were"} not accepted because ${left === 1 ? "it changes" : "they change"} the same code as another fix.`); });
    }

    function rejectAll() {
        return decide(Object.fromEntries(proposals.filter((p) => p.status === "proposed").map((p) => [p.fix_id, "rejected" as const])));
    }

    function applyFixes() {
        if (!pat || !branch.trim() || !sessionId) return;
        setMessage("Checking the accepted fixes together and pushing one branch…");
        return run(async () => {
            const done = await api<{ message: string }>(`/remediation/sessions/${sessionId}/apply`, token, "POST", { git_token: pat, branch_name: branch.trim(), fix_ids: accepted.map((p) => p.fix_id) });
            setPat("");
            setMessage(done.message);
            show(await api<SessionState>(`/remediation/sessions/${sessionId}`, token));
        }, "The fixes could not be pushed.");
    }

    const accepted = proposals.filter((p) => p.status === "proposed" && p.decision === "accepted");
    const acceptedCount = accepted.length;
    const titleOf = (p: Proposal) => p.title || p.path;
    const packageState = (ids: string[]) => {
        const p = proposals.find((x) => ids.some((id) => covers(x, id)));
        return p ? { queued: "Waiting", working: "Preparing…", proposed: "Review above", manual: "Needs a manual update", failed: "Failed, see above", pushed: "Pushed" }[p.status] : "";
    };
    const conflictsOf = (p: Proposal) => (p.conflicts_with || []).map((id) => proposals.find((x) => x.fix_id === id)).filter((x): x is Proposal => x?.status === "proposed").map((x) => `line ${x.line}`);
    const card = (p: Proposal) => <FixProposal proposal={p} title={titleOf(p)} conflicts={conflictsOf(p)} busy={busy} onDecide={(d) => decide({ [p.fix_id]: d })} onRetry={() => startRemediation([p.finding_id])} />;

    if (loading) return <main className="loading-shell"><div className="spinner" />Loading your AIShield report…</main>;
    if (error || !scan) return <main className="error-shell"><ShieldCheck size={34} /><h1>Report unavailable</h1><p>{error || "No report found."}</p><Link href="/">Back to AIShield</Link></main>;

    const activeProposal = activeFinding ? proposals.find((p) => covers(p, activeFinding.id)) : undefined;
    const waiting = eligible.filter((f) => !proposals.some((p) => covers(p, f.id)));

    return (
        <main className="report-shell">
            <header className="report-topbar">
                <Link className="brand" href="/"><span className="brand-mark"><ShieldCheck size={18} /></span>AIShield</Link>
                <span className="pill">SCAN REPORT</span>
            </header>

            <section className="report-heading">
                <div>
                    <div className="eyebrow"><span className="eyebrow-dot" /> REPOSITORY SECURITY REPORT</div>
                    <h1>{scan.repository_url.split("/").slice(-2).join(" / ")}</h1>
                    <p className="muted">Branch <strong>{scan.branch}</strong> · Commit <code>{(scan.commit_sha || "unknown").slice(0, 12)}</code> · {new Date(scan.created_at).toLocaleString()}</p>
                </div>
                <div className={`status-pill ${scan.scan_status.toLowerCase() === "completed" ? "" : "status-incomplete"}`}><span />{scan.scan_status.toUpperCase()}</div>
            </section>

            <section className="summary-grid">
                <div className="summary-main"><span className="metric-label">TOTAL FINDINGS</span><strong>{scan.report.finding_count ?? findings.length}</strong><span className="muted">From the checks that finished</span></div>
                {severityOrder.map((s) => <div className={`severity-card sev-${s}`} key={s}><span>{s}</span><strong>{severityCount(findings, s)}</strong></div>)}
            </section>

            <ScanCoverage status={scan.scan_status} summary={scan.report.execution_summary} />

            {/* Keep consent and remediation controls above the findings list. */}
            <section className="remediation-panel remediation-panel-top" id="ai-remediation">
                <div className="remediation-title">
                    <div className="icon-tile"><Sparkles /></div>
                    <div>
                        <span className="eyebrow">OPTIONAL · HUMAN REVIEW REQUIRED</span>
                        <h2>AI-assisted remediation</h2>
                        <p className="muted">Gemini proposes a small change for each code finding that can be fixed in one file. Versions in requirements files are updated without AI. Nothing is sent without your consent, and nothing is pushed until you accept a change and enter an access token.</p>
                    </div>
                </div>
                <div className="remediation-controls">
                    <div className="consent-row">
                        <input id="consent" type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} disabled={!!sessionId} />
                        <label htmlFor="consent">I consent to AIShield retrieving the relevant source files from this repository and sending source excerpts, with detected secrets hidden, to Gemini, which writes the fixes. I understand proposals require human review.</label>
                    </div>
                    <div className="remediation-actions">
                        <button className="button button-primary" disabled={!consent || busy || !waiting.length} onClick={() => startRemediation(waiting.map((f) => f.id))}>
                            <Sparkles size={16} />{busy ? "Working…" : pending ? `Writing fixes… ${pending} left` : proposals.length ? `Generate the remaining fixes (${waiting.length})` : `Generate all fixes (${waiting.length})`}
                        </button>
                        <span className="muted small">{eligible.length} of {findings.length} findings can be fixed automatically</span>
                    </div>
                </div>
                <label className="token-field">GitHub or GitLab access token<input type="password" value={pat} onChange={(e) => setPat(e.target.value)} placeholder="Private repository: enter it before generating fixes" autoComplete="off" /></label>
                <p className="muted tiny"><LockKeyhole size={12} />Public repositories need it only for the push. It is sent over HTTPS, used for this report, and never stored.</p>
                <p className="muted tiny">GitLab: a personal access token with <code>read_repository</code> and <code>write_repository</code>. GitHub: a token with read and write access to the repository’s contents.</p>
                {!eligible.length && <p className="muted small">No findings currently meet the supported remediation rules. Each finding below explains why it is or is not eligible.</p>}
                {message && <p className="inline-message" role="status">{message}</p>}
                {proposals.length > 0 && (
                    <div className="proposal-management">
                        <div className="proposal-toolbar">
                            <button className="button button-secondary" disabled={busy || !proposals.some((p) => p.status === "proposed")} onClick={acceptAll}>Accept all</button>
                            <button className="button button-secondary" disabled={busy || !proposals.some((p) => p.status === "proposed")} onClick={rejectAll}>Reject all</button>
                            <span className="muted small">{acceptedCount} accepted · {proposals.length} proposal(s)</span>
                        </div>
                        <div className="proposal-list">
                            {proposals.map((p) => (
                                <article className="proposal-card" key={p.fix_id}>{card(p)}</article>
                            ))}
                        </div>
                        <div className="apply-box">
                            <h3><GitBranch size={17} />Apply accepted fixes</h3>
                            <p className="muted">All accepted fixes are checked together and pushed as one commit on a new branch. If a check fails, nothing is pushed.</p>
                            <label>New branch name<input value={branch} onChange={(e) => setBranch(e.target.value)} placeholder="aishield/fix-…" /></label>
                            <button className="button button-primary" disabled={busy || !pat || !branch.trim() || !acceptedCount} onClick={applyFixes}>Push {acceptedCount} accepted {acceptedCount === 1 ? "fix" : "fixes"}</button>
                            {!pat && acceptedCount > 0 && <p className="muted tiny"><LockKeyhole size={12} />Enter an access token with write permission above to push.</p>}
                        </div>
                    </div>
                )}
                {[...pushes].reverse().map((push) => <PushResult key={push.push_id} push={push} titleOf={(id) => findings.find((f) => f.id === id)?.title || "Finding"} />)}
            </section>

            <PackagePanel files={scan.packages || []} canFix={consent && !busy} stateOf={packageState} onFix={startRemediation} />

            <section className="section-heading findings-heading">
                <div><span className="eyebrow">ASSESSMENT</span><h2>Security findings</h2></div>
                <span className="muted">Showing {filteredFindings.length} of {findings.length} finding(s)</span>
            </section>

            <section className="finding-filters" aria-label="Finding filters">
                <div className="severity-filters">
                    {["all", ...severityOrder].map((level) => (
                        <button key={level} className={`filter-pill ${severity === level ? "active" : ""} ${level !== "all" ? `sev-${level}` : ""}`} onClick={() => setSeverity(level)}>
                            {level === "all" ? "All" : level[0].toUpperCase() + level.slice(1)} <span>{level === "all" ? findings.length : severityCount(findings, level)}</span>
                        </button>
                    ))}
                </div>
                <div className="filter-row">
                    <label><Filter size={14} /><select value={category} onChange={(e) => setCategory(e.target.value)}><option value="all">All vulnerability types</option>{categories.map((c) => <option key={c} value={c}>{c}</option>)}</select></label>
                    <label><FileCode2 size={14} /><select value={scanner} onChange={(e) => setScanner(e.target.value)}><option value="all">All scanners</option>{scanners.map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
                    <label className="finding-search"><Search size={15} /><input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search title, file, evidence…" /><button type="button" onClick={() => setSearch("")} aria-label="Clear search" disabled={!search}><X size={14} /></button></label>
                </div>
            </section>

            <div className="finding-list">
                {filteredFindings.map((f, i) => {
                    const reason = reasonFor(f);
                    const findingProposal = proposals.find((p) => covers(p, f.id));
                    return (
                        <article className="finding-card" key={f.id || i}>
                            <div className="finding-meta">
                                <span className={`severity-tag sev-${normalized(f.severity)}`}>{f.severity}</span>
                                <span className="finding-type">{f.category || "Uncategorised"}</span>
                                <span className="muted">Scanner: {f.scanner || "Unknown"}</span>
                                <span className="muted">{f.path ? `${f.path}${f.line ? `:${f.line}` : ""}` : "Repository-wide"}</span>
                            </div>
                            <h3>{f.title}</h3>
                            <p>{f.description || "No description was provided by the scanner."}</p>
                            {f.evidence && <div className="finding-detail"><strong>Evidence</strong><pre>{f.evidence}</pre></div>}
                            {f.recommendation && <div className="recommendation"><strong>Recommended action</strong><p>{f.recommendation}</p></div>}
                            <div className="finding-actions">
                                {findingProposal ? (
                                    <button className="button button-secondary finding-fix-button" onClick={() => setActiveFinding(f)}>
                                        <Sparkles size={14} />{["queued", "working"].includes(findingProposal.status) ? "Writing a fix…" : findingProposal.status === "proposed" ? "Review fix" : "Show result"}
                                    </button>
                                ) : !reason ? (
                                    <button className="button button-primary finding-fix-button" disabled={!consent || busy} onClick={() => startRemediation([f.id])}>
                                        <Sparkles size={14} />{f.category === "dependency" ? "Update package" : "AI Fix"}
                                    </button>
                                ) : (
                                    <div className="eligibility-note"><AlertCircle size={14} /><span><strong>No automatic fix:</strong> {reason}</span></div>
                                )}
                            </div>
                            {!reason && !consent && <p className="muted tiny">Give consent in the AI-assisted remediation section above to enable AI Fix.</p>}
                        </article>
                    );
                })}
                {!filteredFindings.length && <div className="empty-state"><Search size={30} /><h3>No matching findings</h3><p>Try changing the severity, category, scanner or search filters.</p><button className="button button-secondary" onClick={() => { setSeverity("all"); setCategory("all"); setScanner("all"); setSearch(""); }}>Clear filters</button></div>}
                {!findings.length && <div className="empty-state"><ShieldCheck size={32} /><h3>No findings were emitted</h3><p>Review execution status and scan coverage before interpreting this as clean.</p></div>}
            </div>

            {activeFinding && activeProposal && (
                <div className="modal-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) setActiveFinding(null); }}>
                    <section className="remediation-modal" role="dialog" aria-modal="true" aria-labelledby="proposal-modal-title">
                        <div className="modal-heading"><div><span className="eyebrow">AI REMEDIATION PROPOSAL</span><h2 id="proposal-modal-title">{activeFinding.title}</h2><p className="muted">{activeFinding.path}{activeFinding.line ? `:${activeFinding.line}` : ""} · {activeFinding.severity}</p></div><button className="modal-close" onClick={() => setActiveFinding(null)} aria-label="Close"><X /></button></div>
                        <p className="muted">Review the change carefully. AI-written code can be wrong or incomplete.</p>
                        {card(activeProposal)}
                        {message && <p className="inline-message" role="status">{message}</p>}
                        <button id="proposal-review" className="button button-secondary modal-done" onClick={() => setActiveFinding(null)}>Done reviewing</button>
                    </section>
                </div>
            )}

            <footer className="landing-footer">AIShield POC · This report link is a bearer link. Share it only with people you trust.</footer>
        </main>
    );
}
