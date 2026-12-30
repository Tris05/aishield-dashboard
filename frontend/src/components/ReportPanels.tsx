import { AlertTriangle, CheckCircle2, Clock3, ExternalLink, Package, ShieldCheck, Sparkles } from "lucide-react";

export type ExecutionSummary = {
    status?: string;
    incomplete_stages?: Array<{ module?: string; scan_status?: string }>;
    optional_stages_skipped?: Array<{ module?: string; reason?: string }>;
};

export type PackageFile = {
    path: string;
    hint: string;
    packages: Array<{ package: string; installed: string; target: string; advisories: number; without_fix: number; severity: string; automatic: boolean; finding_ids: string[] }>;
};

export type Push = {
    push_id: string;
    branch_name: string;
    commit_sha: string;
    compare_url: string;
    fix_ids: string[];
    pushed_at: string;
    verification?: { status?: string; message?: string; pipeline_url?: string };
    recheck?: {
        status: "confirmed" | "attention" | "incomplete";
        fixed: string[]; remaining: string[]; not_checked: string[];
        new: Array<{ title?: string; severity?: string; path?: string; line?: number }>;
        new_count: number;
        same_commit: boolean;
        job_url?: string;
        checked_at: string;
    } | null;
};

const stageNames: Record<string, string> = {
    metadata: "Scan details", inventory: "Project inventory", sbom: "Software list (SBOM)", dependencies: "Vulnerable packages", freshness: "Outdated packages",
    static_analysis: "Code analysis", secrets_scan: "Secrets", infrastructure_scan: "Packages and configuration (Trivy)", model_security: "Model files",
    dataset_security: "Datasets", llm_security: "Prompt-injection code checks", mcp_security: "MCP servers", redteam: "Live prompt-injection tests", dast: "Running website (ZAP)", dast_security: "Running website (ZAP)",
};
const skippedHelp: Record<string, string> = { redteam: "Turn on enable-redteam in your pipeline to test the model itself." };
const stageName = (module?: string) => stageNames[module || ""] || (module || "Unknown check").replaceAll("_", " ");
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function ScanCoverage({ status, summary }: { status: string; summary?: ExecutionSummary }) {
    const incomplete = summary?.incomplete_stages || [];
    const skipped = summary?.optional_stages_skipped || [];
    const unfinished = incomplete.length > 0 || !["completed", ""].includes(status.toLowerCase());
    if (!unfinished && !skipped.length) return null;
    return (
        <section className={`coverage-panel ${unfinished ? "coverage-warning" : ""}`} aria-label="Scan coverage">
            {unfinished && <>
                <h2><AlertTriangle size={18} />This scan is incomplete</h2>
                <p>Some checks did not finish, so this report can miss problems. Open the pipeline job to see why, then run the scan again.</p>
                {incomplete.length > 0 && <ul>{incomplete.map((x, i) => <li key={`${x.module}-${i}`}>{stageName(x.module)}</li>)}</ul>}
            </>}
            {skipped.map((x) => <p className="muted small" key={x.module}>Not run: {stageName(x.module)}. {skippedHelp[x.module || ""] || "This check is optional."}</p>)}
        </section>
    );
}

export function PackagePanel({ files, canFix, stateOf, onFix }: {
    files: PackageFile[];
    canFix: boolean;
    stateOf: (findingIds: string[]) => string;
    onFix: (findingIds: string[]) => void;
}) {
    if (!files.length) return null;
    return (
        <section className="package-panel" aria-labelledby="packages-title">
            <h2 id="packages-title"><Package size={18} />Vulnerable packages</h2>
            {files.map((file) => (
                <details key={file.path} open={file.packages.length <= 12}>
                    <summary><strong>{file.path}</strong> <span className="muted">{plural(file.packages.length, "package")}</span></summary>
                    {file.hint && <p className="muted small">{file.hint}</p>}
                    <div className="package-scroll"><table>
                        <thead><tr><th>Package</th><th>Installed</th><th>Update to</th><th>Known issues</th><th><span className="visually-hidden">Action</span></th></tr></thead>
                        <tbody>{file.packages.map((p) => {
                            const state = p.automatic ? stateOf(p.finding_ids) : "";
                            return (
                                <tr key={p.package}>
                                    <td><strong>{p.package}</strong></td>
                                    <td>{p.installed}</td>
                                    <td>{p.target || <span className="muted">No fixed version known</span>}</td>
                                    <td><span className={`severity-tag sev-${p.severity}`}>{p.severity}</span> {p.advisories}{p.target && p.without_fix > 0 ? `, ${p.without_fix} without a fix` : ""}</td>
                                    <td>{p.automatic && (state ? <span className="muted small">{state}</span> : <button className="decision" disabled={!canFix} onClick={() => onFix(p.finding_ids)}><Sparkles size={14} />Update</button>)}</td>
                                </tr>
                            );
                        })}</tbody>
                    </table></div>
                </details>
            ))}
        </section>
    );
}

export function PushResult({ push, titleOf }: { push: Push; titleOf: (findingId: string) => string }) {
    const r = push.recheck;
    const list = (ids: string[]) => <ul>{ids.map((id) => <li key={id}>{titleOf(id)}</li>)}</ul>;
    return (
        <div className={`success-panel recheck-${r?.status || "waiting"}`}>
            <h3><ShieldCheck />Fix branch pushed</h3>
            <p>Branch: <code>{push.branch_name}</code> · Commit: <code>{push.commit_sha.slice(0, 12)}</code></p>
            <a href={push.compare_url} target="_blank" rel="noreferrer">Review changes / create PR or MR <ExternalLink size={14} /></a>
            {!r && <p className="recheck-line"><Clock3 size={16} /><span><strong>Not scanned again yet.</strong> {push.verification?.message}{push.verification?.pipeline_url && <> <a href={push.verification.pipeline_url} target="_blank" rel="noreferrer">Open pipeline</a></>}</span></p>}
            {r?.status === "confirmed" && <p className="recheck-line"><CheckCircle2 size={16} /><span><strong>Confirmed by a new scan.</strong> {r.fixed.length === 1 ? "The fixed finding is" : `All ${r.fixed.length} fixed findings are`} gone, and no new problem was found. Run your tests before you merge.</span></p>}
            {r?.status === "incomplete" && <p className="recheck-line"><AlertTriangle size={16} /><span><strong>Not fully confirmed.</strong> The new scan did not finish every check that is needed.</span></p>}
            {r?.status === "attention" && <p className="recheck-line"><AlertTriangle size={16} /><span><strong>Look at this before you merge.</strong> The new scan still finds problems on this branch.</span></p>}
            {r && !!r.remaining.length && <><p><strong>Still found ({r.remaining.length})</strong></p>{list(r.remaining)}</>}
            {r && !!r.new_count && <><p><strong>New on this branch ({r.new_count})</strong></p><ul>{r.new.map((x, i) => <li key={i}>{x.title} <span className="muted">{x.severity} · {x.path}{x.line ? `:${x.line}` : ""}</span></li>)}</ul></>}
            {r && !!r.not_checked.length && <><p><strong>Could not be checked ({r.not_checked.length})</strong></p>{list(r.not_checked)}</>}
            {r && r.status !== "confirmed" && !!r.fixed.length && <p>{plural(r.fixed.length, "finding is", "findings are")} gone.</p>}
            {r && !r.same_commit && <p className="muted small">The branch has newer commits than the one AIShield pushed, so the result includes them.</p>}
            {r?.job_url && <a href={r.job_url} target="_blank" rel="noreferrer">Open the new scan <ExternalLink size={14} /></a>}
        </div>
    );
}
