import { AlertTriangle, Check, RotateCcw, X } from "lucide-react";

export type Proposal = {
    fix_id: string;
    finding_id: string;
    title?: string;
    finding_ids?: string[];
    path: string;
    line?: number;
    patch: string;
    status: "queued" | "working" | "proposed" | "manual" | "failed" | "pushed";
    decision: "pending" | "accepted" | "rejected";
    explanation?: string;
    risk?: string;
    notes?: string[];
    conflicts_with?: string[];
    validation_message?: string;
};

const statusText: Record<Proposal["status"], string> = {
    queued: "Waiting",
    working: "Writing a fix…",
    proposed: "Ready for review",
    manual: "Needs a manual fix",
    failed: "No fix generated",
    pushed: "Pushed",
};

type Row = { kind: "add" | "del" | "same" | "gap"; oldNo?: number; newNo?: number; text: string };

export function diffRows(patch: string): Row[] {
    const rows: Row[] = [];
    let oldNo = 0, newNo = 0, inside = false;
    for (const line of patch.replace(/\n$/, "").split("\n")) {
        const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)/.exec(line);
        if (hunk) {
            // Lines that start with "---" inside a hunk are code, so the file headers are skipped only before the first hunk.
            oldNo = Number(hunk[1]); newNo = Number(hunk[2]); inside = true;
            if (rows.length) rows.push({ kind: "gap", text: "⋯" });
        } else if (!inside) continue;
        else if (line.startsWith("+")) rows.push({ kind: "add", newNo: newNo++, text: line.slice(1) });
        else if (line.startsWith("-")) rows.push({ kind: "del", oldNo: oldNo++, text: line.slice(1) });
        else if (line.startsWith("\\")) rows.push({ kind: "gap", text: "No line break at the end of the file" });
        else rows.push({ kind: "same", oldNo: oldNo++, newNo: newNo++, text: line.slice(1) });
    }
    return rows;
}

export function DiffView({ patch }: { patch: string }) {
    return (
        <div className="diff-view" role="region" aria-label="Proposed change" tabIndex={0}>
            <table><tbody>
                {diffRows(patch).map((row, i) => (
                    <tr key={i} className={`diff-${row.kind}`}>
                        <td className="diff-no">{row.oldNo ?? ""}</td><td className="diff-no">{row.newNo ?? ""}</td>
                        <td className="diff-sign">{row.kind === "add" ? "+" : row.kind === "del" ? "−" : ""}</td>
                        <td className="diff-code">{row.text || " "}</td>
                    </tr>
                ))}
            </tbody></table>
        </div>
    );
}

export default function FixProposal({ proposal, title, conflicts, busy, onDecide, onRetry }: {
    proposal: Proposal;
    title: string;
    conflicts: string[];
    busy: boolean;
    onDecide: (decision: Proposal["decision"]) => void;
    onRetry: () => void;
}) {
    const p = proposal;
    return (
        <>
            <div className="proposal-head">
                <div><strong>{title}</strong><div className="muted small">{p.path}{p.line ? `:${p.line}` : ""} · <span className={`proposal-status status-${p.status}`}>{p.status === "working" && p.validation_message ? "Trying again…" : statusText[p.status] || p.status}</span></div></div>
                {p.status === "proposed" && <div className="decision-actions">
                    <button className={p.decision === "accepted" ? "decision selected" : "decision"} aria-pressed={p.decision === "accepted"} disabled={busy} onClick={() => onDecide(p.decision === "accepted" ? "pending" : "accepted")}><Check size={14} />Accept</button>
                    <button className={p.decision === "rejected" ? "decision rejected" : "decision"} aria-pressed={p.decision === "rejected"} disabled={busy} onClick={() => onDecide(p.decision === "rejected" ? "pending" : "rejected")}><X size={14} />Reject</button>
                </div>}
                {(p.status === "failed" || p.status === "manual") && <button className="decision" disabled={busy} onClick={onRetry}><RotateCcw size={14} />Try again</button>}
            </div>
            {p.status !== "proposed" && p.status !== "pushed" && p.validation_message && <p className="muted small" role={p.status === "working" ? "status" : undefined}>{p.validation_message}</p>}
            {p.explanation && <p className="proposal-text">{p.explanation}</p>}
            {p.patch && <DiffView patch={p.patch} />}
            {p.patch && p.risk && <p className="proposal-text"><strong>Check before accepting:</strong> {p.risk}</p>}
            {p.patch && p.patch.includes("__AISHIELD_SECRET_") && <p className="muted small">Names such as __AISHIELD_SECRET_1__ stand for hidden secrets. Your file keeps its real text.</p>}
            {p.notes?.map((note) => <p className="eligibility-note" key={note}><AlertTriangle size={14} />{note}</p>)}
            {p.status === "proposed" && conflicts.length > 0 && <p className="eligibility-note"><AlertTriangle size={14} />Changes the same code as the fix for {conflicts.join(" and ")}. Accept only one.</p>}
        </>
    );
}
