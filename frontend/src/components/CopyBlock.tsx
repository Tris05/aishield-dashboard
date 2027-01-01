"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";

export default function CopyBlock({ text, label }: { text: string; label: string }) {
    const [state, setState] = useState<"" | "copied" | "failed">("");
    const copy = async () => {
        try { await navigator.clipboard.writeText(text); setState("copied"); } catch { setState("failed"); }
        window.setTimeout(() => setState(""), 2500);
    };
    return (
        <div className="copy-block">
            <button type="button" onClick={copy} aria-label={`Copy ${label}`}>
                {state === "copied" ? <Check size={14} /> : <Copy size={14} />}
                <span aria-live="polite">{state === "copied" ? "Copied" : state === "failed" ? "Select the text to copy" : "Copy"}</span>
            </button>
            <pre tabIndex={0}><code>{text}</code></pre>
        </div>
    );
}
