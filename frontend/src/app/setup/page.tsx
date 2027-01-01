import type { Metadata } from "next";
import Link from "next/link";
import { ArrowLeft, Download, ExternalLink, FileCog, FileSearch, KeyRound, ShieldCheck, SlidersHorizontal } from "lucide-react";
import CopyBlock from "@/components/CopyBlock";
import { CONFIG_FILE, ciVariables, componentInputs, configGroups, type Setting, type SettingGroup } from "@/lib/scannerSettings";

export const metadata: Metadata = { title: "Set up GitLab scanning · AIShield" };

// Change the version here after each scanner release.
const VERSION = "0.2.3";
const PROJECT = "trisai-secure/eagleshield";
const PROJECT_URL = `https://gitlab.com/${PROJECT}`;
const SOURCE_URL = "https://github.com/Tris05/aishield-scanner";

// The scanner already knows this address. Another dashboard has to be named in the pipeline code.
const SCANNER_DEFAULT_BACKEND = "https://aishield-backend-ckw0.onrender.com";
const backend = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/+$/, "");
const ownBackend = /^https:\/\//.test(backend) && backend !== SCANNER_DEFAULT_BACKEND;

const component = `include:
  - component: $CI_SERVER_FQDN/${PROJECT}/ai-security@${VERSION}
${ownBackend ? `    inputs:\n      dashboard-url: ${backend}\n` : ""}`;

const External = ({ href, children }: { href: string; children: React.ReactNode }) => (
    <a className="text-link" href={href} target="_blank" rel="noreferrer">{children} <ExternalLink size={13} /></a>
);

const inputsExample = `include:
  - component: $CI_SERVER_FQDN/${PROJECT}/ai-security@${VERSION}
    inputs:
${ownBackend ? `      dashboard-url: ${backend}\n` : ""}      enable-dast: true
`;

const SettingsTable = ({ settings, caption }: { settings: Setting[]; caption: string }) => {
    const defaults = settings.some((s) => s.value);
    return (
        <table className="settings-table">
            <caption className="visually-hidden">{caption}</caption>
            <thead><tr><th scope="col">Name</th>{defaults && <th scope="col">Default</th>}<th scope="col">What it does</th></tr></thead>
            <tbody>{settings.map((s) => (
                <tr key={s.name}>
                    <th scope="row"><code>{s.name}</code></th>
                    {defaults && <td data-label="Default">{s.value}</td>}
                    <td>{s.text}</td>
                </tr>
            ))}</tbody>
        </table>
    );
};

const Group = ({ group }: { group: SettingGroup }) => (
    <details className="settings-group" id={`settings-${group.id}`} open>
        <summary>{group.title}</summary>
        {group.intro && <p>{group.intro}</p>}
        {group.example && <CopyBlock text={group.example} label={`config for ${group.title}`} />}
        <SettingsTable settings={group.settings} caption={group.title} />
    </details>
);

export default function Setup() {
    return (
        <main className="landing-shell setup-page">
            <nav className="topbar">
                <Link className="brand" href="/"><span className="brand-mark"><ShieldCheck size={20} /></span> AIShield</Link>
                <Link className="text-link" href="/"><ArrowLeft size={14} /> Home</Link>
            </nav>

            <header className="setup-header">
                <h1>Set up GitLab scanning</h1>
                <p>Add AIShield to a GitLab project once. Every push is then scanned, and each scan gets its own report here.</p>
                <nav className="setup-links" aria-label="On this page">
                    <a className="text-link" href="#reports">See your reports</a>
                    <a className="text-link" href="#config">1. Config file</a>
                    <a className="text-link" href="#inputs">2. Component inputs</a>
                    <a className="text-link" href="#variables">3. CI/CD variables</a>
                    <a className="text-link" href="#help">Problems</a>
                </nav>
            </header>

            <ol className="setup-steps">
                <li>
                    <h2>Get access to the scanner</h2>
                    <p>The <External href={PROJECT_URL}>scanner project</External> is private, so GitLab has to allow your project to use it. Ask an owner or maintainer of the scanner project to do both:</p>
                    <ul>
                        <li>Add your project under <strong>Settings → CI/CD → Job token permissions</strong>.</li>
                        <li>Give everyone who runs your pipeline at least the <strong>Reporter</strong> role in the scanner project.</li>
                    </ul>
                    <p className="muted">No access? Publish your own copy from the <External href={`${SOURCE_URL}#setup`}>scanner source</External>.</p>
                </li>

                <li>
                    <h2>Add the scanner to your pipeline</h2>
                    <p>Add this to <code>.gitlab-ci.yml</code> in the main folder of your project. Create the file if you don’t have one.</p>
                    <CopyBlock text={component} label="pipeline code" />
                    <p className="muted">If the file already has an <code>include:</code> list, add only the <code>- component:</code> part to it. If it has a <code>stages:</code> list without <code>test</code>, add <code>test</code> to that list.</p>
                    <p><strong>You don’t need a dashboard address or an upload token.</strong> GitLab signs a short-lived token for each scan, and this dashboard uses it to check which project sent the report.</p>
                </li>

                <li>
                    <h2>Push a commit</h2>
                    <p>The push starts a pipeline with a job called <code>ai-security:scan</code>. When it finishes, your report is ready.</p>
                </li>
            </ol>

            <section className="setup-reports" id="reports" aria-labelledby="reports-title">
                <h2 id="reports-title"><FileSearch size={20} /> See your reports</h2>
                <ol>
                    <li>In your GitLab project, open <strong>Build → Jobs</strong> and select the latest <code>ai-security:scan</code> job.</li>
                    <li>Near the end of its log, the <code>[AIShield] Dashboard:</code> line shows your report link.</li>
                    <li>Open the link to see the findings, review fixes and push the ones you accept.</li>
                </ol>
                <p><strong>Save the link.</strong> Each scan has its own link, and this website has no list of reports. Anyone with the link can open the report, so share it only with people you trust.</p>
                <p className="muted">The full report files are also in the job’s artifacts, under <code>aishield-reports/</code>, for 7 days.</p>
            </section>

            <section className="setup-section" aria-labelledby="change-title">
                <h2 id="change-title">Change how AIShield scans</h2>
                <p>You can skip this part: a basic scan needs no settings. There are three places for settings, and each setting works in only one of them. All three are in the GitLab project that you scan.</p>
                <table className="settings-table">
                    <caption className="visually-hidden">Where each kind of setting goes</caption>
                    <thead><tr><th scope="col">Place</th><th scope="col">What goes there</th></tr></thead>
                    <tbody>
                        <tr><th scope="row"><a className="text-link" href="#config">1. Config file</a></th><td>Almost everything: what is scanned, limits, live tests and the ZAP address.</td></tr>
                        <tr><th scope="row"><a className="text-link" href="#inputs">2. Component inputs</a></th><td>Four settings that GitLab needs before the scan starts.</td></tr>
                        <tr><th scope="row"><a className="text-link" href="#variables">3. CI/CD variables</a></th><td>Keys and tokens, because they must stay secret.</td></tr>
                    </tbody>
                </table>
            </section>

            <section className="setup-section" id="config" aria-labelledby="config-title">
                <h2 id="config-title"><FileCog size={20} /> 1. Config file</h2>
                <p><strong>Where:</strong> a file named <code>{CONFIG_FILE}</code> in the main folder of your project.</p>
                <a className="button button-primary" href={`/${CONFIG_FILE}`} download={CONFIG_FILE}><Download size={16} /> Download {CONFIG_FILE}</a>
                <ol>
                    <li>Put the file in the main folder of your project and keep its name.</li>
                    <li>It contains every setting in this section, each switched off with a <code>#</code>. Remove the <code>#</code> in front of a setting to use it, and change its value.</li>
                    <li>Commit the file. The next scan uses it, and the job log names any setting it could not use.</li>
                </ol>
                <p>Anyone who can change this file can start live tests and choose where they are sent. If changes to <code>.gitlab-ci.yml</code> need approval in your project, require it for this file too.</p>
                {configGroups.map((g) => <Group key={g.id} group={g} />)}
                <p className="muted">A file named <code>.config</code> works too. If you scan another repository, put the file in the project that runs the pipeline. The other repository’s own file can only change how strict and how fast the scan is. The same limit applies to your file if your pipeline code is stored in another project.</p>
            </section>

            <section className="setup-section" id="inputs" aria-labelledby="inputs-title">
                <h2 id="inputs-title"><SlidersHorizontal size={20} /> 2. Component inputs</h2>
                <p><strong>Where:</strong> in <code>.gitlab-ci.yml</code>, under <code>inputs:</code>, below the <code>- component:</code> line. Add only the ones you want to change. This example turns on the ZAP scan:</p>
                <CopyBlock text={inputsExample} label="example with component inputs" />
                <SettingsTable settings={componentInputs} caption="Component inputs" />
            </section>

            <section className="setup-section" id="variables" aria-labelledby="variables-title">
                <h2 id="variables-title"><KeyRound size={20} /> 3. CI/CD variables</h2>
                <p><strong>Where:</strong> on the GitLab website, in your project, under <strong>Settings → CI/CD → Variables</strong>.</p>
                <p>Most projects need none. To test your app’s model, add only the key of its provider.</p>
                <ol>
                    <li>Select <strong>Add variable</strong> and choose <strong>Masked</strong>, so the value is hidden in job logs.</li>
                    <li>Turn <strong>Protect variable</strong> off if you also want to use it on feature branches.</li>
                    <li>Enter the name from this list as the key, and your secret as the value.</li>
                </ol>
                <SettingsTable settings={ciVariables} caption="CI/CD variables" />
            </section>

            <section className="setup-help" id="help" aria-labelledby="help-title">
                <h2 id="help-title">If something goes wrong</h2>
                <dl>
                    <dt>“Component not found”, or the image cannot be pulled</dt>
                    <dd>Your project or your account has no access to the scanner project. Check step 1.</dd>
                    <dt>The log has no dashboard link, or the upload fails</dt>
                    <dd>The log shows the reason after “Dashboard upload failed”. If the dashboard was busy or starting up, run the job again. If you once added <code>AISECURITY_UPLOAD_TOKEN</code> as a variable, delete it.</dd>
                    <dt>The ZAP job says “DAST target rejected”</dt>
                    <dd>The address must use HTTPS, and its exact host name must be in <code>AISECURITY_DAST_ALLOWED_HOSTS</code> in the config file.</dd>
                    <dt>A setting has no effect</dt>
                    <dd>Check that it is in the right place. The start of the job log says which file was read, and names settings that were ignored.</dd>
                    <dt>The pipeline fails with “unknown input”</dt>
                    <dd>Older versions had more inputs. Settings such as <code>enable-redteam</code> and <code>fail-on</code> are now in the config file, so move them there.</dd>
                    <dt>The report says the scan is incomplete</dt>
                    <dd>One of the checks did not finish. The report names it, and the job log shows why.</dd>
                </dl>
                <p>More about the <External href={`${SOURCE_URL}/blob/main/docs/LLM-RED-TEAMING.md`}>live tests and your own test cases</External> and the <External href={`${SOURCE_URL}/blob/main/docs/DAST-REDTEAM-SETUP.md`}>ZAP scan</External>. Members of the scanner project can also read the <External href={`${PROJECT_URL}/-/releases/${VERSION}`}>{VERSION} release</External>.</p>
            </section>
        </main>
    );
}
