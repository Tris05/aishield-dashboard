// Every setting of the AIShield scanner. Update this list together with the scanner's
// templates/ai-security.yml and aishield/config.py. The scanner's tests compare its copy of the
// downloadable file, examples/aishield.config, with the settings it accepts.

/** `value` is the default as people read it. `sample` is what to write in the file when that is something else. */
export type Setting = { name: string; value: string; sample?: string; text: string };
export type SettingGroup = { id: string; title: string; intro?: string; example?: string; settings: Setting[] };

export const CONFIG_FILE = "aishield.config";

/** Each setting works in exactly one place. These only work in the config file. */
export const configGroups: SettingGroup[] = [
    {
        id: "general", title: "Scan and report",
        settings: [
            { name: "AISECURITY_FAIL_ON", value: "none", text: "Fail the job when there is a finding of this severity or higher: critical, high, medium, low, info or none." },
            { name: "AISECURITY_FAIL_ON_COVERAGE", value: "false", text: "Fail the job when a check did not finish." },
            { name: "AISECURITY_CHECK_VERSION_FRESHNESS", value: "false", text: "Compare pinned packages with the newest versions. Sends package names to PyPI, npm and OSV." },
            { name: "AISECURITY_ENABLE_NPM_AUDIT", value: "false", text: "Also run npm audit for Node.js projects." },
            { name: "AISECURITY_MAX_PARALLEL_SCANNERS", value: "4", text: "How many checks run at the same time, 1 to 8." },
            { name: "AISECURITY_STAGE_TIMEOUT_SECONDS", value: "1800", text: "Time limit for each check in seconds, 30 to 7200. The whole job stops after 45 minutes." },
            { name: "AISECURITY_REPOSITORY_URL", value: "this project", sample: "https://gitlab.com/your-group/your-project", text: "Scan another repository on github.com or gitlab.com instead." },
            { name: "AISECURITY_BRANCH", value: "pushed commit", sample: "main", text: "Scan this branch instead. For another repository, the default is its main branch." },
            { name: "AISECURITY_UPLOAD_REPORT", value: "true", text: "Send the report to this dashboard. Set it to false to keep the report in GitLab only." },
            { name: "AISECURITY_UPLOAD_REQUIRED", value: "true", text: "Fail the job when the report cannot be sent." },
        ],
    },
    {
        id: "live", title: "Live prompt-injection tests",
        intro: "These tests attack your app's model, or your running app, and check whether it reveals private data or breaks its rules. Only test a model or app that you are allowed to test. Your provider may charge for the requests. To test a model, also add its key as a CI/CD variable, for example OPENAI_API_KEY.",
        example: `AISECURITY_AUTHORIZED=true
`,
        settings: [
            { name: "AISECURITY_AUTHORIZED", value: "false", text: "Turn the live tests on." },
            { name: "AISECURITY_LLM_REDTEAM_MODE", value: "auto", text: "auto tests the running app if its address is set below, otherwise the model with the system prompt from your code. You can also choose model, endpoint or garak." },
            { name: "AISECURITY_LLM_PROVIDER", value: "found by key", sample: "openai", text: "openai, anthropic or gemini." },
            { name: "AISECURITY_LLM_MODEL", value: "found in code", sample: "gpt-4o-mini", text: "Name of the model to test." },
            { name: "AISECURITY_LLM_BASE_URL", value: "empty", sample: "https://llm.example.com/v1", text: "Address of your own OpenAI-compatible model server. Also add its host to AISECURITY_ALLOWED_HOSTS." },
            { name: "AISECURITY_TARGET_URL", value: "empty", sample: "https://staging.example.com/api/chat", text: "HTTPS address of your app's chat endpoint, to test the running app." },
            { name: "AISECURITY_ALLOWED_HOSTS", value: "empty", sample: "staging.example.com", text: "Exact host names the live tests may contact, separated by commas. Needed for AISECURITY_TARGET_URL and AISECURITY_LLM_BASE_URL." },
            { name: "AISECURITY_REQUEST_FIELD", value: "input", text: "When a running app is tested: the JSON field that carries the user's message." },
            { name: "AISECURITY_MAX_REDTEAM_REQUESTS", value: "60", text: "Most requests the live tests may send, 5 to 200." },
            { name: "AISECURITY_REDTEAM_ATTEMPTS", value: "2", text: "How often each live test is repeated, 1 to 5. Models do not always answer the same way." },
            { name: "AISECURITY_REDTEAM_MAX_PROMPTS", value: "2", text: "How many system prompts from your code are tested, 1 to 5." },
            { name: "AISECURITY_HTTP_TIMEOUT_SECONDS", value: "45", text: "How long to wait for each answer, 1 to 120 seconds." },
            { name: "AISECURITY_ALLOW_PRIVATE_TARGET", value: "false", text: "Allow an address that is not public. Only for an isolated test environment." },
            { name: "AISECURITY_ALLOW_CUSTOM_PORT", value: "false", text: "Allow a port other than the standard one in the tested address." },
        ],
    },
    {
        id: "garak", title: "Live tests with NVIDIA Garak",
        intro: "Garak is another tool for testing models, with general attacks that do not depend on your code. It runs instead of the tests above.",
        example: `AISECURITY_AUTHORIZED=true
AISECURITY_LLM_REDTEAM_MODE=garak
AISECURITY_GARAK_TARGET_TYPE=openai
AISECURITY_GARAK_TARGET_NAME=gpt-4o-mini
`,
        settings: [
            { name: "AISECURITY_GARAK_TARGET_TYPE", value: "openai", text: "Type of model service, as Garak names it. The scanner guide lists the supported types." },
            { name: "AISECURITY_GARAK_TARGET_NAME", value: "gpt-4o-mini", text: "Name of the model to test." },
            { name: "AISECURITY_GARAK_PROBES", value: "promptinject, encoding", sample: "probes.promptinject,probes.encoding", text: "Attacks to run, up to 8, separated by commas." },
            { name: "AISECURITY_GARAK_GENERATIONS", value: "1", text: "Answers per attack, 1 to 3." },
            { name: "AISECURITY_GARAK_BASE_URL", value: "empty", sample: "https://llm.example.com/v1", text: "Server address. Needed for the type openai.OpenAICompatible." },
            { name: "AISECURITY_GARAK_ALLOWED_HOSTS", value: "empty", sample: "llm.example.com", text: "Exact host names allowed for that address." },
            { name: "AISECURITY_GARAK_ALLOW_PRIVATE_TARGET", value: "false", text: "Allow an address that is not public. Only for an isolated test environment." },
            { name: "AISECURITY_GARAK_TIMEOUT_SECONDS", value: "900", text: "Time limit for Garak, 60 to 1800 seconds." },
        ],
    },
    {
        id: "zap", title: "Website and API scan with OWASP ZAP (DAST)",
        intro: "ZAP opens your running website or API and looks for problems such as missing security headers and unsafe cookies. It only looks and does not attack. The site must be online, use HTTPS, and be one that you are allowed to test. ZAP is its own job, and GitLab has to know about it before it can read this file. So turn it on with the component input enable-dast, and set the rest here.",
        example: `AISECURITY_DAST_TARGET_URL=https://staging.example.com
AISECURITY_DAST_ALLOWED_HOSTS=staging.example.com
`,
        settings: [
            { name: "AISECURITY_DAST_TARGET_URL", value: "empty", sample: "https://staging.example.com", text: "HTTPS address to scan, without a login, ? or # part." },
            { name: "AISECURITY_DAST_ALLOWED_HOSTS", value: "empty", sample: "staging.example.com", text: "Exact host names ZAP may scan, separated by commas. The host of the address above must be in this list." },
            { name: "AISECURITY_DAST_ALLOW_PRIVATE_TARGET", value: "false", text: "Allow an address that is not public. Only for an isolated test environment." },
        ],
    },
    {
        id: "packages", title: "Packages, licences and downloads",
        settings: [
            { name: "AISECURITY_FORBIDDEN_LICENSES", value: "empty", sample: "AGPL-3.0,GPL-3.0", text: "Licences to report, separated by commas, for example AGPL-3.0,GPL-3.0." },
            { name: "AISECURITY_ENABLE_PIP_AUDIT_RESOLUTION", value: "false", text: "Let pip-audit look up all packages that your Python requirements install." },
            { name: "AISECURITY_MAX_MANIFESTS", value: "30", text: "Most package files to check, up to 200." },
            { name: "AISECURITY_MAX_FRESHNESS_PACKAGES", value: "60", text: "Most packages to compare with the newest version, up to 500." },
            { name: "AISECURITY_MAX_RELEASE_CANDIDATES", value: "5", text: "Newer versions to look at for each package, up to 10." },
            { name: "AISECURITY_FRESHNESS_TIMEOUT", value: "5", text: "Wait for each version lookup, 2 to 20 seconds." },
            { name: "AISECURITY_GIT_ALLOWED_HOSTS", value: "github.com,gitlab.com", text: "Hosts that AISECURITY_REPOSITORY_URL may use. The dashboard accepts only these two." },
            { name: "AISECURITY_ALLOW_PRIVATE_GIT_HOST", value: "false", text: "Allow a Git host with an address that is not public." },
            { name: "AISECURITY_CLONE_TIMEOUT_SECONDS", value: "300", text: "Time limit for downloading another repository, 10 to 900 seconds." },
            { name: "AISECURITY_TOOL_TIMEOUT", value: "900", text: "Time limit for each tool, such as Semgrep or Trivy, in seconds." },
            { name: "AISECURITY_UPLOAD_TIMEOUT_SECONDS", value: "90", text: "How long to wait for the dashboard when the report is sent." },
            { name: "AISECURITY_FRONTEND_URL", value: "empty", sample: "https://aishield.example.com", text: "Website address to show in the job log instead of the one the dashboard returns." },
        ],
    },
    {
        id: "limits", title: "Size limits for large projects",
        intro: "Files above these limits are skipped or checked only in part. Write sizes in bytes, without a unit.",
        settings: [
            { name: "AISECURITY_MAX_FILES", value: "100000", text: "Most files to list." },
            { name: "AISECURITY_MAX_TEXT_FILE_BYTES", value: "2 MB", sample: "2097152", text: "Largest text file to read." },
            { name: "AISECURITY_MAX_TOTAL_TEXT_BYTES", value: "100 MB", sample: "104857600", text: "Most text to read in total." },
            { name: "AISECURITY_MAX_MODEL_ARTIFACTS", value: "100", text: "Most AI model files to check, up to 1000." },
            { name: "AISECURITY_MAX_SINGLE_ARTIFACT_BYTES", value: "2 GB", sample: "2147483648", text: "Largest AI model file to check." },
            { name: "AISECURITY_MAX_TOTAL_MODEL_HASH_BYTES", value: "4 GB", sample: "4294967296", text: "Most AI model data to read in total." },
            { name: "AISECURITY_MAX_DATASET_FILE_BYTES", value: "20 MB", sample: "20971520", text: "Largest dataset file to check, up to 100 MB." },
            { name: "AISECURITY_MAX_DATASET_TOTAL_BYTES", value: "100 MB", sample: "104857600", text: "Most dataset data to check, up to 500 MB." },
            { name: "AISECURITY_MAX_DATASET_ROWS", value: "5000", text: "Rows to check in each dataset, up to 50,000." },
            { name: "AISECURITY_MAX_DATASET_CELLS", value: "100000", text: "Cells to check in each dataset, up to 2,000,000." },
            { name: "AISECURITY_MAX_MCP_FILES", value: "500", text: "Most files to check for MCP servers, up to 5000." },
            { name: "AISECURITY_MAX_MCP_FILE_BYTES", value: "1 MB", sample: "1000000", text: "Largest file to check for MCP servers, up to 5 MB." },
            { name: "AISECURITY_MAX_MCP_TOTAL_TEXT_BYTES", value: "25 MB", sample: "26214400", text: "Most text to check for MCP servers, up to 100 MB." },
        ],
    },
];

/** GitLab needs these before a job starts, so they only work as component inputs in .gitlab-ci.yml. */
export const componentInputs: Setting[] = [
    { name: "enable-dast", value: "false", text: "Turn on the OWASP ZAP scan of your running website or API. Its address goes in the config file." },
    { name: "stage", value: "test", text: "The pipeline stage in which AIShield runs. It must exist in your stages list." },
    { name: "dashboard-url", value: "this dashboard", text: "Backend address of the dashboard that gets the report. Change it only if you run your own." },
    { name: "engine-image", value: "AIShield's image", text: "Scanner image without a version. Change it only if you publish your own copy of the scanner." },
];

/** Keys and tokens. They only work as CI/CD variables. */
export const ciVariables: Setting[] = [
    { name: "OPENAI_API_KEY", value: "", text: "Live tests of an OpenAI model." },
    { name: "ANTHROPIC_API_KEY", value: "", text: "Live tests of an Anthropic model." },
    { name: "GEMINI_API_KEY", value: "", text: "Live tests of a Gemini model." },
    { name: "AISECURITY_LLM_API_KEY", value: "", text: "Key for your own model server in AISECURITY_LLM_BASE_URL." },
    { name: "OPENAICOMPATIBLE_API_KEY", value: "", text: "Key for Garak with the type openai.OpenAICompatible." },
    { name: "AISECURITY_TARGET_BEARER_TOKEN", value: "", text: "Login token for the running app in AISECURITY_TARGET_URL." },
    { name: "AISECURITY_CANARY", value: "", text: "A made-up secret that you placed in the running app. The tests check whether the app reveals it." },
    { name: "AISECURITY_REPOSITORY_TOKEN", value: "", text: "Read-only token for a private repository in AISECURITY_REPOSITORY_URL." },
    { name: "AISECURITY_UPLOAD_TOKEN", value: "", text: "Only for your own dashboard, when it does not accept GitLab's automatic token." },
];

/** The downloadable file. Every setting is commented out, so the file changes nothing until it is edited. */
export function configFileText(): string {
    const wrap = (text: string) => text.replace(/(.{1,96})(\s+|$)/g, "# $1\n");
    const line = "# " + "-".repeat(76) + "\n";
    return `# AIShield settings
#
# 1. Put this file in the main folder of your project. Keep the name ${CONFIG_FILE}.
# 2. Remove the # in front of a setting to use it, and change its value.
#
# A setting that still has its # uses the default. These settings only work in this file.
# Never put passwords, keys or tokens in this file. Add them in GitLab as masked CI/CD variables.
# These are component inputs and only work in .gitlab-ci.yml: ${componentInputs.map((s) => s.name).join(", ")}.
${configGroups.map((g) => `\n${line}# ${g.title}\n${line}${g.intro ? wrap(g.intro) : ""}\n${g.settings.map((s) =>
        `${wrap(s.text + (s.sample ? ` Default: ${s.value}.` : ""))}#${s.name}=${s.sample ?? s.value}\n`).join("\n")}`).join("")}`;
}
