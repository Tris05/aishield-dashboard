import { CONFIG_FILE, configFileText } from "@/lib/scannerSettings";

export const dynamic = "force-static";

export function GET() {
    return new Response(configFileText(), {
        headers: { "Content-Type": "text/plain; charset=utf-8", "Content-Disposition": `attachment; filename="${CONFIG_FILE}"` },
    });
}
