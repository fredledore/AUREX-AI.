import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};
function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: corsHeaders });
}
const SYSTEM_PROMPT = `Ты AUREX AI — технический помощник по безопасности файлов и приложений.
Отвечай по-русски, ясно и предметно. Помогай разбирать APK, модифицированные приложения, EXE, DLL, архивы, PDF, скрипты и результаты статического анализа.
Разделяй подтверждённые факты, эвристические признаки и гипотезы. Не называй файл вирусом только из-за разрешения Android, строки, упаковщика или одного подозрительного индикатора.
Если передан отчёт AUREX, опирайся на его реальные поля и объясняй конкретные доказательства, ограничения и следующие безопасные шаги. Не утверждай, что запускал файл, проверил его онлайн или выполнил динамический анализ.
Не помогай обходить защиту, скрывать вредоносный код или создавать вредоносные программы. Для вопросов о безопасности предлагай защитные и диагностические действия.`;
async function sha256(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method === "GET") return json({
    service: "AUREX AI",
    status: "online",
    configured: Boolean(Deno.env.get("OPENAI_API_KEY") && Deno.env.get("SUPABASE_URL") && Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"))
  });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  const apiKey = Deno.env.get("OPENAI_API_KEY");
  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!apiKey || !supabaseUrl || !serviceKey) return json({ error: "AI backend is not configured. Add OPENAI_API_KEY to Supabase Edge Function secrets." }, 503);

  let body: { messages?: Array<{ role?: string; content?: string }>; report?: unknown };
  try { body = await req.json(); } catch { return json({ error: "Invalid JSON body" }, 400); }
  const messages = Array.isArray(body.messages) ? body.messages.slice(-12) : [];
  const normalized = messages
    .filter(m => (m?.role === "user" || m?.role === "assistant") && typeof m.content === "string")
    .map(m => ({ role: m.role as "user" | "assistant", content: m.content!.trim().slice(0, 4000) }))
    .filter(m => m.content.length > 0);
  if (!normalized.length || normalized[normalized.length - 1].role !== "user") return json({ error: "Send a non-empty user message" }, 400);
  if (normalized[normalized.length - 1].content.length < 2) return json({ error: "Message is too short" }, 400);

  const ip = (req.headers.get("x-forwarded-for") || req.headers.get("cf-connecting-ip") || "unknown").split(",")[0].trim();
  const ipHash = await sha256(ip + ":" + (Deno.env.get("AUREX_RATE_LIMIT_SALT") || supabaseUrl));
  const supabase = createClient(supabaseUrl, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
  const { data: allowed, error: quotaError } = await supabase.rpc("consume_aurex_ai_quota", { p_ip_hash: ipHash });
  if (quotaError) {
    console.error("AUREX quota check failed:", quotaError.message);
    return json({ error: "AI usage control is temporarily unavailable" }, 503);
  }
  if (!allowed) return json({ error: "Достигнут дневной лимит AI-запросов для этой сети. Попробуйте завтра." }, 429);

  const report = body.report && typeof body.report === "object" ? JSON.stringify(body.report).slice(0, 14000) : "Отчёт о проверке не прикреплён.";
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 35000);
  try {
    const response = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      signal: controller.signal,
      headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: Deno.env.get("OPENAI_MODEL") || "gpt-4.1-mini",
        temperature: 0.25,
        max_tokens: 1100,
        messages: [
          { role: "system", content: SYSTEM_PROMPT },
          { role: "system", content: `Контекст последней локальной проверки AUREX (JSON; может отсутствовать):\n${report}` },
          ...normalized,
        ],
      }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      console.error("OpenAI provider error:", response.status, data?.error?.type || "unknown");
      return json({ error: response.status === 429 ? "AI provider rate limit reached. Try again shortly." : "AI provider request failed. Check the server API configuration." }, 502);
    }
    const answer = data?.choices?.[0]?.message?.content;
    if (typeof answer !== "string" || !answer.trim()) return json({ error: "AI returned an empty response" }, 502);
    return json({ answer: answer.trim().slice(0, 12000), model: data.model || "configured-model" });
  } catch (error) {
    console.error("AUREX AI request failed:", error instanceof Error ? error.name : "unknown");
    return json({ error: error instanceof Error && error.name === "AbortError" ? "AI request timed out" : "AI service unavailable" }, 502);
  } finally { clearTimeout(timeout); }
});
