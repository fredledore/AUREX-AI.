const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json; charset=utf-8"
};

const BUCKET = "aurex-cloud-quarantine";
const MAX_BYTES = 50 * 1024 * 1024;
const RULES = [
  {
    id: "powershell-encoded-command",
    severity: "high",
    title: "Encoded PowerShell command",
    explanation: "Командная строка PowerShell содержит маркер запуска закодированной команды. Это часто используется для сокрытия сценариев, но требует проверки контекста.",
    pattern: /(?:powershell|pwsh)(?:\.exe)?[^\r\n]{0,180}\s-(?:e|enc|encodedcommand)\b/i
  },
  {
    id: "process-injection-api",
    severity: "high",
    title: "Process injection API",
    explanation: "Найдены API, которые могут использоваться для записи в память другого процесса и удалённого запуска потока.",
    pattern: /\b(?:WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|VirtualAllocEx)\b/i
  },
  {
    id: "credential-dumping",
    severity: "high",
    title: "Credential dumping indicator",
    explanation: "Найдены строки, связанные с извлечением учётных данных или дампом памяти LSASS.",
    pattern: /\b(?:mimikatz|sekurlsa|lsass\.exe.{0,80}MiniDump|comsvcs\.dll.{0,100}MiniDump)\b/i
  },
  {
    id: "ransomware-shadow-delete",
    severity: "high",
    title: "Shadow copy deletion command",
    explanation: "Найдены команды удаления теневых копий или каталогов резервного копирования, что встречается в сценариях ransomware.",
    pattern: /\b(?:vssadmin.{0,100}delete\s+shadows|wbadmin.{0,100}delete\s+catalog|wmic.{0,100}shadowcopy.{0,100}delete)\b/i
  },
  {
    id: "script-download-execute",
    severity: "medium",
    title: "Download-and-execute pattern",
    explanation: "Обнаружена комбинация загрузки содержимого из сети и динамического выполнения сценария.",
    pattern: /(?:DownloadString|DownloadFile|Invoke-WebRequest|Start-BitsTransfer)[\s\S]{0,180}(?:Invoke-Expression|IEX|FromBase64String|\.Invoke\s*\()/i
  },
  {
    id: "dynamic-code-execution",
    severity: "medium",
    title: "Dynamic code execution",
    explanation: "Найдены вызовы динамического выполнения кода. Они встречаются и в легитимных приложениях, поэтому важен контекст.",
    pattern: /\b(?:eval|new\s+Function)\s*\(/i
  },
  {
    id: "persistence-registry",
    severity: "medium",
    title: "Autorun persistence indicator",
    explanation: "Найдены команды или ключи реестра, которые могут закреплять программу в автозапуске Windows.",
    pattern: /(?:CurrentVersion\\Run|schtasks(?:\.exe)?[^\r\n]{0,100}\/create|reg(?:\.exe)?\s+add[^\r\n]{0,160}\\Run)/i
  },
  {
    id: "linux-persistence",
    severity: "medium",
    title: "Linux persistence indicator",
    explanation: "Найдены пути или команды, связанные с cron, SSH authorized_keys или автозапуском systemd.",
    pattern: /(?:\/etc\/cron\.[\w.-]+|authorized_keys|systemctl\s+(?:enable|edit))/i
  },
  {
    id: "macro-auto-execution",
    severity: "medium",
    title: "Office macro auto-execution marker",
    explanation: "Найдены имена автоматически запускаемых макросов Office. Наличие макроса само по себе не доказывает вредоносность.",
    pattern: /\b(?:AutoOpen|Document_Open|Workbook_Open|Auto_Open)\b/i
  },
  {
    id: "browser-credential-access",
    severity: "medium",
    title: "Browser credential access indicator",
    explanation: "Найдены строки, связанные с хранилищами браузерных паролей и cookie.",
    pattern: /(?:Login Data|Local State|Cookies\b|Web Data\b).{0,100}(?:decrypt|sqlite|password|cookie)/i
  }
];

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: corsHeaders });
}

function storageObjectUrl(baseUrl, path) {
  return baseUrl + "/storage/v1/object/authenticated/" + BUCKET + "/" +
    path.split("/").map(encodeURIComponent).join("/");
}

function deleteObjectUrl(baseUrl, path) {
  return baseUrl + "/storage/v1/object/" + BUCKET + "/" +
    path.split("/").map(encodeURIComponent).join("/");
}

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return json({ status: "error", message: "Method not allowed" }, 405);

  const baseUrl = (Deno.env.get("SUPABASE_URL") || "").replace(/\/+$/, "");
  const apiKey = Deno.env.get("SUPABASE_ANON_KEY") || Deno.env.get("SUPABASE_PUBLISHABLE_KEY") || "";
  const authorization = request.headers.get("Authorization") || "";
  if (!baseUrl || !apiKey || !authorization.startsWith("Bearer ")) {
    return json({ status: "error", message: "Cloud scanner is not configured" }, 500);
  }

  const userResponse = await fetch(baseUrl + "/auth/v1/user", {
    headers: { apikey: apiKey, Authorization: authorization }
  });
  if (!userResponse.ok) return json({ status: "error", message: "Authentication required" }, 401);
  const user = await userResponse.json();

  let payload;
  try {
    payload = await request.json();
  } catch {
    return json({ status: "error", message: "Invalid JSON body" }, 400);
  }

  const path = String(payload?.path || "");
  const claimedSize = Number(payload?.size);
  if (!path.startsWith(user.id + "/") || path.includes("..") || path.length > 500) {
    return json({ status: "error", message: "Invalid object path" }, 403);
  }
  if (!Number.isSafeInteger(claimedSize) || claimedSize <= 0 || claimedSize > MAX_BYTES) {
    return json({ status: "error", message: "Cloud scan supports files up to 50 MB on the current infrastructure plan" }, 413);
  }

  let result;
  let cleanupFailed = false;
  try {
    const download = await fetch(storageObjectUrl(baseUrl, path), {
      headers: { apikey: apiKey, Authorization: authorization }
    });
    if (!download.ok || !download.body) {
      throw new Error("Unable to read the uploaded object (HTTP " + download.status + ")");
    }

    const reader = download.body.getReader();
    const decoder = new TextDecoder("windows-1252");
    let carry = "";
    let scannedBytes = 0;
    let firstBytes = new Uint8Array(0);
    const findings = [];
    const matched = new Set();

    while (true) {
      const part = await reader.read();
      if (part.done) break;
      scannedBytes += part.value.byteLength;
      if (scannedBytes > MAX_BYTES || scannedBytes > claimedSize) {
        await reader.cancel("Cloud scan size guard");
        throw new Error("Uploaded object size does not match the scan request");
      }
      if (firstBytes.length < 16) {
        const joined = new Uint8Array(firstBytes.length + part.value.length);
        joined.set(firstBytes);
        joined.set(part.value.subarray(0, 16 - firstBytes.length), firstBytes.length);
        firstBytes = joined;
      }

      const decoded = decoder.decode(part.value, { stream: true });
      const text = carry + decoded;
      for (const rule of RULES) {
        if (findings.length >= 100 || matched.has(rule.id)) continue;
        const match = rule.pattern.exec(text);
        if (!match) continue;
        matched.add(rule.id);
        findings.push({
          id: rule.id,
          severity: rule.severity,
          title: rule.title,
          explanation: rule.explanation,
          source: "Потоковое содержимое файла",
          evidence: match[0].slice(0, 180),
          kind: "cloud-static"
        });
      }
      carry = text.slice(-4096);
    }
    const finalText = carry + decoder.decode();
    for (const rule of RULES) {
      if (findings.length >= 100 || matched.has(rule.id)) continue;
      const match = rule.pattern.exec(finalText);
      if (match) {
        matched.add(rule.id);
        findings.push({
          id: rule.id,
          severity: rule.severity,
          title: rule.title,
          explanation: rule.explanation,
          source: "Конец файла",
          evidence: match[0].slice(0, 180),
          kind: "cloud-static"
        });
      }
    }

    if (scannedBytes !== claimedSize) {
      throw new Error("Uploaded object size does not match the declared file size");
    }

    result = {
      status: "completed",
      engine: "AUREX Cloud Rules",
      engineVersion: "1.0.0",
      checkedAt: new Date().toISOString(),
      scannedBytes,
      fileSize: scannedBytes,
      findings,
      limitations: [
        "Выполнен потоковый поиск собственных статических эвристик AUREX; файл не запускался.",
        "В этой версии не выполняется распаковка архивов на сервере, декомпиляция, YARA-сканирование или поведенческая песочница.",
        "Подключён один собственный облачный движок; независимые коммерческие антивирусные движки не подключены."
      ]
    };
  } catch (error) {
    result = { status: "error", message: error instanceof Error ? error.message : "Cloud scan failed" };
  } finally {
    const deleted = await fetch(deleteObjectUrl(baseUrl, path), {
      method: "DELETE",
      headers: { apikey: apiKey, Authorization: authorization }
    }).catch(() => null);
    cleanupFailed = !deleted || !deleted.ok;
  }

  if (cleanupFailed) {
    result = result || { status: "error", message: "Cloud scan failed" };
    result.limitations = [...(result.limitations || []), "Сервер не подтвердил удаление временного объекта; удалите его через настройки хранилища."];
  }
  return json(result, result.status === "completed" ? 200 : 422);
});
