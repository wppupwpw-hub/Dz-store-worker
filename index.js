// عامل فحص APK: يلتقط الإصدارات المرفوعة (scan_status = queued)، يحللها، ويكتب النتيجة.
// يعمل بمفتاح service_role، فلا يوضع في الواجهة أبدًا.
import { createClient } from "@supabase/supabase-js";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { createHash } from "node:crypto";
import http from "node:http";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseBadging, parseSigner, evaluate } from "./parse.js";

const { SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, VT_API_KEY } = process.env;
if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) { console.error("ضع SUPABASE_URL وSUPABASE_SERVICE_ROLE_KEY"); process.exit(1); }
const AAPT = process.env.AAPT || "aapt";
const APKSIGNER = process.env.APKSIGNER || "apksigner";
const CLAM = process.env.CLAM_BIN || "clamscan";
const POLL_MS = (+process.env.POLL_SECONDS || 10) * 1000;
const RESCAN_DAYS = +process.env.RESCAN_DAYS || 7;
const MAX_BYTES = 50 * 1048576;
// ClamAV يحتاج نحو 1.5 غ.ب ذاكرة. على خادم صغير (512 م.ب) ضع CLAM_ENABLED=false
const CLAM_ON = process.env.CLAM_ENABLED !== "false";

const sb = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } });
const run = promisify(execFile);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const log = (...a) => console.log(new Date().toISOString(), ...a);

async function sh(cmd, args) {
  try { const r = await run(cmd, args, { maxBuffer: 32 * 1024 * 1024, timeout: 300000 }); return { code: 0, out: r.stdout, err: r.stderr }; }
  catch (e) { return { code: typeof e.code === "number" ? e.code : -1, out: e.stdout || "", err: e.stderr || String(e.message) }; }
}

async function clamScan(file) {
  if (!CLAM_ON) return { status: "skipped", detail: "فحص ClamAV معطّل على هذا الخادم، راجع الملف يدويًا" };
  const r = await sh(CLAM, ["--no-summary", file]);
  if (r.code === 0) return { status: "ok" };
  if (r.code === 1) return { status: "infected", detail: r.out.split("\n")[0].replace(file + ": ", "").slice(0, 200) };
  return { status: "error", detail: ("ClamAV: " + r.err).slice(0, 200) };
}

async function virusTotal(sha) {
  if (!VT_API_KEY) return null;
  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/files/${sha}`, { headers: { "x-apikey": VT_API_KEY } });
    if (res.status === 404) return { known: false, malicious: 0, suspicious: 0 };
    if (!res.ok) return null;
    const s = (await res.json()).data?.attributes?.last_analysis_stats || {};
    return { known: true, malicious: s.malicious || 0, suspicious: s.suspicious || 0 };
  } catch { return null; }
}

async function fetchApk(path) {
  const { data, error } = await sb.storage.from("apks").download(path);
  if (error) throw new Error("تعذر تنزيل الملف: " + error.message);
  return Buffer.from(await data.arrayBuffer());
}

async function withTempFile(buf, fn) {
  const dir = await mkdtemp(join(tmpdir(), "apk-"));
  try { const file = join(dir, "app.apk"); await writeFile(file, buf); return await fn(file); }
  finally { await rm(dir, { recursive: true, force: true }); }
}

async function processVersion(v) {
  const { data: app, error } = await sb.from("apps").select("package_name,version_code,cert_sha256").eq("id", v.app_id).single();
  if (error) throw error;
  const buf = await fetchApk(v.apk_path);
  const sha = createHash("sha256").update(buf).digest("hex");
  const result = await withTempFile(buf, async (file) => {
    const b = await sh(AAPT, ["dump", "badging", file]);
    if (b.code === -1) return { status: "failed", checks: [{ name: "aapt", level: "fail", detail: "تعذر تشغيل aapt" }] };
    if (b.code !== 0 || !/^package:/m.test(b.out)) return { status: "blocked", checks: [{ name: "apk", level: "block", detail: "الملف ليس APK صالحًا" }] };
    const badging = parseBadging(b.out);
    const s = await sh(APKSIGNER, ["verify", "--print-certs", file]);
    const signer = s.code === -1 ? { error: "tool" } : { ok: s.code === 0, ...parseSigner(s.out) };
    const clam = await clamScan(file);
    const vt = await virusTotal(sha);
    const ev = evaluate({ app, badging, signer, clam, vt });
    if (v.version && badging.versionName && v.version !== badging.versionName)
      ev.checks.push({ name: "version_name", level: "warn", detail: `الإصدار المُدخل ${v.version} يخالف المكتوب في الحزمة ${badging.versionName}` });
    if (ev.status === "clean" && ev.checks.at(-1).level === "warn") ev.status = "warning";
    return { ...ev, badging, signer };
  });
  if (buf.length > MAX_BYTES) { result.status = "blocked"; result.checks.push({ name: "size", level: "block", detail: "الحجم أكبر من 50 م.ب" }); }
  await sb.from("app_versions").update({
    scan_status: result.status, apk_sha256: sha, apk_size: buf.length,
    version_code: result.badging?.versionCode ?? null, cert_sha256: result.signer?.cert ?? null,
    permissions: result.badging?.permissions ?? [], dangerous_permissions: (result.danger || []),
    scan_report: { checks: result.checks, scanned_at: new Date().toISOString() },
    last_rescan_at: new Date().toISOString(),
  }).eq("id", v.id);
  log("فُحص", v.id, "→", result.status);
}

async function claim() {
  const { data: rows } = await sb.from("app_versions").select("id").eq("scan_status", "queued").order("created_at").limit(1);
  if (!rows?.length) return null;
  const { data } = await sb.from("app_versions").update({ scan_status: "scanning", scan_started_at: new Date().toISOString() })
    .eq("id", rows[0].id).eq("scan_status", "queued").select().maybeSingle();
  return data;
}

async function recoverStuck() {
  const cut = new Date(Date.now() - 15 * 60000).toISOString();
  await sb.from("app_versions").update({ scan_status: "queued" }).eq("scan_status", "scanning").lt("scan_started_at", cut);
}

// إعادة فحص دورية للإصدارات المنشورة: عند ظهور تهديد يُوقف التطبيق فورًا
async function rescan() {
  if (!CLAM_ON) return;
  const cut = new Date(Date.now() - RESCAN_DAYS * 86400000).toISOString();
  const { data } = await sb.from("app_versions").select("id,app_id,apk_path,apps(status,current_version_id)")
    .eq("status", "approved").not("apk_path", "is", null).or(`last_rescan_at.is.null,last_rescan_at.lt.${cut}`).limit(20);
  for (const v of (data || []).filter((x) => x.apps?.status === "approved" && x.apps.current_version_id === x.id)) {
    try {
      const c = await withTempFile(await fetchApk(v.apk_path), clamScan);
      if (c.status === "error") { log("تعذر إعادة الفحص", v.id, c.detail); continue; }
      await sb.from("app_versions").update({ last_rescan_at: new Date().toISOString() }).eq("id", v.id);
      if (c.status === "infected") {
        await sb.from("apps").update({ status: "suspended", reject_reason: "أُوقف تلقائيًا: إعادة الفحص اكتشفت تهديدًا" }).eq("id", v.app_id);
        await sb.from("moderation_actions").insert({ app_id: v.app_id, version_id: v.id, action: "auto_suspend_rescan", reason: c.detail });
        log("أُوقف تلقائيًا", v.app_id, c.detail);
      }
    } catch (e) { log("خطأ إعادة الفحص", v.id, e.message); }
  }
}

// منفذ اختياري لمنصات تشترط منفذًا مفتوحًا (Web Service)
if (process.env.PORT) http.createServer((_, res) => res.end("ok")).listen(+process.env.PORT);

log("عامل الفحص يعمل", CLAM_ON ? "(ClamAV مفعّل)" : "(ClamAV معطّل)");
let lastRescan = 0, lastFresh = Date.now();
for (;;) {
  try {
    await recoverStuck();
    for (let v; (v = await claim());) {
      try { await processVersion(v); }
      catch (e) {
        log("فشل", v.id, e.message);
        await sb.from("app_versions").update({ scan_status: "failed", scan_report: { checks: [{ name: "worker", level: "fail", detail: String(e.message).slice(0, 300) }] } }).eq("id", v.id);
      }
    }
    if (CLAM_ON && Date.now() - lastFresh > 12 * 3600000) { lastFresh = Date.now(); await sh("freshclam", []); }
    if (Date.now() - lastRescan > 3600000) { lastRescan = Date.now(); await rescan(); }
  } catch (e) { log("خطأ الحلقة", e.message); }
  await sleep(POLL_MS);
}
