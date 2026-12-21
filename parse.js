// دوال نقية لتحليل مخرجات الأدوات وتقرير النتيجة (قابلة للاختبار دون شبكة)

const DANGEROUS = new Set([
  "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH",
  "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
  "READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS", "MANAGE_EXTERNAL_STORAGE",
  "BIND_DEVICE_ADMIN", "BIND_NOTIFICATION_LISTENER_SERVICE",
]);

export function parseBadging(text) {
  const line = /^package:.*$/m.exec(text)?.[0] || "";
  const get = (k) => new RegExp(`${k}='([^']*)'`).exec(line)?.[1] ?? null;
  const permissions = [...new Set([...text.matchAll(/^uses-permission(?:-sdk-23)?:\s*name='([^']+)'/gm)].map((m) => m[1]))].sort();
  const code = get("versionCode");
  return { packageName: get("name"), versionCode: code ? parseInt(code, 10) : null, versionName: get("versionName"), permissions };
}

export function dangerousPermissions(perms) {
  return perms.filter((p) => DANGEROUS.has(p.split(".").pop()));
}

// مخرج: apksigner verify --print-certs
export function parseSigner(out) {
  const certs = [...out.matchAll(/certificate SHA-256 digest:\s*([0-9a-f]{64})/gi)].map((m) => m[1].toLowerCase());
  return { certs, cert: certs[0] || null };
}

// يعيد { status, checks } حيث status أحد: clean | warning | blocked | failed
export function evaluate({ app, badging, signer, clam, vt }) {
  const checks = [];
  let level = 0; // 0 سليم، 1 تحذير، 2 حظر، 3 فشل أداة
  const add = (name, lv, detail) => { checks.push({ name, level: ["ok", "warn", "block", "fail"][lv], detail }); level = Math.max(level, lv); };

  if (badging.packageName !== app.package_name) add("package", 2, `معرف الحزمة داخل الملف (${badging.packageName}) لا يطابق المُدخل (${app.package_name})`);
  else add("package", 0, badging.packageName);

  if (app.version_code != null && badging.versionCode != null && badging.versionCode <= app.version_code)
    add("version_code", 2, `versionCode ${badging.versionCode} لا يزيد عن المنشور ${app.version_code}`);
  else add("version_code", 0, String(badging.versionCode));

  if (signer.error === "tool") add("signature", 3, "تعذر تشغيل apksigner");
  else if (!signer.ok || !signer.cert) add("signature", 2, "توقيع APK غير صالح");
  else if (app.cert_sha256 && signer.cert !== app.cert_sha256) add("cert_pin", 2, "شهادة التوقيع تختلف عن شهادة الإصدار المنشور");
  else add("signature", 0, signer.cert);

  if (clam.status === "infected") add("clamav", 2, clam.detail || "اكتشف ClamAV تهديدًا");
  else if (clam.status === "ok") add("clamav", 0, "سليم");
  else if (clam.status === "skipped") add("clamav", 1, clam.detail || "فحص ClamAV معطّل");
  else add("clamav", 3, clam.detail || "تعذر تشغيل ClamAV");

  if (vt) {
    if (vt.malicious >= 3) add("virustotal", 2, `${vt.malicious} محركات تعتبره خبيثًا`);
    else if (vt.malicious >= 1 || vt.suspicious >= 1) add("virustotal", 1, `${vt.malicious} خبيث، ${vt.suspicious} مشبوه`);
    else add("virustotal", 0, vt.known ? "لا تحذيرات" : "غير معروف لدى VirusTotal");
  }

  const danger = dangerousPermissions(badging.permissions);
  if (danger.length) add("permissions", 1, "أذونات حساسة: " + danger.join("، "));
  else add("permissions", 0, `${badging.permissions.length} إذنًا`);

  return { status: ["clean", "warning", "blocked", "failed"][level], checks, danger };
}
