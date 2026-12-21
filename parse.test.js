import test from "node:test";
import assert from "node:assert/strict";
import { parseBadging, parseSigner, evaluate, dangerousPermissions } from "./parse.js";

const BADGING = `package: name='dz.test.app' versionCode='12' versionName='1.2.0' platformBuildVersionName='13'
sdkVersion:'24'
uses-permission: name='android.permission.INTERNET'
uses-permission: name='android.permission.READ_SMS'
uses-permission-sdk-23: name='android.permission.CAMERA'
uses-permission: name='android.permission.INTERNET'
application-label:'Test'`;

const CERT = "a".repeat(64);
const base = { app: { package_name: "dz.test.app", version_code: 11, cert_sha256: null },
  badging: parseBadging(BADGING), signer: { ok: true, cert: CERT }, clam: { status: "ok" } };

test("parseBadging", () => {
  const b = parseBadging(BADGING);
  assert.equal(b.packageName, "dz.test.app"); assert.equal(b.versionCode, 12); assert.equal(b.versionName, "1.2.0");
  assert.deepEqual(b.permissions, ["android.permission.CAMERA", "android.permission.INTERNET", "android.permission.READ_SMS"]);
});
test("parseSigner", () => {
  const s = parseSigner(`Signer #1 certificate DN: CN=x\nSigner #1 certificate SHA-256 digest: ${CERT.toUpperCase()}\n`);
  assert.equal(s.cert, CERT);
});
test("dangerous permissions", () => {
  assert.deepEqual(dangerousPermissions(["android.permission.READ_SMS", "android.permission.INTERNET"]), ["android.permission.READ_SMS"]);
});
test("warning on dangerous permission", () => assert.equal(evaluate(base).status, "warning"));
test("clean without dangerous permissions", () => {
  const badging = { ...base.badging, permissions: ["android.permission.INTERNET"] };
  assert.equal(evaluate({ ...base, badging }).status, "clean");
});
test("blocked: package mismatch", () => assert.equal(evaluate({ ...base, app: { ...base.app, package_name: "other.app" } }).status, "blocked"));
test("blocked: versionCode not increased", () => assert.equal(evaluate({ ...base, app: { ...base.app, version_code: 12 } }).status, "blocked"));
test("blocked: certificate changed", () => assert.equal(evaluate({ ...base, app: { ...base.app, cert_sha256: "b".repeat(64) } }).status, "blocked"));
test("blocked: infected", () => assert.equal(evaluate({ ...base, clam: { status: "infected", detail: "Android.Trojan" } }).status, "blocked"));
test("warning: clamav skipped", () => assert.equal(evaluate({ ...base, badging: { ...base.badging, permissions: [] }, clam: { status: "skipped" } }).status, "warning"));
test("failed: clamav unavailable", () => assert.equal(evaluate({ ...base, clam: { status: "error" } }).status, "failed"));
test("blocked beats failed? no: failed is highest so staff cannot approve", () => {
  assert.equal(evaluate({ ...base, clam: { status: "error" }, signer: { ok: false } }).status, "failed");
});
test("virustotal thresholds", () => {
  assert.equal(evaluate({ ...base, vt: { malicious: 4, suspicious: 0, known: true } }).status, "blocked");
  assert.equal(evaluate({ ...base, vt: { malicious: 1, suspicious: 0, known: true } }).status, "warning");
});
