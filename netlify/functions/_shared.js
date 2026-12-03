import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export function makeState() {
  const state = randomBytes(32).toString("hex");
  const secret = process.env.TIKTOK_OAUTH_STATE_SECRET;
  if (!secret) throw new Error("OAuth state secret is not configured");
  const signature = createHmac("sha256", secret).update(state).digest("hex");
  return `${state}.${signature}`;
}

export function validState(cookieValue, returnedState) {
  const secret = process.env.TIKTOK_OAUTH_STATE_SECRET;
  if (!secret || !cookieValue || !returnedState) return false;
  const [state, signature, extra] = cookieValue.split(".");
  if (extra || !state || !signature || state !== returnedState) return false;
  const expected = createHmac("sha256", secret).update(state).digest("hex");
  const a = Buffer.from(signature, "hex");
  const b = Buffer.from(expected, "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

export function getCookie(request, name) {
  const cookieHeader = request.headers.get("cookie") || "";
  const entry = cookieHeader.split(";").map(v => v.trim()).find(v => v.startsWith(`${name}=`));
  return entry ? decodeURIComponent(entry.slice(name.length + 1)) : null;
}
