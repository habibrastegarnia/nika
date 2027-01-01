const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store, no-cache, must-revalidate" } });
const cors = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS", "Access-Control-Allow-Headers": "Content-Type,Authorization", "Access-Control-Max-Age": "86400" };
const enc = new TextEncoder();
const b64 = (bytes) => {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
};
const unb64 = (value) => Uint8Array.from(atob(value), c => c.charCodeAt(0));
const b64url = (bytes) => b64(bytes).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
const fromB64url = (value) => unb64(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4));
const hex = (bytes) => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
const PBKDF2_ITERATIONS = 100000;
const normalizeDigits = (value) => String(value).replace(/[۰-۹]/g, d => String("۰۱۲۳۴۵۶۷۸۹".indexOf(d))).replace(/[٠-٩]/g, d => String("٠١٢٣٤٥٦٧٨٩".indexOf(d)));
async function hmac(secret, value) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(value)));
}
async function passwordHash(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" }, key, 256));
  return "pbkdf2$" + PBKDF2_ITERATIONS + "$" + b64url(salt) + "$" + b64url(bits);
}
async function passwordVerify(password, stored) {
  const parts = stored.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 10000 || iterations > PBKDF2_ITERATIONS) return false;
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt: fromB64url(parts[2]), iterations, hash: "SHA-256" }, key, 256));
  const a = b64url(bits), b = parts[3];
  return a.length === b.length && a === b;
}
async function createToken(manager, env) {
  const head = b64url(enc.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const body = b64url(enc.encode(JSON.stringify({ sub: manager.id, exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 30 })));
  const input = head + "." + body;
  return input + "." + b64url(await hmac(env.JWT_SECRET, input));
}
async function readSignedPayload(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  const parts = token.split(".");
  if (parts.length !== 3 || !env.JWT_SECRET) return null;
  const expected = b64url(await hmac(env.JWT_SECRET, parts[0] + "." + parts[1]));
  if (expected !== parts[2]) return null;
  let payload;
  try { payload = JSON.parse(new TextDecoder().decode(fromB64url(parts[1]))); } catch { return null; }
  if (!payload.sub || !Number.isFinite(payload.exp) || payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}
async function getManager(request, env) {
  const payload = await readSignedPayload(request, env);
  if (!payload || payload.typ === "building_user") return null;
  return await env.DB.prepare("SELECT id, full_name, phone, CASE WHEN email LIKE '%@no-email.invalid' THEN NULL ELSE email END AS email, email_verified, created_at FROM managers WHERE id = ?").bind(payload.sub).first();
}
async function getBuildingUserSession(request, env) {
  const payload = await readSignedPayload(request, env);
  if (!payload || payload.typ !== "building_user" || !payload.building_id || !payload.building_name) return null;
  if(payload.sid){
    const activeSession=await env.DB.prepare("SELECT id FROM building_user_sessions WHERE id=? AND user_id=? AND building_id=? AND logged_out_at IS NULL LIMIT 1").bind(payload.sid,payload.sub,payload.building_id).first();
    if(!activeSession)return null;
    await env.DB.prepare("UPDATE building_user_sessions SET last_activity_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=? AND logged_out_at IS NULL AND last_activity_at<datetime('now','-2 minutes')").bind(payload.sid,payload.sub).run();
  }
  return {
    id: payload.sub,
    sessionId: payload.sid || null,
    fullName: payload.full_name || "",
    phone: payload.phone || "",
    buildingId: payload.building_id,
    buildingName: payload.building_name,
    relations: Array.isArray(payload.relations) ? payload.relations : []
  };
}

async function getBuildingUserProfile(request, env) {
  const session = await getBuildingUserSession(request, env);
  if (!session) return null;
  const user = await env.DB.prepare(
    "SELECT id,full_name,phone,building_id FROM building_users WHERE id=? AND building_id=? LIMIT 1"
  ).bind(session.id,session.buildingId).first();
  if (!user) return null;
  const relationRows = await env.DB.prepare(
    "SELECT r.relation_type,u.unit_number,u.floor_number FROM building_user_unit_relations r JOIN building_units u ON u.id=r.unit_id WHERE r.user_id=? AND r.building_id=? AND (r.end_date IS NULL OR r.end_date='' OR r.end_date>=?) ORDER BY u.floor_number DESC,u.unit_number ASC"
  ).bind(user.id,user.building_id,iranJalaliFullDate().date).all();
  const relations = (relationRows.results || []).map(r => ({
    unitNumber:r.unit_number,
    floorNumber:r.floor_number,
    relationType:r.relation_type
  }));
  return {
    id:user.id,
    fullName:user.full_name || "",
    phone:user.phone || "",
    buildingId:user.building_id,
    buildingName:session.buildingName,
    relations
  };
}

async function getActiveBuildingRule(buildingId, env) {
  return await env.DB.prepare("SELECT id,version,title,body,is_enforced FROM building_rules WHERE building_id=? AND is_active=1 ORDER BY version DESC LIMIT 1").bind(buildingId).first();
}
async function getUserRuleAcceptance(request, env) {
  const user = await getBuildingUserSession(request, env);
  if (!user) return json({ error: "UNAUTHORIZED" }, 401);
  const rule = await getActiveBuildingRule(user.buildingId, env);
  if (!rule) return json({ required: false, enabled: false, rule: null });
  const accepted = await env.DB.prepare("SELECT id FROM building_rule_acceptances WHERE user_id=? AND rule_id=? LIMIT 1").bind(user.id,rule.id).first();
  return json({ required: !!rule.is_enforced && !accepted, enabled: !!rule.is_enforced, rule: { id:rule.id,version:rule.version,title:rule.title,body:rule.body } });
}
async function saveUserRuleAcceptance(data, request, env) {
  const user = await getBuildingUserSession(request, env);
  if (!user) return json({ error: "UNAUTHORIZED" }, 401);
  if (data.accepted !== true) return json({ error: "ACCEPTANCE_REQUIRED" }, 400);
  const rule = await getActiveBuildingRule(user.buildingId, env);
  if (!rule || !rule.is_enforced) return json({ error: "RULE_ACCEPTANCE_NOT_REQUIRED" }, 409);
  const existing = await env.DB.prepare("SELECT id FROM building_rule_acceptances WHERE user_id=? AND rule_id=? LIMIT 1").bind(user.id,rule.id).first();
  if (existing) return json({ ok:true,alreadyAccepted:true });
  const device = data.device && typeof data.device === "object" ? data.device : {};
  const clean = (value,max) => { const result=String(value??"").trim(); return result ? result.slice(0,max) : null; };
  const id = crypto.randomUUID();
  await env.DB.prepare("INSERT OR IGNORE INTO building_rule_acceptances (id,building_id,rule_id,rule_version,user_id,full_name_snapshot,ip_address,user_agent,device_type,device_model,os_name,os_version,installation_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")
    .bind(id,user.buildingId,rule.id,rule.version,user.id,user.fullName||"",request.headers.get("cf-connecting-ip")||null,request.headers.get("user-agent")||null,clean(device.type,40),clean(device.model,120),clean(device.os,80),clean(device.osVersion,40),clean(device.installationId,100)).run();
  const saved = await env.DB.prepare("SELECT id,accepted_at FROM building_rule_acceptances WHERE user_id=? AND rule_id=? LIMIT 1").bind(user.id,rule.id).first();
  return json({ ok:true,acceptanceId:saved?.id||id,acceptedAt:saved?.accepted_at||null });
}
async function getBuildingRuleAcceptances(manager, env) {
  const building = await env.DB.prepare("SELECT id FROM buildings WHERE manager_id=?").bind(manager.id).first();
  if (!building) return json({ error:"BUILDING_NOT_FOUND" },404);
  const rows = await env.DB.prepare("SELECT a.id,a.user_id,a.full_name_snapshot,a.rule_version,a.accepted_at,a.ip_address,a.device_type,a.device_model,a.os_name,a.os_version,a.installation_id,u.phone FROM building_rule_acceptances a JOIN building_users u ON u.id=a.user_id WHERE a.building_id=? ORDER BY a.accepted_at DESC").bind(building.id).all();
  return json({ acceptances:rows.results||[] });
}
async function hasRequiredRuleAcceptance(user, env) {
  const rule = await getActiveBuildingRule(user.buildingId,env);
  if (!rule || !rule.is_enforced) return false;
  const accepted = await env.DB.prepare("SELECT id FROM building_rule_acceptances WHERE user_id=? AND rule_id=? LIMIT 1").bind(user.id,rule.id).first();
  return !accepted;
}

async function getBuildingUserManagerAccess(request, env) {
  const user = await getBuildingUserSession(request, env);
  if (!user) return json({ error: "UNAUTHORIZED" }, 401);
  const rows = await env.DB.prepare("SELECT r.id,r.title FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id WHERE a.building_id=? AND a.user_id=? AND r.building_id=? AND r.is_active=1 ORDER BY r.title")
    .bind(user.buildingId,user.id,user.buildingId).all();
  const permissionRows = await env.DB.prepare("SELECT DISTINCT p.permission_key,p.category,p.title,p.description FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id JOIN manager_role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id WHERE a.building_id=? AND a.user_id=? AND r.building_id=? AND r.is_active=1 ORDER BY p.category,p.title")
    .bind(user.buildingId,user.id,user.buildingId).all();
  const permissions = (permissionRows.results || []).map(p => ({ key:p.permission_key,category:p.category,title:p.title,description:p.description }));
  return json({ hasAccess: permissions.length > 0, roles: (rows.results || []).map(r => ({ id:r.id,title:r.title })), permissions });
}

async function getDelegatedManagerContext(request,env,requiredPermissions){
 const user=await getBuildingUserSession(request,env);if(!user)return {error:json({error:"UNAUTHORIZED"},401)};
 const rows=await env.DB.prepare("SELECT DISTINCT p.permission_key FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id AND r.building_id=a.building_id AND r.is_active=1 JOIN manager_role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id WHERE a.building_id=? AND a.user_id=?").bind(user.buildingId,user.id).all();
 const keys=new Set((rows.results||[]).map(x=>x.permission_key));
 if(!requiredPermissions.some(key=>keys.has(key)))return {error:json({error:"FORBIDDEN"},403)};
 const building=await env.DB.prepare("SELECT manager_id FROM buildings WHERE id=?").bind(user.buildingId).first();
 if(!building)return {error:json({error:"BUILDING_NOT_FOUND"},404)};
 return {user,manager:{id:building.manager_id},permissions:keys};
}
async function getDelegatedPermissions(request,env){
 const context=await getDelegatedManagerContext(request,env,["manage_user_roles"]);
 if(context.error)return context.error;
 const keys=[...context.permissions],placeholders=keys.map(()=>"?").join(",");
 const rows=await env.DB.prepare("SELECT id,permission_key AS key,category,title,description FROM permissions WHERE permission_key IN ("+placeholders+") ORDER BY category,title").bind(...keys).all();
 return json({permissions:rows.results||[]});
}
async function saveDelegatedManagerRole(data,request,env,editId=null){
 const context=await getDelegatedManagerContext(request,env,["manage_user_roles"]);
 if(context.error)return context.error;
 if(editId){
  const existing=await env.DB.prepare("SELECT p.permission_key FROM manager_role_permissions rp JOIN permissions p ON p.id=rp.permission_id JOIN manager_roles r ON r.id=rp.role_id WHERE r.id=? AND r.building_id=?").bind(editId,context.user.buildingId).all();
  if((existing.results||[]).some(x=>!context.permissions.has(x.permission_key)))return json({error:"ROLE_PERMISSION_SCOPE_FORBIDDEN"},403);
 }
 return await saveManagerRole(data,context.manager,env,editId);
}
async function saveDelegatedManagerRolePermissions(data,roleId,request,env){
 const context=await getDelegatedManagerContext(request,env,["manage_user_roles"]);
 if(context.error)return context.error;
 const keys=Array.isArray(data.permissionKeys)?data.permissionKeys:[];
 if(keys.some(key=>!context.permissions.has(key)))return json({error:"PERMISSION_SCOPE_FORBIDDEN"},403);
 return await saveManagerRolePermissions(data,roleId,context.manager,env);
}
async function createBuildingUserToken(user, env) {
  const head = b64url(enc.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const body = b64url(enc.encode(JSON.stringify({
    typ: "building_user",
    sub: user.id,
    full_name: user.full_name,
    phone: user.phone,
    building_id: user.building_id,
    building_name: user.building_name,
    sid: user.sessionId || null,
    relations: user.relations || [],
    exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 30
  })));
  const input = head + "." + body;
  return input + "." + b64url(await hmac(env.JWT_SECRET, input));
}
async function bodyJson(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > 1200000) throw new Error("REQUEST_TOO_LARGE");
  return await request.json();
}
function validEmail(value) { return typeof value === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) && value.length <= 254; }
function validPhone(value) { return typeof value === "string" && /^\+?[0-9]{7,15}$/.test(normalizeDigits(value)); }
async function requestSignupOtp(data, env) {
  if (!env.JWT_SECRET) return json({ error: "SERVER_NOT_CONFIGURED" }, 503);
  if (!env.EMAIL || !env.MAIL_FROM) return json({ error: "EMAIL_SENDING_NOT_CONFIGURED" }, 503);
  const fullName = String(data.fullName || "").trim();
  const phone = normalizeDigits(String(data.phone || "").trim());
  const email = String(data.email || "").trim().toLowerCase();
  const password = String(data.password || "");
  if (fullName.length < 3 || fullName.length > 120 || !validPhone(phone) || !validEmail(email) || password.length < 8 || password.length > 128)
    return json({ error: "INVALID_INPUT", message: "نام، شماره موبایل، ایمیل یا رمز عبور معتبر نیست." }, 400);
  const existing = await env.DB.prepare("SELECT id FROM managers WHERE phone = ? OR email = ? LIMIT 1").bind(phone, email).first();
  if (existing) return json({ error: "ACCOUNT_EXISTS" }, 409);
  const pendingId = crypto.randomUUID();
  const otpId = crypto.randomUUID();
  const otp = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
  const hashedPassword = await passwordHash(password);
  const otpHash = hex(await hmac(env.JWT_SECRET, "signup:" + email + ":" + otp));
  await env.DB.batch([
    env.DB.prepare("DELETE FROM pending_registrations WHERE phone = ? OR email = ?").bind(phone, email),
    env.DB.prepare("DELETE FROM email_otps WHERE email = ? AND purpose = 'signup'").bind(email),
    env.DB.prepare("INSERT INTO pending_registrations (id,full_name,phone,email,password_hash,expires_at) VALUES (?,?,?,?,?,datetime('now','+10 minutes'))").bind(pendingId, fullName, phone, email, hashedPassword),
    env.DB.prepare("INSERT INTO email_otps (id,manager_id,email,code_hash,purpose,expires_at) VALUES (?,NULL,?,?,'signup',datetime('now','+10 minutes'))").bind(otpId, email, otpHash)
  ]);
  try {
    await env.EMAIL.send({ from: env.MAIL_FROM, to: email, subject: "کد تأیید ثبت‌نام نیکا", text: "کد تأیید شما: " + otp + "\nاین کد تا ۱۰ دقیقه معتبر است.", html: "<div dir='rtl' style='font-family:Arial'><h2>تأیید ایمیل نیکا</h2><p>کد تأیید شما:</p><h1 style='letter-spacing:6px'>" + otp + "</h1><p>این کد تا ۱۰ دقیقه معتبر است.</p></div>" });
  } catch (e) {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM pending_registrations WHERE id = ?").bind(pendingId),
      env.DB.prepare("DELETE FROM email_otps WHERE id = ?").bind(otpId)
    ]);
    return json({ error: "EMAIL_DELIVERY_FAILED" }, 502);
  }
  return json({ ok: true, message: "کد تأیید ارسال شد." });
}
async function verifySignup(data, env) {
  const email = String(data.email || "").trim().toLowerCase();
  const code = String(data.code || "").trim();
  if (!validEmail(email) || !/^[0-9]{6}$/.test(code)) return json({ error: "INVALID_INPUT" }, 400);
  const otp = await env.DB.prepare("SELECT id,code_hash,attempts FROM email_otps WHERE email = ? AND purpose = 'signup' AND consumed_at IS NULL AND expires_at > CURRENT_TIMESTAMP ORDER BY created_at DESC LIMIT 1").bind(email).first();
  const pending = await env.DB.prepare("SELECT id,full_name,phone,email,password_hash FROM pending_registrations WHERE email = ? AND expires_at > CURRENT_TIMESTAMP").bind(email).first();
  if (!otp || !pending) return json({ error: "OTP_EXPIRED_OR_MISSING" }, 400);
  if (otp.attempts >= 5) return json({ error: "OTP_ATTEMPTS_EXCEEDED" }, 429);
  const supplied = hex(await hmac(env.JWT_SECRET, "signup:" + email + ":" + code));
  if (supplied !== otp.code_hash) {
    await env.DB.prepare("UPDATE email_otps SET attempts = attempts + 1 WHERE id = ?").bind(otp.id).run();
    return json({ error: "INVALID_OTP" }, 400);
  }
  const managerId = crypto.randomUUID();
  await env.DB.batch([
    env.DB.prepare("INSERT INTO managers (id,full_name,phone,email,password_hash,email_verified) VALUES (?,?,?,?,?,1)").bind(managerId, pending.full_name, pending.phone, pending.email, pending.password_hash),
    env.DB.prepare("UPDATE email_otps SET consumed_at = CURRENT_TIMESTAMP WHERE id = ?").bind(otp.id),
    env.DB.prepare("DELETE FROM pending_registrations WHERE id = ?").bind(pending.id),
    env.DB.prepare("DELETE FROM email_otps WHERE email = ? AND purpose = 'signup' AND id != ?").bind(email, otp.id)
  ]);
  const manager = { id: managerId, full_name: pending.full_name, phone: pending.phone, email: pending.email, email_verified: 1 };
  return json({ ok: true, token: await createToken(manager, env), manager });
}
async function registerManager(data, env) {
  if (!env.JWT_SECRET) return json({ error: "SERVER_NOT_CONFIGURED" }, 503);
  const fullName = String(data.fullName || "").trim();
  const phone = normalizeDigits(String(data.phone || "").trim());
  const password = String(data.password || "");
  if (fullName.length < 3 || fullName.length > 120 || !validPhone(phone) || password.length < 8 || password.length > 128)
    return json({ error: "INVALID_INPUT", message: "نام، شماره موبایل یا رمز عبور معتبر نیست." }, 400);
  const existing = await env.DB.prepare("SELECT id FROM managers WHERE phone = ?").bind(phone).first();
  if (existing) return json({ error: "ACCOUNT_EXISTS" }, 409);
  const managerId = crypto.randomUUID();
  const hashedPassword = await passwordHash(password);
  const placeholderEmail = phone + "@no-email.invalid";
  await env.DB.prepare("INSERT INTO managers (id,full_name,phone,email,password_hash,email_verified) VALUES (?,?,?,?,?,0)")
    .bind(managerId, fullName, phone, placeholderEmail, hashedPassword).run();
  const manager = { id: managerId, full_name: fullName, phone, email: null, email_verified: 0 };
  return json({ ok: true, token: await createToken(manager, env), manager }, 201);
}
async function login(data, env) {
  const phone = normalizeDigits(String(data.phone || "").trim());
  const password = String(data.password || "");
  const today=iranJalaliFullDate().date;
  if (!validPhone(phone) || !password || password.length > 128) return json({ error: "INVALID_CREDENTIALS" }, 401);
  const manager = await env.DB.prepare("SELECT id,full_name,phone,email,email_verified,password_hash,created_at FROM managers WHERE phone = ? LIMIT 1").bind(phone).first();
  if (!manager || !(await passwordVerify(password, manager.password_hash))) return json({ error: "INVALID_CREDENTIALS" }, 401);
  delete manager.password_hash;
  return json({ ok: true, token: await createToken(manager, env), manager });
}
async function loginBuildingUser(data, env) {
  const phone = normalizeDigits(String(data.phone || "").trim());
  const password = String(data.password || "");
  const today=iranJalaliFullDate().date;
  if (!validPhone(phone) || !password || password.length > 128 || !env.JWT_SECRET) return json({ error: "INVALID_CREDENTIALS" }, 401);
  const rows = await env.DB.prepare("SELECT u.id,u.full_name,u.phone,u.password_hash,b.id AS building_id,b.name AS building_name,(SELECT bu.unit_number FROM building_user_unit_relations r JOIN building_units bu ON bu.id=r.unit_id WHERE r.user_id=u.id AND r.building_id=u.building_id AND (r.end_date IS NULL OR r.end_date='' OR r.end_date>=?) ORDER BY r.created_at,r.id LIMIT 1) AS default_unit_number FROM building_users u JOIN buildings b ON b.id=u.building_id WHERE u.phone=? ORDER BY u.created_at,u.id").bind(today,phone).all();
  const matches = [];
  for (const row of rows.results || []) {
    let verified = false;
    if (row.password_hash) {
      verified = await passwordVerify(password, row.password_hash);
    } else if (row.default_unit_number !== null && row.default_unit_number !== undefined) {
      verified = password === normalizeDigits(String(row.default_unit_number));
      if (verified) {
        const migratedHash = await passwordHash(password);
        await env.DB.prepare("UPDATE building_users SET password_hash=? WHERE id=? AND password_hash IS NULL").bind(migratedHash, row.id).run();
      }
    }
    if (verified) matches.push(row);
  }
  if (matches.length !== 1) {
    return json({ error: matches.length > 1 ? "AMBIGUOUS_USER_LOGIN" : "INVALID_CREDENTIALS" }, 401);
  }
  const user = matches[0];
  const relationRows = await env.DB.prepare("SELECT r.relation_type,u.unit_number,u.floor_number FROM building_user_unit_relations r JOIN building_units u ON u.id=r.unit_id WHERE r.user_id=? AND r.building_id=? AND (r.end_date IS NULL OR r.end_date='' OR r.end_date>=?) ORDER BY u.floor_number,u.unit_number,r.created_at").bind(user.id,user.building_id,iranJalaliFullDate().date).all();
  const relations = (relationRows.results || []).map(r => ({
    unitNumber: r.unit_number,
    floorNumber: r.floor_number,
    relationType: r.relation_type
  }));
  const sessionId=crypto.randomUUID();
  await env.DB.prepare("INSERT INTO building_user_sessions (id,building_id,user_id) VALUES (?,?,?)").bind(sessionId,user.building_id,user.id).run();
  const sessionUser = { ...user, relations, sessionId };
  return json({
    ok: true,
    token: await createBuildingUserToken(sessionUser, env),
    user: {
      id: user.id,
      fullName: user.full_name || "",
      phone: user.phone,
      buildingName: user.building_name,
      relations
    }
  });
}
async function saveBuilding(data, manager, env) {
  const name = String(data.name || "").trim();
  const address = String(data.address || "").trim();
  const phone = normalizeDigits(String(data.phone || "").trim());
  const floors = Number(data.residentialFloors);
  const parking = Number(data.parkingFloors ?? 0);
  const perFloor = data.unitsPerFloor;
  if (name.length < 2 || name.length > 160 || address.length < 5 || address.length > 1000 || (phone && !validPhone(phone)) ||
      !Number.isInteger(floors) || floors < 1 || floors > 100 || !Number.isInteger(parking) || parking < 0 || parking > 20 ||
      !Array.isArray(perFloor) || perFloor.length !== floors || perFloor.some(n => !Number.isInteger(n) || n < 1 || n > 100)) {
    return json({ error: "INVALID_BUILDING_DATA" }, 400);
  }
  const total = perFloor.reduce((a, b) => a + b, 0);
  if (total > 1000) return json({ error: "TOO_MANY_UNITS" }, 400);
  let logoBytes = null;
  let logoMime = null;
  if (data.logoBase64) {
    logoMime = String(data.logoMime || "").toLowerCase();
    if (!["image/png", "image/jpeg", "image/webp"].includes(logoMime)) return json({ error: "INVALID_LOGO_TYPE" }, 400);
    const raw = String(data.logoBase64).replace(/^data:[^;]+;base64,/, "");
    if (raw.length > 280000) return json({ error: "LOGO_TOO_LARGE" }, 413);
    try { logoBytes = unb64(raw); } catch { return json({ error: "INVALID_LOGO" }, 400); }
    if (logoBytes.byteLength > 200000) return json({ error: "LOGO_TOO_LARGE" }, 413);
  }
  const existing = await env.DB.prepare("SELECT id,residential_floors FROM buildings WHERE manager_id = ?").bind(manager.id).first();
  if (existing) return json({ error: "BUILDING_ALREADY_EXISTS" }, 409);
  const buildingId = crypto.randomUUID();
  const statements = [env.DB.prepare("INSERT INTO buildings (id,manager_id,name,address,phone,residential_floors,parking_floors,total_units,logo_mime,logo_data) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(buildingId, manager.id, name, address, phone||null, floors, parking, total, logoMime, logoBytes), env.DB.prepare("INSERT INTO building_rules (id,building_id,version,title,body,is_active,is_enforced) VALUES (?,?,1,?,?,1,0)").bind(crypto.randomUUID(),buildingId,"قوانین و مقررات اولیه ساختمان","تمامی مالکان، ساکنان و استفاده‌کنندگان از واحدهای ساختمان موظف‌اند قوانین و مقررات ساختمان و کلیه مصوبات هیأت‌مدیره را رعایت کنند. این تعهد در تمام مدت مالکیت یا سکونت و ارتباط با ساختمان لازم‌الرعایه است.")];
  for (let i = 0; i < floors; i++) {
    statements.push(env.DB.prepare("INSERT INTO building_floors (id,building_id,floor_number,units_count) VALUES (?,?,?,?)").bind(crypto.randomUUID(), buildingId, i + 1, perFloor[i]));
    for (let unit = 1; unit <= perFloor[i]; unit++) {
      statements.push(env.DB.prepare("INSERT INTO building_units (id,building_id,floor_number,unit_number) VALUES (?,?,?,?)").bind(crypto.randomUUID(), buildingId, i + 1, unit));
    }
  }
  await env.DB.batch(statements);
  return json({ ok: true, building: { id: buildingId, name, address, residentialFloors: floors, parkingFloors: parking, unitsPerFloor: perFloor, totalUnits: total, hasLogo: !!logoBytes } }, 201);
}

async function updateBuilding(data, manager, env) {
  const name = String(data.name || "").trim();
  const address = String(data.address || "").trim();
  const phone = normalizeDigits(String(data.phone || "").trim());
  const floors = Number(data.residentialFloors);
  const parking = Number(data.parkingFloors ?? 0);
  const perFloor = data.unitsPerFloor;
  const existing = await env.DB.prepare("SELECT id,residential_floors FROM buildings WHERE manager_id = ?").bind(manager.id).first();
  if (!existing) return json({ error: "BUILDING_NOT_FOUND" }, 404);
  if (name.length < 2 || name.length > 160 || address.length < 5 || address.length > 1000 || (phone && !validPhone(phone)) ||
      !Number.isInteger(floors) || floors !== Number(existing.residential_floors) ||
      !Number.isInteger(parking) || parking < 0 || parking > 20 ||
      !Array.isArray(perFloor) || perFloor.length !== floors ||
      perFloor.some(n => !Number.isInteger(n) || n < 1 || n > 100)) {
    return json({ error: "INVALID_BUILDING_DATA" }, 400);
  }
  const savedFloors = await env.DB.prepare("SELECT floor_number,units_count FROM building_floors WHERE building_id = ? ORDER BY floor_number").bind(existing.id).all();
  const floorRows = savedFloors.results || [];
  if (floorRows.length !== perFloor.length || floorRows.some((row, i) => Number(row.floor_number) !== i + 1 || Number(row.units_count) !== perFloor[i])) {
    return json({ error: "BUILDING_STRUCTURE_LOCKED" }, 409);
  }
  let logoBytes = null;
  let logoMime = null;
  if (data.logoBase64) {
    logoMime = String(data.logoMime || "").toLowerCase();
    if (!["image/png", "image/jpeg", "image/webp"].includes(logoMime)) return json({ error: "INVALID_LOGO_TYPE" }, 400);
    const raw = String(data.logoBase64).replace(/^data:[^;]+;base64,/, "");
    if (raw.length > 280000) return json({ error: "LOGO_TOO_LARGE" }, 413);
    try { logoBytes = unb64(raw); } catch { return json({ error: "INVALID_LOGO" }, 400); }
    if (logoBytes.byteLength > 200000) return json({ error: "LOGO_TOO_LARGE" }, 413);
  }
  await env.DB.prepare("UPDATE buildings SET name=?,address=?,phone=?,parking_floors=?,logo_mime=COALESCE(?,logo_mime),logo_data=COALESCE(?,logo_data),updated_at=CURRENT_TIMESTAMP WHERE id=? AND manager_id=?")
    .bind(name, address, phone||null, parking, logoMime, logoBytes, existing.id, manager.id).run();
  return await getBuilding(manager, env);
}

async function getUnits(manager, env) {
  const building = await env.DB.prepare("SELECT id,residential_floors FROM buildings WHERE manager_id = ?").bind(manager.id).first();
  if (!building) return json({ error: "BUILDING_NOT_FOUND" }, 404);
  const rows = await env.DB.prepare("SELECT id,floor_number,unit_number,resident_count,area_m2 FROM building_units WHERE building_id = ? ORDER BY floor_number,unit_number").bind(building.id).all();
  return json({ floorCount: building.residential_floors, units: rows.results || [] });
}
async function saveUnits(data, manager, env, editId = null) {
  const building = await env.DB.prepare("SELECT id,residential_floors,total_units FROM buildings WHERE manager_id = ?").bind(manager.id).first();
  if (!building) return json({ error: "BUILDING_NOT_FOUND" }, 404);
  const optInt = v => v == null || String(v).trim() === "" ? null : Number(normalizeDigits(v));
  const unitNumber = optInt(data.unitNumber), floorNumber = optInt(data.floorNumber), residents = optInt(data.residentCount);
  const area = data.areaM2 == null || String(data.areaM2).trim() === "" ? null : Number(normalizeDigits(data.areaM2));
  if ((unitNumber !== null && (!Number.isInteger(unitNumber) || unitNumber < 1 || unitNumber > 10000)) || (floorNumber !== null && (!Number.isInteger(floorNumber) || floorNumber < 1 || floorNumber > building.residential_floors)) || (residents !== null && (!Number.isInteger(residents) || residents < 0 || residents > 100)) || (area !== null && (!Number.isFinite(area) || area <= 0 || area > 10000))) return json({ error: "INVALID_UNITS_DATA" }, 400);
  const seed = await env.DB.prepare("SELECT COUNT(*) AS count, COALESCE(SUM(CASE WHEN area_m2 = 0 AND resident_count = 0 THEN 1 ELSE 0 END),0) AS empty_count FROM building_units WHERE building_id = ?").bind(building.id).first();
  const expected = await env.DB.prepare("SELECT COALESCE(SUM(units_count),0) AS count FROM building_floors WHERE building_id = ?").bind(building.id).first();
  if (!editId && Number(seed?.count || 0) > 0 && Number(seed.count) === Number(expected?.count || -1) && Number(seed.count) === Number(building.total_units || 0) && Number(seed.empty_count) === Number(seed.count)) {
    await env.DB.prepare("DELETE FROM building_units WHERE building_id = ?").bind(building.id).run();
  }
  if (unitNumber !== null && floorNumber !== null) {
    const duplicate = await env.DB.prepare("SELECT id FROM building_units WHERE building_id = ? AND floor_number = ? AND unit_number = ? AND (? IS NULL OR id != ?) LIMIT 1").bind(building.id, floorNumber, unitNumber, editId, editId).first();
    if (duplicate) return json({ error: "UNIT_ALREADY_EXISTS" }, 409);
  }
  if (editId) {
    const existing = await env.DB.prepare("SELECT id FROM building_units WHERE id = ? AND building_id = ?").bind(editId, building.id).first();
    if (!existing) return json({ error: "UNIT_NOT_FOUND" }, 404);
    await env.DB.prepare("UPDATE building_units SET floor_number=?,unit_number=?,resident_count=?,area_m2=? WHERE id=? AND building_id=?").bind(floorNumber,unitNumber,residents,area,editId,building.id).run();
    await env.DB.prepare("UPDATE buildings SET total_units=(SELECT COUNT(*) FROM building_units WHERE building_id=?),updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(building.id,building.id).run();
    return json({ok:true,id:editId,updated:true});
  }
  const id = crypto.randomUUID();
  await env.DB.batch([env.DB.prepare("INSERT INTO building_units (id,building_id,floor_number,unit_number,resident_count,area_m2) VALUES (?,?,?,?,?,?)").bind(id, building.id, floorNumber, unitNumber, residents, area), env.DB.prepare("UPDATE buildings SET total_units = (SELECT COUNT(*) FROM building_units WHERE building_id = ?), updated_at = CURRENT_TIMESTAMP WHERE id = ?").bind(building.id, building.id)]);
  return json({ ok: true, id, unitNumber, floorNumber });
}
async function deleteUnit(id, manager, env) {
  const building = await env.DB.prepare("SELECT id FROM buildings WHERE manager_id=?").bind(manager.id).first();
  if (!building) return json({error:"BUILDING_NOT_FOUND"},404);
  const result = await env.DB.prepare("DELETE FROM building_units WHERE id=? AND building_id=?").bind(id,building.id).run();
  if (!result.meta?.changes) return json({error:"UNIT_NOT_FOUND"},404);
  await env.DB.prepare("UPDATE buildings SET total_units=(SELECT COUNT(*) FROM building_units WHERE building_id=?),updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(building.id,building.id).run();
  return json({ok:true});
}

async function getUsers(manager, env) {
  const building = await env.DB.prepare("SELECT id FROM buildings WHERE manager_id = ?").bind(manager.id).first();
  if (!building) return json({ error: "BUILDING_NOT_FOUND" }, 404);
  const rows = await env.DB.prepare("SELECT id,gender,full_name,birth_date,national_id,phone,emergency_phone,is_board_member,created_at FROM building_users WHERE building_id = ? ORDER BY created_at DESC").bind(building.id).all();
  const relations = await env.DB.prepare("SELECT r.id,r.user_id,r.unit_id,r.relation_type,r.start_date,r.end_date,u.floor_number,u.unit_number FROM building_user_unit_relations r JOIN building_units u ON u.id=r.unit_id WHERE r.building_id=? ORDER BY u.floor_number,u.unit_number,r.created_at").bind(building.id).all();
  const byUser = new Map();
  for (const relation of relations.results || []) {
    const item = { id: relation.id, unitId: relation.unit_id, relationType: relation.relation_type, startDate: relation.start_date, endDate: relation.end_date, floorNumber: relation.floor_number, unitNumber: relation.unit_number };
    if (!byUser.has(relation.user_id)) byUser.set(relation.user_id, []);
    byUser.get(relation.user_id).push(item);
  }
  return json({ users: (rows.results || []).map(user => ({ ...user, relations: byUser.get(user.id) || [] })) });
}
async function saveUser(data, manager, env, editId = null) {
  const building = await env.DB.prepare("SELECT id FROM buildings WHERE manager_id = ?").bind(manager.id).first();
  if (!building) return json({ error: "BUILDING_NOT_FOUND" }, 404);
  const clean = (v, max) => { const s = String(v ?? "").trim(); return s ? s.slice(0, max) : null; };
  const isBoardMember = data.isBoardMember===true || data.isBoardMember===1 ? 1 : 0;
  const gender = clean(data.gender, 20), fullName = clean(data.fullName, 160), birthDate = clean(normalizeDigits(data.birthDate ?? ""), 20), nationalId = clean(normalizeDigits(data.nationalId ?? ""), 20), phone = clean(normalizeDigits(data.phone ?? ""), 20), emergencyPhone = clean(normalizeDigits(data.emergencyPhone ?? ""), 20);
  if (!fullName || fullName.length<3 || !phone || !/^\+?[0-9]{7,15}$/.test(phone) || (gender && !["مرد","زن","نامشخص"].includes(gender)) || (emergencyPhone && !/^\+?[0-9]{7,15}$/.test(emergencyPhone)) || (nationalId && !/^[0-9]{5,20}$/.test(nationalId))) return json({ error: "INVALID_USER_DATA" }, 400);
  if(phone){
    const duplicate=await env.DB.prepare("SELECT id FROM building_users WHERE building_id=? AND phone=? AND (? IS NULL OR id<>?) LIMIT 1").bind(building.id,phone,editId,editId).first();
    if(duplicate)return json({error:"PHONE_ALREADY_EXISTS"},409);
  }
  const userId = editId || crypto.randomUUID();
  if (editId) {
    const existing = await env.DB.prepare("SELECT id FROM building_users WHERE id=? AND building_id=?").bind(editId,building.id).first();
    if (!existing) return json({error:"USER_NOT_FOUND"},404);
  }
  const normalizedRelations = [];
  if (Array.isArray(data.relations)) {
    if (data.relations.length > 100) return json({error:"INVALID_USER_RELATIONS"},400);
    for (const relation of data.relations) {
      const unitId = clean(relation.unitId, 80);
      const type = clean(relation.relationType, 20);
      const startDate = clean(normalizeDigits(relation.startDate ?? ""), 10);
      const endDate = clean(normalizeDigits(relation.endDate ?? ""), 10);
      const validDate = value => { if (!value) return true; if (!/^\d{4}\/\d{2}\/\d{2}$/.test(value)) return false; const month=Number(value.slice(5,7)), day=Number(value.slice(8,10)), year=Number(value.slice(0,4)); const max=month<=6?31:month<=11?30:([1,5,9,13,17,22,26,30].includes(year%33)?30:29); return month>=1 && month<=12 && day>=1 && day<=max; };
      if (!unitId || !["owner","resident"].includes(type) || !validDate(startDate) || !validDate(endDate) || (startDate && endDate && endDate < startDate)) return json({error:"INVALID_USER_RELATIONS"},400);
      const unit = await env.DB.prepare("SELECT id FROM building_units WHERE id=? AND building_id=?").bind(unitId,building.id).first();
      if (!unit) return json({error:"INVALID_USER_RELATIONS"},400);
      let relationId = null;
      if (relation.id) {
        const existingRelation = await env.DB.prepare("SELECT id FROM building_user_unit_relations WHERE id=? AND building_id=? AND user_id=?").bind(String(relation.id),building.id,userId).first();
        if (!existingRelation || !editId) return json({error:"INVALID_USER_RELATIONS"},400);
        relationId = existingRelation.id;
      }
      normalizedRelations.push({relationId,unitId,type,startDate,endDate});
    }
  }
  if (editId) {
    const newPassword = String(data.password || "").trim();
    if (newPassword && (newPassword.length < 6 || newPassword.length > 128)) return json({error:"INVALID_USER_PASSWORD"},400);
    if (newPassword) {
      const hashedPassword = await passwordHash(newPassword);
      await env.DB.prepare("UPDATE building_users SET gender=?,full_name=?,birth_date=?,national_id=?,phone=?,emergency_phone=?,is_board_member=?,password_hash=? WHERE id=? AND building_id=?").bind(gender,fullName,birthDate,nationalId,phone,emergencyPhone,isBoardMember,hashedPassword,editId,building.id).run();
    } else {
      await env.DB.prepare("UPDATE building_users SET gender=?,full_name=?,birth_date=?,national_id=?,phone=?,emergency_phone=?,is_board_member=? WHERE id=? AND building_id=?").bind(gender,fullName,birthDate,nationalId,phone,emergencyPhone,isBoardMember,editId,building.id).run();
    }
  } else {
    const requestedUnitId=clean(data.initialPasswordUnitId,80),basisRelation=normalizedRelations.find(r=>r.unitId===requestedUnitId)||normalizedRelations[0];
    const firstUnit = basisRelation ? await env.DB.prepare("SELECT unit_number FROM building_units WHERE id=? AND building_id=?").bind(basisRelation.unitId,building.id).first() : null;
    const initialPassword = firstUnit ? normalizeDigits(String(firstUnit.unit_number)) : String(data.password || "").trim();
    if (!initialPassword || (!firstUnit && initialPassword.length < 6) || initialPassword.length > 128) return json({error:"USER_PASSWORD_REQUIRED"},400);
    const hashedPassword = await passwordHash(initialPassword);
    await env.DB.prepare("INSERT INTO building_users (id,building_id,gender,full_name,birth_date,national_id,phone,emergency_phone,password_hash,is_board_member) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(userId, building.id, gender, fullName, birthDate, nationalId, phone, emergencyPhone, hashedPassword,isBoardMember).run();
  }
  if(editId&&Array.isArray(data.relations)){
    const existingRelations=await env.DB.prepare("SELECT id FROM building_user_unit_relations WHERE building_id=? AND user_id=?").bind(building.id,userId).all();
    const keepIds=new Set(normalizedRelations.map(x=>x.relationId).filter(Boolean));
    for(const existingRelation of existingRelations.results||[]){
      if(!keepIds.has(existingRelation.id))await env.DB.prepare("DELETE FROM building_user_unit_relations WHERE id=? AND building_id=? AND user_id=?").bind(existingRelation.id,building.id,userId).run();
    }
  }
  for (const relation of normalizedRelations) {
    if (relation.relationId) {
      await env.DB.prepare("UPDATE building_user_unit_relations SET unit_id=?,relation_type=?,start_date=?,end_date=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(relation.unitId,relation.type,relation.startDate,relation.endDate,relation.relationId).run();
    } else {
      await env.DB.prepare("INSERT INTO building_user_unit_relations (id,building_id,user_id,unit_id,relation_type,start_date,end_date) VALUES (?,?,?,?,?,?,?)").bind(crypto.randomUUID(),building.id,userId,relation.unitId,relation.type,relation.startDate,relation.endDate).run();
    }
  }
  return json({ ok: true, id: userId, updated: !!editId });
}
async function deleteUser(id, manager, env) {
  const building = await env.DB.prepare("SELECT id FROM buildings WHERE manager_id=?").bind(manager.id).first();
  if (!building) return json({error:"BUILDING_NOT_FOUND"},404);
  const result=await env.DB.prepare("DELETE FROM building_users WHERE id=? AND building_id=?").bind(id,building.id).run();
  if (!result.meta?.changes) return json({error:"USER_NOT_FOUND"},404);
  return json({ok:true});
}

async function getManagerRoles(manager, env) {
  const building = await env.DB.prepare("SELECT id FROM buildings WHERE manager_id=?").bind(manager.id).first();
  if (!building) return json({ error: "BUILDING_NOT_FOUND" }, 404);
  const rows = await env.DB.prepare("SELECT r.id,r.title,r.description,r.is_active,r.created_at,r.updated_at,a.user_id,u.full_name,u.phone FROM manager_roles r LEFT JOIN manager_role_assignments a ON a.role_id=r.id LEFT JOIN building_users u ON u.id=a.user_id WHERE r.building_id=? ORDER BY r.created_at,r.title").bind(building.id).all();
  const permissions = await env.DB.prepare("SELECT rp.role_id,p.id,p.permission_key,p.category,p.title,p.description FROM manager_role_permissions rp JOIN permissions p ON p.id=rp.permission_id JOIN manager_roles r ON r.id=rp.role_id WHERE r.building_id=? ORDER BY p.category,p.title").bind(building.id).all();
  const byRole = new Map();
  for (const p of permissions.results || []) {
    if (!byRole.has(p.role_id)) byRole.set(p.role_id, []);
    byRole.get(p.role_id).push({ id:p.id, key:p.permission_key, category:p.category, title:p.title, description:p.description });
  }
  const roleMap=new Map();
  for(const r of rows.results||[]){
    if(!roleMap.has(r.id))roleMap.set(r.id,{id:r.id,title:r.title,description:r.description,isActive:!!r.is_active,createdAt:r.created_at,updatedAt:r.updated_at,userIds:[],users:[],permissions:byRole.get(r.id)||[]});
    if(r.user_id){const role=roleMap.get(r.id);role.userIds.push(r.user_id);role.users.push({id:r.user_id,name:r.full_name||"",phone:r.phone||""});}
  }
  return json({roles:[...roleMap.values()].map(r=>({...r,userId:r.userIds[0]||null,userName:r.users[0]?.name||null,userPhone:r.users[0]?.phone||null}))});
}
async function saveManagerRole(data, manager, env, editId = null) {
  const building = await env.DB.prepare("SELECT id FROM buildings WHERE manager_id=?").bind(manager.id).first();
  if (!building) return json({ error:"BUILDING_NOT_FOUND" },404);
  const title=String(data.title||"").trim(),description=String(data.description||"").trim().slice(0,500)||null,isActive=data.isActive===false||data.isActive===0?0:1;
  if(title.length<2||title.length>80)return json({error:"INVALID_ROLE_TITLE",message:"عنوان نقش باید بین ۲ تا ۸۰ نویسه باشد."},400);
  const duplicate=await env.DB.prepare("SELECT id FROM manager_roles WHERE building_id=? AND title=? COLLATE NOCASE AND (? IS NULL OR id!=?) LIMIT 1").bind(building.id,title,editId,editId).first();
  if(duplicate)return json({error:"ROLE_TITLE_EXISTS",message:"این عنوان نقش قبلاً ثبت شده است."},409);
  const rawUsers=Array.isArray(data.userIds)?data.userIds:(data.userId?[data.userId]:[]);
  const userIds=[...new Set(rawUsers.map(x=>String(x||"").trim()).filter(Boolean))];
  if(userIds.length>200)return json({error:"INVALID_ROLE_USERS"},400);
  for(const userId of userIds){const user=await env.DB.prepare("SELECT id FROM building_users WHERE id=? AND building_id=?").bind(userId,building.id).first();if(!user)return json({error:"USER_NOT_FOUND"},404);}
  const roleId=editId||crypto.randomUUID();
  if(editId){const existing=await env.DB.prepare("SELECT id FROM manager_roles WHERE id=? AND building_id=?").bind(editId,building.id).first();if(!existing)return json({error:"ROLE_NOT_FOUND"},404);}
  const statements=editId
    ?[env.DB.prepare("UPDATE manager_roles SET title=?,description=?,is_active=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=?").bind(title,description,isActive,roleId,building.id),env.DB.prepare("DELETE FROM manager_role_assignments WHERE role_id=?").bind(roleId)]
    :[env.DB.prepare("INSERT INTO manager_roles (id,building_id,title,description,is_active) VALUES (?,?,?,?,?)").bind(roleId,building.id,title,description,isActive)];
  for(const userId of userIds)statements.push(env.DB.prepare("INSERT INTO manager_role_assignments (id,building_id,role_id,user_id) VALUES (?,?,?,?)").bind(crypto.randomUUID(),building.id,roleId,userId));
  await env.DB.batch(statements);
  return json({ok:true,id:roleId,updated:!!editId,userIds},editId?200:201);
}
async function saveManagerRolePermissions(data, roleId, manager, env) {
  const building = await env.DB.prepare("SELECT id FROM buildings WHERE manager_id=?").bind(manager.id).first();
  if (!building) return json({ error:"BUILDING_NOT_FOUND" },404);
  const role = await env.DB.prepare("SELECT id FROM manager_roles WHERE id=? AND building_id=?").bind(roleId,building.id).first();
  if (!role) return json({ error:"ROLE_NOT_FOUND" },404);
  if (!Array.isArray(data.permissionKeys) || data.permissionKeys.length > 100 ||
      data.permissionKeys.some(key => typeof key !== "string" || !/^[a-z0-9_]{2,100}$/.test(key))) {
    return json({ error:"INVALID_PERMISSION_KEYS",message:"فهرست دسترسی‌ها معتبر نیست." },400);
  }
  const keys = [...new Set(data.permissionKeys)];
  let permissions = [];
  if (keys.length) {
    const placeholders = keys.map(() => "?").join(",");
    const result = await env.DB.prepare("SELECT id,permission_key FROM permissions WHERE permission_key IN (" + placeholders + ")").bind(...keys).all();
    permissions = result.results || [];
    if (permissions.length !== keys.length) {
      const known = new Set(permissions.map(p => p.permission_key));
      return json({ error:"UNKNOWN_PERMISSION_KEY",unknown:keys.filter(key => !known.has(key)) },400);
    }
  }
  const statements = [env.DB.prepare("DELETE FROM manager_role_permissions WHERE role_id=?").bind(roleId)];
  for (const permission of permissions) {
    statements.push(env.DB.prepare("INSERT INTO manager_role_permissions (role_id,permission_id) VALUES (?,?)").bind(roleId,permission.id));
  }
  await env.DB.batch(statements);
  return json({ ok:true,roleId,permissionCount:permissions.length });
}

async function deleteManagerRole(id, manager, env) {
  const building = await env.DB.prepare("SELECT id FROM buildings WHERE manager_id=?").bind(manager.id).first();
  if (!building) return json({error:"BUILDING_NOT_FOUND"},404);
  const result = await env.DB.prepare("DELETE FROM manager_roles WHERE id=? AND building_id=?").bind(id,building.id).run();
  if (!result.meta?.changes) return json({error:"ROLE_NOT_FOUND"},404);
  return json({ok:true});
}

async function getBuildingForUser(user, env) {
  const building = await env.DB.prepare("SELECT id,name,address,phone,residential_floors,parking_floors,total_units,logo_mime,logo_data,created_at,updated_at FROM buildings WHERE id = ?").bind(user.buildingId).first();
  if (!building) return json({ error: "BUILDING_NOT_FOUND" }, 404);
  const floors = await env.DB.prepare("SELECT floor_number,units_count FROM building_floors WHERE building_id = ? ORDER BY floor_number").bind(building.id).all();
  const result = { id: building.id, name: building.name, address: building.address, phone: building.phone||'', residentialFloors: building.residential_floors, parkingFloors: building.parking_floors, totalUnits: building.total_units, unitsPerFloor: (floors.results || []).map(x => x.units_count), hasLogo: !!building.logo_data, logoMime: building.logo_mime, createdAt: building.created_at, updatedAt: building.updated_at };
  if (building.logo_data) result.logoBase64 = b64(new Uint8Array(building.logo_data));
  return json({ building: result });
}

async function getBuilding(manager, env) {
  const building = await env.DB.prepare("SELECT id,name,address,phone,residential_floors,parking_floors,total_units,logo_mime,logo_data,created_at,updated_at FROM buildings WHERE manager_id = ?").bind(manager.id).first();
  if (!building) return json({ error: "BUILDING_NOT_FOUND" }, 404);
  const floors = await env.DB.prepare("SELECT floor_number,units_count FROM building_floors WHERE building_id = ? ORDER BY floor_number").bind(building.id).all();
  const result = { id: building.id, name: building.name, address: building.address, phone: building.phone||"", residentialFloors: building.residential_floors, parkingFloors: building.parking_floors, totalUnits: building.total_units, unitsPerFloor: (floors.results || []).map(x => x.units_count), hasLogo: !!building.logo_data, logoMime: building.logo_mime, createdAt: building.created_at, updatedAt: building.updated_at };
  if (building.logo_data) result.logoBase64 = b64(new Uint8Array(building.logo_data));
  return json({ building: result });
}

const OFFICIAL_DOCUMENT_TYPES = {
  incoming: "In",
  contract: "Con",
  report: "Rep",
  letter: "Let",
  board: "Bd"
};

const CHARGE_MONTHS=["فروردین","اردیبهشت","خرداد","تیر","مرداد","شهریور","مهر","آبان","آذر","دی","بهمن","اسفند"];

function iranJalaliFullDate(date = new Date()) {
  const parts = new Intl.DateTimeFormat("en-US-u-ca-persian-nu-latn", {
    timeZone: "Asia/Tehran",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(date);
  const get = type => Number(parts.find(part => part.type === type)?.value);
  const year = get("year"), month = get("month"), day = get("day");
  if (!Number.isInteger(year) || year < 1300 || year > 1599 ||
      !Number.isInteger(month) || month < 1 || month > 12 ||
      !Number.isInteger(day) || day < 1 || day > 31) {
    throw new Error("JALALI_DATE_UNAVAILABLE");
  }
  return { year, month, day, date: String(year).padStart(4,"0") + "/" +
    String(month).padStart(2,"0") + "/" + String(day).padStart(2,"0") };
}

async function registerOfficialDocument(data, manager, env) {
  const documentType = String(data.documentType || "").trim();
  const prefix = OFFICIAL_DOCUMENT_TYPES[documentType];
  const title = String(data.title || "").trim();
  const description = String(data.description || "").trim().slice(0, 2000) || null;
  if (!prefix || title.length < 2 || title.length > 200) {
    return json({ error: "INVALID_OFFICIAL_DOCUMENT_DATA" }, 400);
  }
  const building = await managerBuilding(manager, env);
  if (!building) return json({ error: "BUILDING_NOT_FOUND" }, 404);
  const jalali = iranJalaliFullDate();
  const id = crypto.randomUUID();
  const statements = [
    env.DB.prepare(
      "INSERT INTO official_document_number_counters (building_id,document_type,jalali_year,last_sequence) VALUES (?,?,?,1) " +
      "ON CONFLICT(building_id,document_type,jalali_year) DO UPDATE SET last_sequence=last_sequence+1,updated_at=CURRENT_TIMESTAMP WHERE last_sequence < 9999"
    ).bind(building.id, documentType, jalali.year),
    env.DB.prepare(
      "INSERT INTO official_documents (id,building_id,document_type,document_number,jalali_year,jalali_month,sequence_number,issue_date,title,description,created_by) " +
      "SELECT ?,?,?,? || '-' || substr(CAST(jalali_year AS TEXT),-2) || '-' || printf('%02d',?) || '-' || printf('%04d',last_sequence),jalali_year,?,last_sequence,?,?,?,? " +
      "FROM official_document_number_counters WHERE building_id=? AND document_type=? AND jalali_year=? " +
      "RETURNING id,document_type,document_number,issue_date,title,description,created_at"
    ).bind(id, building.id, documentType, prefix, jalali.month, jalali.month, jalali.date, title, description, manager.id, building.id, documentType, jalali.year)
  ];
  let results;
  try {
    results = await env.DB.batch(statements);
  } catch (error) {
    if (/UNIQUE constraint failed: official_documents/i.test(String(error?.message || error))) {
      return json({ error: "DOCUMENT_SEQUENCE_LIMIT_REACHED" }, 409);
    }
    throw error;
  }
  const document = results?.[1]?.results?.[0];
  if (!document) return json({ error: "DOCUMENT_SEQUENCE_LIMIT_REACHED" }, 409);
  return json({ ok: true, document }, 201);
}

async function getOfficialDocuments(request, manager, env) {
  const building = await managerBuilding(manager, env);
  if (!building) return json({ error: "BUILDING_NOT_FOUND" }, 404);
  const url = new URL(request.url);
  const type = url.searchParams.get("type") || "";
  const query = String(url.searchParams.get("q") || "").trim().slice(0, 120);
  if (type && !OFFICIAL_DOCUMENT_TYPES[type]) return json({ error: "INVALID_DOCUMENT_TYPE" }, 400);
  let sql = "SELECT id,document_type,document_number,issue_date,title,description,created_at FROM official_documents WHERE building_id=?";
  const params = [building.id];
  if (type) { sql += " AND document_type=?"; params.push(type); }
  if (query) { sql += " AND (document_number LIKE ? OR title LIKE ? OR description LIKE ?)"; const term = "%" + query + "%"; params.push(term,term,term); }
  sql += " ORDER BY jalali_year DESC,sequence_number DESC LIMIT 200";
  const result = await env.DB.prepare(sql).bind(...params).all();
  return json({ documents: result.results || [] });
}

async function managerBuilding(manager,env){return await env.DB.prepare("SELECT id FROM buildings WHERE manager_id=?").bind(manager.id).first()}
async function getFinanceSettings(manager,env){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const row=await env.DB.prepare("SELECT settings_json FROM finance_settings WHERE building_id=?").bind(b.id).first();
 return json({settings:row?JSON.parse(row.settings_json):null});
}
function parseJalaliDate(value){
 const match=normalizeDigits(String(value||"").trim().replace(/-/g,"/")).match(/^(\d{4})\/(\d{1,2})\/(\d{1,2})$/);
 if(!match)return null;
 const year=Number(match[1]),month=Number(match[2]),day=Number(match[3]);
 if(year<1||month<1||month>12||day<1||day>31)return null;
 return {year,month,day,value:match[1]+"/"+match[2].padStart(2,"0")+"/"+match[3].padStart(2,"0")};
}
function parseMonthlyDueDay(value){
 const normalized=normalizeDigits(String(value||"").trim());
 const match=normalized.match(/(\d{1,2})$/);
 const day=match?Number(match[1]):0;
 return day>=1&&day<=31?String(day):"";
}
function jalaliToday(){
 const parts=new Intl.DateTimeFormat("en-US-u-ca-persian-nu-latn",{timeZone:"Asia/Tehran",year:"numeric",month:"numeric",day:"numeric"}).formatToParts(new Date());
 const values=Object.fromEntries(parts.filter(x=>x.type!=="literal").map(x=>[x.type,Number(x.value)]));
 return {year:values.year,month:values.month,day:values.day};
}
async function saveFinanceSettings(data,manager,env){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const num=v=>Number(normalizeDigits(String(v??"").replace(/[^0-9۰-۹٠-٩]/g,"")));
 const monthlyAmount=num(data.monthlyAmount),ownerAmount=num(data.ownerAmount);
 const currency=data.currency==="rial"?"rial":"toman";
 const requestedEmptyPercent=data.emptyUnitPercent===undefined?null:num(data.emptyUnitPercent);
 const requestedCurrentOpening=data.currentOpeningBalance===undefined?null:num(data.currentOpeningBalance),requestedOwnerOpening=data.ownerOpeningBalance===undefined?null:num(data.ownerOpeningBalance);
 const monthlyEffective=String(data.monthlyEffective||"").trim(),monthlyDue=parseMonthlyDueDay(data.monthlyDue),ownerEffective=String(data.ownerEffective||"").trim(),ownerDue=String(data.ownerDue||"").trim();
 const effectiveParts=parseJalaliDate(monthlyEffective);
 const paymentMode=data.paymentMode==="installments"?"installments":"once";
 const installments=Array.isArray(data.installments)?data.installments.slice(0,24).map(x=>({amount:num(x.amount),due:String(x.due||"").trim()})):[];
 if(!Number.isSafeInteger(monthlyAmount)||monthlyAmount<0||!Number.isSafeInteger(ownerAmount)||ownerAmount<0||(!monthlyAmount&&!ownerAmount)||(monthlyAmount>0&&(!effectiveParts||!monthlyDue)))return json({error:"INVALID_FINANCE_SETTINGS"},400);
 if(paymentMode==="installments"&&(!installments.length||installments.some(x=>!Number.isSafeInteger(x.amount)||x.amount<=0)||installments.reduce((n,x)=>n+x.amount,0)!==ownerAmount))return json({error:"INVALID_INSTALLMENTS"},400);
 const previousRow=await env.DB.prepare("SELECT settings_json FROM finance_settings WHERE building_id=?").bind(b.id).first();
 const previous=previousRow?JSON.parse(previousRow.settings_json):null;
 const emptyUnitPercent=requestedEmptyPercent===null?Number(previous?.emptyUnitPercent??100):requestedEmptyPercent;
 const currentOpeningBalance=requestedCurrentOpening===null?Number(previous?.currentOpeningBalance??0):requestedCurrentOpening,ownerOpeningBalance=requestedOwnerOpening===null?Number(previous?.ownerOpeningBalance??0):requestedOwnerOpening;
 if(!Number.isSafeInteger(currentOpeningBalance)||currentOpeningBalance<0||!Number.isSafeInteger(ownerOpeningBalance)||ownerOpeningBalance<0)return json({error:"INVALID_OPENING_BALANCE"},400);
 if(!Number.isInteger(emptyUnitPercent)||emptyUnitPercent<0||emptyUnitPercent>100)return json({error:"INVALID_EMPTY_UNIT_PERCENT"},400);
 const monthlyRules=Array.isArray(previous?.monthlyRules)?previous.monthlyRules.slice():[];
 if(previous&&Number(previous.monthlyAmount)>0&&previous.monthlyEffective){
  const prior={amount:Number(previous.monthlyAmount),effective:String(previous.monthlyEffective),dueDay:parseMonthlyDueDay(previous.monthlyDue)};
  if(!monthlyRules.some(x=>Number(x.amount)===prior.amount&&String(x.effective)===prior.effective&&String(x.dueDay)===prior.dueDay))monthlyRules.push(prior);
 }
 if(effectiveParts){
  const current={amount:monthlyAmount,effective:effectiveParts.value,dueDay:monthlyDue};
  if(!monthlyRules.some(x=>Number(x.amount)===current.amount&&String(x.effective)===current.effective&&String(x.dueDay)===current.dueDay))monthlyRules.push(current);
 }
 monthlyRules.sort((a,b)=>String(a.effective).localeCompare(String(b.effective)));
 const settings={currency,monthlyAmount,monthlyEffective:effectiveParts?.value||monthlyEffective,monthlyDue,monthlyRules,emptyUnitPercent,currentOpeningBalance,ownerOpeningBalance,ownerAmount,ownerEffective,ownerDue,paymentMode,installments};
 await env.DB.prepare("INSERT INTO finance_settings (building_id,settings_json,updated_at) VALUES (?,?,CURRENT_TIMESTAMP) ON CONFLICT(building_id) DO UPDATE SET settings_json=excluded.settings_json,updated_at=CURRENT_TIMESTAMP").bind(b.id,JSON.stringify(settings)).run();
 return json({ok:true,settings});
}
function chargePeriods(settings,includeOwner,includeMonthly){
 if(!settings)return [];
 const out=[];
 if(includeMonthly){
  const fallback=parseJalaliDate(settings.monthlyEffective);
  const rules=(Array.isArray(settings.monthlyRules)?settings.monthlyRules:[]).map(x=>({amount:Number(x.amount)||0,effective:parseJalaliDate(x.effective),dueDay:parseMonthlyDueDay(x.dueDay??x.due)})).filter(x=>x.effective).sort((a,b)=>a.effective.value.localeCompare(b.effective.value));
  if(!rules.length&&fallback)rules.push({amount:Number(settings.monthlyAmount)||0,effective:fallback,dueDay:parseMonthlyDueDay(settings.monthlyDue)});
  const today=jalaliToday(),endOfYearSerial=today.year*12+12;
  const first=rules.length?Math.min(...rules.map(x=>x.effective.year*12+x.effective.month)):endOfYearSerial+1;
  for(let serial=first;serial<=endOfYearSerial;serial++){
   const year=Math.floor((serial-1)/12),month=(serial-1)%12+1;
   let active=null;
   for(const rule of rules){if(rule.effective.year*12+rule.effective.month<=serial)active=rule;else break}
   if(!active||active.amount<=0)continue;
   if(year===today.year&&month===today.month&&active.effective.year===year&&active.effective.month===month&&active.effective.day>today.day)continue;
   const monthName=CHARGE_MONTHS[month-1];
   out.push({key:"monthly:"+year+":"+month,type:"monthly",label:monthName+" "+year.toLocaleString("fa-IR"),amount:active.amount,due:active.dueDay,year,month});
  }
 }
 if(includeOwner&&Number(settings.ownerAmount)>0){
  if(settings.paymentMode==="installments"&&Array.isArray(settings.installments)&&settings.installments.length){
   settings.installments.forEach((p,i)=>out.push({key:"owner:"+(i+1),type:"owner",label:"قسط "+(i+1),amount:Number(p.amount),due:p.due||settings.ownerDue||""}));
  }else out.push({key:"owner:once",type:"owner",label:"شارژ مالکانه",amount:Number(settings.ownerAmount),due:settings.ownerDue||""});
 }
 return out;
}
async function getUserCharges(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const today=iranJalaliFullDate().date;
 const url=new URL(request.url),unitNumber=normalizeDigits(String(url.searchParams.get("unitNumber")||"")),role=url.searchParams.get("role")==="مالک"?"owner":"resident";
 if(!unitNumber)return json({error:"INVALID_UNIT"},400);
 const unit=await env.DB.prepare("SELECT id FROM building_units WHERE building_id=? AND CAST(unit_number AS TEXT)=?").bind(user.buildingId,unitNumber).first();
 if(!unit)return json({error:"UNIT_NOT_FOUND"},404);
 const relation=await env.DB.prepare("SELECT id FROM building_user_unit_relations WHERE building_id=? AND user_id=? AND unit_id=? AND relation_type=? AND (end_date IS NULL OR end_date='' OR end_date>=?)").bind(user.buildingId,user.id,unit.id,role,today).first();
 if(!relation)return json({error:"UNIT_ACCESS_DENIED"},403);
 const settingsRow=await env.DB.prepare("SELECT settings_json FROM finance_settings WHERE building_id=?").bind(user.buildingId).first();
 const settings=settingsRow?JSON.parse(settingsRow.settings_json):null;
 if(!settings)return json({error:"FINANCE_NOT_CONFIGURED"},404);
 const hasResident=!!(await env.DB.prepare("SELECT id FROM building_user_unit_relations WHERE building_id=? AND unit_id=? AND relation_type='resident' AND (end_date IS NULL OR end_date='' OR end_date>=?) LIMIT 1").bind(user.buildingId,unit.id,today).first());
 const vacantOwner=role==="owner"&&!hasResident;
 let periods=chargePeriods(settings,role==="owner",role==="resident"||vacantOwner);
 if(vacantOwner){const percent=Math.max(0,Math.min(100,Number(settings.emptyUnitPercent??100)));periods=periods.map(p=>p.type==="monthly"?{...p,amount:Math.round(p.amount*percent/100)}:p).filter(p=>p.amount>0)}
 const allocationRows=await env.DB.prepare("SELECT a.period_key,a.amount AS allocated_amount,p.status FROM charge_payments p JOIN charge_payment_allocations a ON a.payment_id=p.id WHERE p.building_id=? AND p.unit_id=? AND p.status IN ('approved','pending')").bind(user.buildingId,unit.id).all();
 const payments=await env.DB.prepare("SELECT p.id,p.amount,p.paid_at,p.bank_trace,p.status,p.rejection_note,p.created_at,a.period_key,a.amount AS allocated_amount FROM charge_payments p LEFT JOIN charge_payment_allocations a ON a.payment_id=p.id WHERE p.building_id=? AND p.unit_id=? AND p.user_id=? AND p.role=? ORDER BY p.created_at DESC").bind(user.buildingId,unit.id,user.id,role).all();
 const rows=payments.results||[],allocations=new Map();
 for(const r of allocationRows.results||[]){if(!r.period_key)continue;if(!allocations.has(r.period_key))allocations.set(r.period_key,{approved:0,pending:0});allocations.get(r.period_key)[r.status]+=Number(r.allocated_amount)||0;}
 const shaped=periods.map(p=>{const a=allocations.get(p.key)||{approved:0,pending:0},remaining=Math.max(0,p.amount-a.approved-a.pending),status=a.approved>=p.amount?"paid":a.approved>0?"partial":a.pending>0?"pending":"unpaid";return {...p,status,paidAmount:a.approved,pendingAmount:a.pending,remainingAmount:remaining}});
 const historyMap=new Map();for(const r of rows){if(!historyMap.has(r.id))historyMap.set(r.id,{id:r.id,amount:r.amount,paidAt:r.paid_at,bankTrace:r.bank_trace,status:r.status,rejectionNote:r.rejection_note,createdAt:r.created_at,periods:[]});if(r.period_key)historyMap.get(r.id).periods.push(r.period_key)}
 const history=[...historyMap.values()];
 const credit=await env.DB.prepare("SELECT COALESCE(SUM(remaining_amount),0) AS balance FROM charge_credits WHERE building_id=? AND unit_id=? AND user_id=? AND role=? AND status='active'").bind(user.buildingId,unit.id,user.id,role).first();
 const refundRows=await env.DB.prepare("SELECT id,credit_id,amount,reason,status,manager_note,created_at FROM charge_credit_refund_requests WHERE building_id=? AND user_id=? ORDER BY created_at DESC LIMIT 20").bind(user.buildingId,user.id).all();
 const credits=await env.DB.prepare("SELECT id,amount,remaining_amount,created_at FROM charge_credits WHERE building_id=? AND unit_id=? AND user_id=? AND role=? AND status='active' AND remaining_amount>0 ORDER BY created_at DESC").bind(user.buildingId,unit.id,user.id,role).all();
 return json({currency:settings.currency,unitNumber,role:role==="owner"?"مالک":"ساکن",periods:shaped,creditBalance:Number(credit?.balance)||0,credits:credits.results||[],refundRequests:refundRows.results||[],summary:{debtCount:shaped.filter(x=>x.remainingAmount>0).length,pendingCount:shaped.filter(x=>x.pendingAmount>0).length,paidCount:shaped.filter(x=>x.status==="paid").length,debtAmount:shaped.reduce((n,x)=>n+x.remainingAmount,0)},history:history.slice(0,2),allHistory:history});
}
async function submitChargePayment(data,request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const today=iranJalaliFullDate().date;
 const unitNumber=normalizeDigits(String(data.unitNumber||"")),role=data.role==="مالک"?"owner":"resident";
 const unit=await env.DB.prepare("SELECT id FROM building_units WHERE building_id=? AND CAST(unit_number AS TEXT)=?").bind(user.buildingId,unitNumber).first();
 if(!unit)return json({error:"UNIT_NOT_FOUND"},404);
 const relation=await env.DB.prepare("SELECT id FROM building_user_unit_relations WHERE building_id=? AND user_id=? AND unit_id=? AND relation_type=? AND (end_date IS NULL OR end_date='' OR end_date>=?)").bind(user.buildingId,user.id,unit.id,role,today).first();
 if(!relation)return json({error:"UNIT_ACCESS_DENIED"},403);
 const settingsRow=await env.DB.prepare("SELECT settings_json FROM finance_settings WHERE building_id=?").bind(user.buildingId).first();if(!settingsRow)return json({error:"FINANCE_NOT_CONFIGURED"},404);
 const settings=JSON.parse(settingsRow.settings_json);
 const hasResident=!!(await env.DB.prepare("SELECT id FROM building_user_unit_relations WHERE building_id=? AND unit_id=? AND relation_type='resident' AND (end_date IS NULL OR end_date='' OR end_date>=?) LIMIT 1").bind(user.buildingId,unit.id,today).first());
 const vacantOwner=role==="owner"&&!hasResident;
 let periods=chargePeriods(settings,role==="owner",role==="resident"||vacantOwner);
 if(vacantOwner){const percent=Math.max(0,Math.min(100,Number(settings.emptyUnitPercent??100)));periods=periods.map(p=>p.type==="monthly"?{...p,amount:Math.round(p.amount*percent/100)}:p).filter(p=>p.amount>0)}
 const keys=[...new Set(Array.isArray(data.periodKeys)?data.periodKeys.map(String):[])];
 if(!keys.length||keys.length>240)return json({error:"INVALID_PERIODS"},400);
 const selected=periods.filter(p=>keys.includes(p.key));if(selected.length!==keys.length||selected.some(p=>p.type==="owner"&&role!=="owner"))return json({error:"INVALID_PERIODS"},400);
 const amount=Number(normalizeDigits(String(data.amount||"").replace(/[^0-9۰-۹٠-٩]/g,"")));
 const paidAt=normalizeDigits(String(data.paidAt||"").trim().replace(/-/g,"/")),bankTrace=String(data.bankTrace||"").trim();
 if(!Number.isSafeInteger(amount)||amount<=0||amount>1000000000000||!/^\d{4}\/\d{2}\/\d{2}$/.test(paidAt)||bankTrace.length<4||bankTrace.length>80)return json({error:"INVALID_PAYMENT_DATA"},400);
 const duplicateTrace=await env.DB.prepare("SELECT id FROM charge_payments WHERE building_id=? AND bank_trace=? LIMIT 1").bind(user.buildingId,bankTrace).first();
 if(duplicateTrace)return json({error:"DUPLICATE_BANK_TRACE"},409);
 const available=[];
 for(const p of selected){const used=await env.DB.prepare("SELECT COALESCE(SUM(a.amount),0) AS amount FROM charge_payment_allocations a JOIN charge_payments cp ON cp.id=a.payment_id WHERE cp.building_id=? AND cp.unit_id=? AND a.period_key=? AND cp.status IN ('pending','approved')").bind(user.buildingId,unit.id,p.key).first();const remainingDue=Math.max(0,p.amount-(Number(used?.amount)||0));if(remainingDue>0)available.push({period:p,remainingDue})}
 const availableTotal=available.reduce((n,x)=>n+x.remainingDue,0);
 if(!availableTotal)return json({error:"PERIOD_ALREADY_SETTLED"},409);
 let unallocated=amount;const allocations=[];
 for(const entry of available){if(unallocated<=0)break;const allocated=Math.min(unallocated,entry.remainingDue);if(allocated>0)allocations.push({period:entry.period,amount:allocated});unallocated-=allocated}
 const creditAmount=unallocated;
 const imageMime=String(data.imageMime||"").toLowerCase(),imageBase64=String(data.imageBase64||"").replace(/^data:[^;]+;base64,/,"");
 if(imageBase64&&( !["image/jpeg","image/png","image/webp"].includes(imageMime)||imageBase64.length>700000))return json({error:"INVALID_RECEIPT_IMAGE"},413);
 const id=crypto.randomUUID();
 const statements=[env.DB.prepare("INSERT INTO charge_payments (id,building_id,unit_id,user_id,role,amount,paid_at,bank_trace,image_mime,image_base64,status) VALUES (?,?,?,?,?,?,?,?,?,?,'pending')").bind(id,user.buildingId,unit.id,user.id,role,amount,paidAt,bankTrace,imageBase64?imageMime:null,imageBase64||null)];
 for(const entry of allocations)statements.push(env.DB.prepare("INSERT INTO charge_payment_allocations (id,payment_id,period_key,period_label,amount) VALUES (?,?,?,?,?)").bind(crypto.randomUUID(),id,entry.period.key,entry.period.label,entry.amount));
 if(creditAmount>0)statements.push(env.DB.prepare("INSERT INTO charge_credits (id,building_id,unit_id,user_id,role,source_payment_id,amount,remaining_amount,status) VALUES (?,?,?,?,?,?,?,?, 'pending')").bind(crypto.randomUUID(),user.buildingId,unit.id,user.id,role,id,creditAmount,creditAmount));
 await env.DB.batch(statements);
 return json({ok:true,id,status:"pending",allocatedAmount:amount-creditAmount,creditAmount},201);
}
async function createChargeCreditRefundRequest(data,request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const creditId=String(data.creditId||""),amount=Number(normalizeDigits(String(data.amount||"").replace(/[^0-9۰-۹٠-٩]/g,""))),reason=String(data.reason||"").trim();
 if(!creditId||!Number.isSafeInteger(amount)||amount<=0||reason.length<3||reason.length>1000)return json({error:"INVALID_REFUND_REQUEST"},400);
 const credit=await env.DB.prepare("SELECT id,remaining_amount FROM charge_credits WHERE id=? AND building_id=? AND user_id=? AND status='active'").bind(creditId,user.buildingId,user.id).first();
 if(!credit)return json({error:"CREDIT_NOT_FOUND"},404);
 const pending=await env.DB.prepare("SELECT COALESCE(SUM(amount),0) AS amount FROM charge_credit_refund_requests WHERE credit_id=? AND status='pending'").bind(creditId).first();
 if(amount+Number(pending?.amount||0)>Number(credit.remaining_amount))return json({error:"REFUND_EXCEEDS_CREDIT"},400);
 const id=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO charge_credit_refund_requests (id,building_id,credit_id,user_id,amount,reason) VALUES (?,?,?,?,?,?)").bind(id,user.buildingId,creditId,user.id,amount,reason).run();
 return json({ok:true,id,status:"pending"},201);
}
async function getChargeCreditRefundRequests(manager,env){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const rows=await env.DB.prepare("SELECT r.id,r.credit_id,r.user_id,r.amount,r.reason,r.status,r.manager_note,r.created_at,u.full_name,u.phone,un.unit_number,c.remaining_amount AS credit_balance FROM charge_credit_refund_requests r JOIN building_users u ON u.id=r.user_id JOIN charge_credits c ON c.id=r.credit_id JOIN building_units un ON un.id=c.unit_id WHERE r.building_id=? ORDER BY CASE r.status WHEN 'pending' THEN 0 ELSE 1 END,r.created_at DESC LIMIT 200").bind(b.id).all();
 return json({requests:rows.results||[]});
}
async function reviewChargeCreditRefundRequest(id,data,manager,env){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const status=data.status==="approved"?"approved":data.status==="rejected"?"rejected":"",note=String(data.note||"").trim().slice(0,1000);
 if(!status||(status==="rejected"&&note.length<2))return json({error:"INVALID_REFUND_REVIEW"},400);
 const req=await env.DB.prepare("SELECT * FROM charge_credit_refund_requests WHERE id=? AND building_id=? AND status='pending'").bind(id,b.id).first();
 if(!req)return json({error:"REFUND_REQUEST_NOT_FOUND"},404);
 if(status==="approved"){
  const credit=await env.DB.prepare("SELECT remaining_amount FROM charge_credits WHERE id=? AND status='active'").bind(req.credit_id).first();
  if(!credit||Number(credit.remaining_amount)<Number(req.amount))return json({error:"INSUFFICIENT_CREDIT"},409);
  await env.DB.prepare("UPDATE charge_credits SET remaining_amount=remaining_amount-?,status=CASE WHEN remaining_amount-?<=0 THEN 'refunded' ELSE 'active' END WHERE id=?").bind(req.amount,req.amount,req.credit_id).run();
 }
 await env.DB.prepare("UPDATE charge_credit_refund_requests SET status=?,manager_note=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=?").bind(status,note||null,manager.id,id,b.id).run();
 return json({ok:true,status});
}
async function getChargePayments(manager,env){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const rows=await env.DB.prepare("SELECT p.id,p.unit_id,p.user_id,p.role,p.amount,p.paid_at,p.bank_trace,p.image_mime,p.image_base64,p.status,p.rejection_note,p.created_at,(SELECT amount FROM charge_credits cr WHERE cr.source_payment_id=p.id) AS credit_amount,u.unit_number,bu.full_name,bu.phone FROM charge_payments p JOIN building_units u ON u.id=p.unit_id JOIN building_users bu ON bu.id=p.user_id WHERE p.building_id=? ORDER BY CASE p.status WHEN 'pending' THEN 0 ELSE 1 END,p.created_at DESC LIMIT 200").bind(b.id).all();
 const allocations=await env.DB.prepare("SELECT a.payment_id,a.period_key,a.period_label,a.amount FROM charge_payment_allocations a JOIN charge_payments p ON p.id=a.payment_id WHERE p.building_id=? ORDER BY a.created_at").bind(b.id).all();
 const by=new Map();for(const a of allocations.results||[]){if(!by.has(a.payment_id))by.set(a.payment_id,[]);by.get(a.payment_id).push({key:a.period_key,label:a.period_label,amount:a.amount})}
 return json({payments:(rows.results||[]).map(p=>({...p,periods:by.get(p.id)||[]}))});
}
async function reviewChargePayment(id,data,manager,env){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const status=data.status==="approved"?"approved":data.status==="rejected"?"rejected":"";
 const note=String(data.note||"").trim().slice(0,500);
 if(!status||(status==="rejected"&&!note))return json({error:"INVALID_REVIEW"},400);
 const result=await env.DB.prepare("UPDATE charge_payments SET status=?,rejection_note=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=? AND status='pending'").bind(status,status==="rejected"?note:null,id,b.id).run();
 if(!result.meta?.changes)return json({error:"PAYMENT_NOT_PENDING"},409);
 await env.DB.prepare("UPDATE charge_credits SET status=? WHERE source_payment_id=? AND status='pending'").bind(status==="approved"?"active":"void",id).run();
 return json({ok:true,status});
}


async function getEmergencyContactsForUser(user,env){
 const rows=await env.DB.prepare("SELECT id,title,full_name,phone,sort_order FROM emergency_contacts WHERE building_id=? UNION ALL SELECT id,title,full_name,phone,sort_order FROM manager_emergency_contacts WHERE building_id=? ORDER BY sort_order,title,full_name").bind(user.buildingId,user.buildingId).all();
 return json({contacts:rows.results||[]});
}
async function getManagerEmergencyContacts(manager,env){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const rows=await env.DB.prepare("SELECT id,title,full_name,phone,sort_order FROM manager_emergency_contacts WHERE building_id=? ORDER BY sort_order,title,full_name").bind(b.id).all();
 return json({contacts:rows.results||[]});
}
async function saveManagerEmergencyContact(data,manager,env,id=null){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const title=String(data.title||"").trim(),fullName=String(data.fullName||"").trim(),phone=String(data.phone||"").trim();
 if(title.length<2||title.length>100||fullName.length<2||fullName.length>120||phone.length<5||phone.length>30)return json({error:"INVALID_CONTACT_DATA"},400);
 if(id){
  const existing=await env.DB.prepare("SELECT id FROM manager_emergency_contacts WHERE id=? AND building_id=?").bind(id,b.id).first();
  if(!existing)return json({error:"CONTACT_NOT_FOUND"},404);
  await env.DB.prepare("UPDATE manager_emergency_contacts SET title=?,full_name=?,phone=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=?").bind(title,fullName,phone,id,b.id).run();
  return json({ok:true,id,updated:true});
 }
 const order=await env.DB.prepare("SELECT COALESCE(MAX(sort_order),0)+1 AS next_order FROM manager_emergency_contacts WHERE building_id=?").bind(b.id).first(),newId=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO manager_emergency_contacts (id,building_id,title,full_name,phone,sort_order,created_by) VALUES (?,?,?,?,?,?,?)").bind(newId,b.id,title,fullName,phone,Number(order?.next_order)||1,manager.id).run();
 return json({ok:true,id:newId},201);
}
async function deleteManagerEmergencyContact(id,manager,env){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const result=await env.DB.prepare("DELETE FROM manager_emergency_contacts WHERE id=? AND building_id=?").bind(id,b.id).run();
 return result.meta?.changes?json({ok:true}):json({error:"CONTACT_NOT_FOUND"},404);
}
async function requireBuildingPermission(request,env,permissionKey){
 const user=await getBuildingUserSession(request,env);
 if(!user)return {error:json({error:"UNAUTHORIZED"},401)};
 const permission=await env.DB.prepare("SELECT 1 AS allowed FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id JOIN manager_role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id WHERE a.building_id=? AND a.user_id=? AND r.building_id=? AND r.is_active=1 AND p.permission_key=? LIMIT 1").bind(user.buildingId,user.id,user.buildingId,permissionKey).first();
 return permission?{user}:{error:json({error:"FORBIDDEN"},403)};
}
async function saveEmergencyContact(data,request,env,id=null){
 const access=await requireBuildingPermission(request,env,"manage_emergency_contacts");
 if(access.error)return access.error;
 const title=String(data.title||"").trim(),fullName=String(data.fullName||"").trim(),phone=String(data.phone||"").trim();
 if(title.length<2||title.length>100||fullName.length<2||fullName.length>120||phone.length<5||phone.length>30)return json({error:"INVALID_CONTACT_DATA",message:"عنوان، نام و شماره تماس را کامل و معتبر وارد کنید."},400);
 if(id){
  const existing=await env.DB.prepare("SELECT id FROM emergency_contacts WHERE id=? AND building_id=?").bind(id,access.user.buildingId).first();
  if(!existing)return json({error:"CONTACT_NOT_FOUND"},404);
  await env.DB.prepare("UPDATE emergency_contacts SET title=?,full_name=?,phone=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=?").bind(title,fullName,phone,id,access.user.buildingId).run();
  return json({ok:true,id,updated:true});
 }
 const order=await env.DB.prepare("SELECT COALESCE(MAX(sort_order),0)+1 AS next_order FROM emergency_contacts WHERE building_id=?").bind(access.user.buildingId).first();
 const newId=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO emergency_contacts (id,building_id,title,full_name,phone,sort_order,created_by) VALUES (?,?,?,?,?,?,?)").bind(newId,access.user.buildingId,title,fullName,phone,Number(order?.next_order)||1,access.user.id).run();
 return json({ok:true,id:newId},201);
}
async function deleteEmergencyContact(id,request,env){
 const access=await requireBuildingPermission(request,env,"manage_emergency_contacts");
 if(access.error)return access.error;
 const result=await env.DB.prepare("DELETE FROM emergency_contacts WHERE id=? AND building_id=?").bind(id,access.user.buildingId).run();
 if(!result.meta?.changes)return json({error:"CONTACT_NOT_FOUND"},404);
 return json({ok:true});
}



const PUBLIC_POST_REACTIONS = ["like","dislike","happy","sad","thanks"];
async function hasPublicCommentModeration(user,env){
 const row=await env.DB.prepare("SELECT 1 AS allowed FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id WHERE a.building_id=? AND a.user_id=? AND r.building_id=? AND r.is_active=1 AND r.title='مدیر اجرایی' LIMIT 1").bind(user.buildingId,user.id,user.buildingId).first();
 return !!row;
}
async function getLostFoundItems(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const url=new URL(request.url),itemId=url.searchParams.get("item_id");
 if(itemId){
  const current=await env.DB.prepare("SELECT id,item_type,status FROM lost_found_items WHERE id=? AND building_id=?").bind(itemId,user.buildingId).first();
  if(!current)return json({error:"LOST_FOUND_NOT_FOUND"},404);
  if(current.status!=="open")return json({matches:[]});
  const opposite=current.item_type==="lost"?"found":"lost";
  const rows=await env.DB.prepare("SELECT i.id,i.item_type,i.title,i.location,i.event_date,i.description,i.created_at,u.full_name AS reporter_name FROM lost_found_items i JOIN building_users u ON u.id=i.reporter_id WHERE i.building_id=? AND i.item_type=? AND i.status='open' AND i.id<>? AND NOT EXISTS (SELECT 1 FROM lost_found_matches m WHERE m.lost_item_id=i.id OR m.found_item_id=i.id) ORDER BY i.created_at DESC").bind(user.buildingId,opposite,itemId).all();
  return json({matches:rows.results||[]});
 }
 const permission=await env.DB.prepare("SELECT 1 AS ok FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id AND r.is_active=1 JOIN manager_role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id WHERE a.building_id=? AND a.user_id=? AND p.permission_key='manage_lost_found' LIMIT 1").bind(user.buildingId,user.id).first();const canManage=!!permission;
 const rows=await env.DB.prepare("SELECT i.id,i.item_type,i.title,i.location,i.event_date,i.description,i.status,i.created_at,i.updated_at,i.reporter_id,u.full_name AS reporter_name,m.id AS match_id,m.status AS match_status,m.delivery_mode,m.delivered_at,CASE WHEN i.item_type='lost' THEN f.id ELSE l.id END AS related_item_id,CASE WHEN i.item_type='lost' THEN f.title ELSE l.title END AS related_title,CASE WHEN i.item_type='lost' THEN f.item_type ELSE l.item_type END AS related_type,CASE WHEN i.item_type='lost' THEN fu.full_name ELSE lu.full_name END AS related_reporter_name FROM lost_found_items i JOIN building_users u ON u.id=i.reporter_id LEFT JOIN lost_found_matches m ON (m.lost_item_id=i.id OR m.found_item_id=i.id) LEFT JOIN lost_found_items l ON l.id=m.lost_item_id LEFT JOIN lost_found_items f ON f.id=m.found_item_id LEFT JOIN building_users lu ON lu.id=l.reporter_id LEFT JOIN building_users fu ON fu.id=f.reporter_id WHERE i.building_id=? ORDER BY i.created_at DESC").bind(user.buildingId).all();
 return json({items:(rows.results||[]).map(x=>({...x,canLink:x.reporter_id===user.id&&!x.match_id&&x.status==='open',canDeliver:!!x.match_id&&x.match_status==='linked'&&(x.reporter_id===user.id||(canManage&&x.delivery_mode==='manager'))}))});
}
async function createLostFoundItem(data,request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const type=String(data.itemType||"");const title=String(data.title||"").trim(),description=String(data.description||"").trim(),location=String(data.location||"").trim(),eventDate=String(data.eventDate||"").trim();
 if(!["lost","found"].includes(type)||title.length<2||title.length>120||description.length<3||description.length>1500||location.length>160||eventDate.length>20)return json({error:"INVALID_LOST_FOUND_ITEM"},400);
 const id=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO lost_found_items (id,building_id,reporter_id,item_type,title,location,event_date,description,status) VALUES (?,?,?,?,?,?,?,?, 'open')").bind(id,user.buildingId,user.id,type,title,location||null,eventDate||null,description).run();
 return json({ok:true,id},201);
}
async function linkLostFoundItems(id,data,request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const otherId=String(data.relatedItemId||"");
 if(!otherId||otherId===id)return json({error:"INVALID_MATCH"},400);
 const pair=await env.DB.prepare("SELECT id,building_id,reporter_id,item_type,status FROM lost_found_items WHERE id IN (?,?) AND building_id=?").bind(id,otherId,user.buildingId).all();
 if((pair.results||[]).length!==2)return json({error:"LOST_FOUND_NOT_FOUND"},404);
 const first=pair.results.find(x=>x.id===id),second=pair.results.find(x=>x.id===otherId);
 if(!first||!second||first.item_type===second.item_type||first.status!=="open"||second.status!=="open")return json({error:"ITEMS_NOT_MATCHABLE"},409);
 if(first.reporter_id!==user.id&&second.reporter_id!==user.id)return json({error:"ONLY_REPORTERS_CAN_LINK"},403);
 const existing=await env.DB.prepare("SELECT id FROM lost_found_matches WHERE lost_item_id IN (?,?) OR found_item_id IN (?,?)").bind(id,otherId,id,otherId).first();
 if(existing)return json({error:"ITEM_ALREADY_LINKED"},409);
 const lostId=first.item_type==="lost"?id:otherId,foundId=first.item_type==="found"?id:otherId,matchId=crypto.randomUUID();
 await env.DB.batch([
  env.DB.prepare("INSERT INTO lost_found_matches (id,building_id,lost_item_id,found_item_id,linked_by) VALUES (?,?,?,?,?)").bind(matchId,user.buildingId,lostId,foundId,user.id),
  env.DB.prepare("UPDATE lost_found_items SET status='claimed',updated_at=CURRENT_TIMESTAMP WHERE id IN (?,?) AND building_id=?").bind(id,otherId,user.buildingId),
  env.DB.prepare("INSERT INTO lost_found_history (id,match_id,building_id,actor_id,action,details) VALUES (?,?,?,?, 'linked', ?)").bind(crypto.randomUUID(),matchId,user.buildingId,user.id,JSON.stringify({lostItemId:lostId,foundItemId:foundId}))
 ]);
 return json({ok:true,matchId});
}
async function completeLostFoundDelivery(id,data,request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const mode=String(data.mode||"");
 if(!["direct","manager"].includes(mode))return json({error:"INVALID_DELIVERY_MODE"},400);
 const match=await env.DB.prepare("SELECT m.id,m.lost_item_id,m.found_item_id,m.status,m.delivery_mode,l.reporter_id AS lost_reporter,f.reporter_id AS found_reporter FROM lost_found_matches m JOIN lost_found_items l ON l.id=m.lost_item_id JOIN lost_found_items f ON f.id=m.found_item_id WHERE (m.lost_item_id=? OR m.found_item_id=?) AND m.building_id=?").bind(id,id,user.buildingId).first();
 if(!match)return json({error:"MATCH_NOT_FOUND"},404);
 if(match.status==="delivered")return json({error:"ALREADY_DELIVERED"},409);
 if(user.id!==match.lost_reporter&&user.id!==match.found_reporter)return json({error:"ONLY_PARTICIPANTS_CAN_CONFIRM"},403);
 if(mode==="manager"){
  if(match.delivery_mode==="manager")return json({ok:true,pendingManager:true});
  await env.DB.batch([
   env.DB.prepare("UPDATE lost_found_matches SET delivery_mode='manager',updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='linked'").bind(match.id),
   env.DB.prepare("INSERT INTO lost_found_history (id,match_id,building_id,actor_id,action,details) VALUES (?,?,?,?, 'delivery_mode_set', ?)").bind(crypto.randomUUID(),match.id,user.buildingId,user.id,JSON.stringify({mode:"manager"}))
  ]);
  return json({ok:true,pendingManager:true});
 }
 if(match.delivery_mode==="manager")return json({error:"MANAGER_DELIVERY_PENDING"},409);
 await env.DB.batch([
  env.DB.prepare("UPDATE lost_found_matches SET status='delivered',delivery_mode='direct',delivered_by=?,delivered_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='linked'").bind(user.id,match.id),
  env.DB.prepare("UPDATE lost_found_items SET status='closed',updated_at=CURRENT_TIMESTAMP WHERE id IN (?,?)").bind(match.lost_item_id,match.found_item_id),
  env.DB.prepare("INSERT INTO lost_found_history (id,match_id,building_id,actor_id,action,details) VALUES (?,?,?,?, 'delivered', ?)").bind(crypto.randomUUID(),match.id,user.buildingId,user.id,JSON.stringify({mode:"direct"}))
 ]);
 return json({ok:true});
}
async function confirmManagedLostFoundDelivery(id,request,env){
 const access=await requireBuildingPermission(request,env,"manage_lost_found");if(access.error)return access.error;
 const match=await env.DB.prepare("SELECT m.id,m.lost_item_id,m.found_item_id,m.status,m.delivery_mode FROM lost_found_matches m WHERE (m.lost_item_id=? OR m.found_item_id=?) AND m.building_id=?").bind(id,id,access.user.buildingId).first();
 if(!match)return json({error:"MATCH_NOT_FOUND"},404);
 if(match.status==="delivered")return json({error:"ALREADY_DELIVERED"},409);
 if(match.delivery_mode!=="manager")return json({error:"MANAGER_DELIVERY_NOT_SELECTED"},409);
 await env.DB.batch([
  env.DB.prepare("UPDATE lost_found_matches SET status='delivered',delivered_by=?,delivered_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='linked' AND delivery_mode='manager'").bind(access.user.id,match.id),
  env.DB.prepare("UPDATE lost_found_items SET status='closed',updated_at=CURRENT_TIMESTAMP WHERE id IN (?,?)").bind(match.lost_item_id,match.found_item_id),
  env.DB.prepare("INSERT INTO lost_found_history (id,match_id,building_id,actor_id,action,details) VALUES (?,?,?,?, 'delivered', ?)").bind(crypto.randomUUID(),match.id,access.user.buildingId,access.user.id,JSON.stringify({mode:"manager"}))
 ]);
 return json({ok:true});
}

async function getPublicPosts(request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 const rows=await env.DB.prepare("SELECT p.id,p.body,CASE WHEN COALESCE(p.image_data,p.image_key) IS NOT NULL THEN 1 ELSE 0 END AS has_image,p.created_at,p.updated_at,p.author_id,u.full_name AS author_name,(SELECT COUNT(*) FROM public_post_reactions r WHERE r.post_id=p.id) AS reaction_count,(SELECT COUNT(*) FROM public_post_comments c WHERE c.post_id=p.id AND c.deleted_at IS NULL) AS comment_count,(SELECT r.reaction_type FROM public_post_reactions r WHERE r.post_id=p.id AND r.user_id=? LIMIT 1) AS my_reaction FROM public_posts p JOIN building_users u ON u.id=p.author_id WHERE p.building_id=? ORDER BY p.created_at DESC").bind(user.id,user.buildingId).all();
 return json({posts:rows.results||[]});
}
async function createPublicPost(data,request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 const body=String(data.body||"").trim();
 if(body.length<3||body.length>5000)return json({error:"INVALID_PUBLIC_POST"},400);
 const imageData=String(data.imageData||"").trim();
 let imageMime=null,imageBase64=null;
 if(imageData){
  const match=imageData.match(/^data:(image\\/(?:webp|jpeg));base64,([A-Za-z0-9+/]+={0,2})$/);
  if(!match||match[2].length>160000)return json({error:"INVALID_PUBLIC_IMAGE"},400);
  let bytes;
  try{bytes=atob(match[2])}catch{return json({error:"INVALID_PUBLIC_IMAGE"},400)}
  if(bytes.length>120000)return json({error:"PUBLIC_IMAGE_TOO_LARGE"},413);
  const validWebp=match[1]==="image/webp"&&bytes.slice(0,4)==="RIFF"&&bytes.slice(8,12)==="WEBP";
  const validJpeg=match[1]==="image/jpeg"&&bytes.charCodeAt(0)===255&&bytes.charCodeAt(1)===216&&bytes.charCodeAt(2)===255;
  if(!validWebp&&!validJpeg)return json({error:"INVALID_PUBLIC_IMAGE"},400);
  imageMime=match[1];imageBase64=match[2];
 }
 const id=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO public_posts (id,building_id,author_id,body,image_key,image_mime,image_data) VALUES (?,?,?,?,NULL,?,?)").bind(id,user.buildingId,user.id,body,imageMime,imageBase64).run();
 return json({ok:true,id,hasImage:!!imageBase64},201);
}
async function getPublicPostDetail(id,request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 const post=await env.DB.prepare("SELECT p.id,p.body,p.image_key,p.image_mime,p.image_data,p.created_at,p.updated_at,p.author_id,u.full_name AS author_name FROM public_posts p JOIN building_users u ON u.id=p.author_id WHERE p.id=? AND p.building_id=?").bind(id,user.buildingId).first();
 if(!post)return json({error:"PUBLIC_POST_NOT_FOUND"},404);
 post.imageData=post.image_data?"data:"+post.image_mime+";base64,"+post.image_data:null;
 delete post.image_data;delete post.image_mime;
 await env.DB.prepare("INSERT OR IGNORE INTO public_post_views (id,building_id,post_id,user_id) VALUES (?,?,?,?)").bind(crypto.randomUUID(),user.buildingId,id,user.id).run();
 const canModerate=await hasPublicCommentModeration(user,env);
 const rows=await env.DB.prepare("SELECT c.id,c.body,c.created_at,c.updated_at,c.deleted_at,c.author_id,u.full_name AS author_name FROM public_post_comments c JOIN building_users u ON u.id=c.author_id WHERE c.post_id=? AND c.building_id=? ORDER BY c.created_at,c.id").bind(id,user.buildingId).all();
 const comments=(rows.results||[]).map(c=>({...c,canEdit:c.author_id===user.id&&!c.deleted_at,canDelete:(c.author_id===user.id||canModerate)&&!c.deleted_at,isDeleted:!!c.deleted_at}));
 const reactionRows=await env.DB.prepare("SELECT reaction_type,COUNT(*) AS count FROM public_post_reactions WHERE post_id=? GROUP BY reaction_type").bind(id).all();
 const reactions={like:0,dislike:0,happy:0,sad:0,thanks:0};
 for(const row of reactionRows.results||[])if(PUBLIC_POST_REACTIONS.includes(row.reaction_type))reactions[row.reaction_type]=row.count;
 const myReaction=await env.DB.prepare("SELECT reaction_type FROM public_post_reactions WHERE post_id=? AND user_id=?").bind(id,user.id).first();
 const historyRows=await env.DB.prepare("SELECT h.id,h.comment_id,h.action,h.reason,h.created_at,u.full_name AS actor_name FROM public_post_comment_history h JOIN building_users u ON u.id=h.actor_id WHERE h.post_id=? AND h.building_id=? ORDER BY h.created_at,h.id").bind(id,user.buildingId).all();
 return json({post,comments,reactions,myReaction:myReaction?.reaction_type||null,canModerate,history:historyRows.results||[]});
}
async function reactToPublicPost(id,data,request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 if(!PUBLIC_POST_REACTIONS.includes(data.reaction_type))return json({error:"INVALID_REACTION"},400);
 const post=await env.DB.prepare("SELECT id FROM public_posts WHERE id=? AND building_id=?").bind(id,user.buildingId).first();
 if(!post)return json({error:"PUBLIC_POST_NOT_FOUND"},404);
 const current=await env.DB.prepare("SELECT reaction_type FROM public_post_reactions WHERE post_id=? AND user_id=?").bind(id,user.id).first();
 if(current?.reaction_type===data.reaction_type){
  await env.DB.prepare("DELETE FROM public_post_reactions WHERE post_id=? AND user_id=?").bind(id,user.id).run();
  return json({ok:true,reaction:null});
 }
 await env.DB.prepare("INSERT INTO public_post_reactions (id,post_id,building_id,user_id,reaction_type) VALUES (?,?,?,?,?) ON CONFLICT(post_id,user_id) DO UPDATE SET reaction_type=excluded.reaction_type,created_at=CURRENT_TIMESTAMP").bind(crypto.randomUUID(),id,user.buildingId,user.id,data.reaction_type).run();
 return json({ok:true,reaction:data.reaction_type});
}
async function addPublicPostComment(id,data,request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 const post=await env.DB.prepare("SELECT id FROM public_posts WHERE id=? AND building_id=?").bind(id,user.buildingId).first();
 if(!post)return json({error:"PUBLIC_POST_NOT_FOUND"},404);
 const body=String(data.body||"").trim();
 if(body.length<1||body.length>2000)return json({error:"INVALID_PUBLIC_COMMENT"},400);
 const commentId=crypto.randomUUID();
 await env.DB.batch([
  env.DB.prepare("INSERT INTO public_post_comments (id,post_id,building_id,author_id,body) VALUES (?,?,?,?,?)").bind(commentId,id,user.buildingId,user.id,body),
  env.DB.prepare("INSERT INTO public_post_comment_history (id,post_id,comment_id,building_id,actor_id,action,new_body) VALUES (?,?,?,?,?,'create',?)").bind(crypto.randomUUID(),id,commentId,user.buildingId,user.id,body)
 ]);
 return json({ok:true,id:commentId},201);
}
async function editPublicPostComment(id,data,request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 const comment=await env.DB.prepare("SELECT id,post_id,body,deleted_at FROM public_post_comments WHERE id=? AND building_id=? AND author_id=?").bind(id,user.buildingId,user.id).first();
 if(!comment)return json({error:"COMMENT_NOT_FOUND_OR_FORBIDDEN"},404);
 if(comment.deleted_at)return json({error:"COMMENT_DELETED"},409);
 const body=String(data.body||"").trim();
 if(body.length<1||body.length>2000)return json({error:"INVALID_PUBLIC_COMMENT"},400);
 await env.DB.batch([
  env.DB.prepare("UPDATE public_post_comments SET body=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=?").bind(body,id,user.buildingId),
  env.DB.prepare("INSERT INTO public_post_comment_history (id,post_id,comment_id,building_id,actor_id,action,old_body,new_body) VALUES (?,?,?,?,?,'edit',?,?)").bind(crypto.randomUUID(),comment.post_id,id,user.buildingId,user.id,comment.body,body)
 ]);
 return json({ok:true});
}
async function deletePublicPostComment(id,data,request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 const comment=await env.DB.prepare("SELECT id,post_id,author_id,body,deleted_at FROM public_post_comments WHERE id=? AND building_id=?").bind(id,user.buildingId).first();
 if(!comment)return json({error:"COMMENT_NOT_FOUND"},404);
 if(comment.deleted_at)return json({error:"COMMENT_ALREADY_DELETED"},409);
 const own=comment.author_id===user.id;
 const canModerate=own?false:await hasPublicCommentModeration(user,env);
 if(!own&&!canModerate)return json({error:"FORBIDDEN"},403);
 const reason=String(data.reason||"").trim();
 if(!own&&reason.length<2)return json({error:"MODERATION_REASON_REQUIRED"},400);
 await env.DB.batch([
  env.DB.prepare("UPDATE public_post_comments SET deleted_at=CURRENT_TIMESTAMP,deleted_by=?,deletion_reason=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=?").bind(user.id,reason||null,id,user.buildingId),
  env.DB.prepare("INSERT INTO public_post_comment_history (id,post_id,comment_id,building_id,actor_id,action,old_body,reason) VALUES (?,?,?,?,?,'delete',?,?)").bind(crypto.randomUUID(),comment.post_id,id,user.buildingId,user.id,comment.body,reason||null)
 ]);
 return json({ok:true});
}

async function hasUserSuggestionManagement(user,env){
 const row=await env.DB.prepare("SELECT 1 AS allowed FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id JOIN manager_role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id WHERE a.building_id=? AND a.user_id=? AND r.building_id=? AND r.is_active=1 AND p.permission_key='manage_user_suggestions' LIMIT 1").bind(user.buildingId,user.id,user.buildingId).first();
 return !!row;
}
async function createPendingBuildingUserRegistration(data,env){
 const fullName=String(data.fullName||"").trim(),gender=String(data.gender||"").trim(),birthDate=normalizeDigits(String(data.birthDate||"").trim()),nationalId=normalizeDigits(String(data.nationalId||"").trim()),phone=normalizeDigits(String(data.phone||"").trim()),emergencyPhone=normalizeDigits(String(data.emergencyPhone||"").trim());
 const raw=Array.isArray(data.relations)?data.relations:[];
 if(fullName.length<3||fullName.length>160||!validPhone(phone)||!["مرد","زن"].includes(gender)||!Array.isArray(raw)||raw.length<1||raw.length>20)return json({error:"INVALID_REGISTRATION_DATA"},400);
 if(nationalId&&!/^\d{5,20}$/.test(nationalId))return json({error:"INVALID_NATIONAL_ID"},400);
 if(emergencyPhone&&!/^\+?\d{7,15}$/.test(emergencyPhone))return json({error:"INVALID_EMERGENCY_PHONE"},400);
 const relations=[];let buildingId=null;
 for(const r of raw){
  const unitNumber=normalizeDigits(String(r.unitNumber||"").trim()),type=String(r.relationType||"");
  if(!unitNumber||!["owner","resident","both"].includes(type))return json({error:"INVALID_REGISTRATION_RELATIONS"},400);
  const unit=await env.DB.prepare("SELECT id,building_id FROM building_units WHERE CAST(unit_number AS TEXT)=?").bind(unitNumber).first();
  if(!unit)return json({error:"UNIT_NOT_FOUND",unitNumber},404);
  if(buildingId&&buildingId!==unit.building_id)return json({error:"CROSS_BUILDING_RELATIONS"},400);
  buildingId=unit.building_id;
  const os=normalizeDigits(String(r.ownerStart||"").trim()),oe=normalizeDigits(String(r.ownerEnd||"").trim()),rs=normalizeDigits(String(r.residentStart||"").trim()),re=normalizeDigits(String(r.residentEnd||"").trim());
  const validDate=v=>!v||!!parseJalaliDate(v);
  if(!validDate(os)||!validDate(oe)||!validDate(rs)||!validDate(re))return json({error:"INVALID_RELATION_DATES"},400);
  if(type==="owner"||type==="both")relations.push({unitNumber,relationType:"owner",startDate:os,endDate:oe});
  if(type==="resident"||type==="both")relations.push({unitNumber,relationType:"resident",startDate:rs,endDate:re});
 }
 const existing=await env.DB.prepare("SELECT id FROM building_users WHERE building_id=? AND phone=? LIMIT 1").bind(buildingId,phone).first();
 if(existing)return json({error:"USER_ALREADY_REGISTERED"},409);
 const id=crypto.randomUUID();
 try{await env.DB.prepare("INSERT INTO pending_building_user_registrations (id,building_id,full_name,gender,birth_date,national_id,phone,emergency_phone,relations_json) VALUES (?,?,?,?,?,?,?,?,?)").bind(id,buildingId,fullName,gender,birthDate||null,nationalId||null,phone,emergencyPhone||null,JSON.stringify(relations)).run();}
 catch(error){
  if(/UNIQUE constraint failed/.test(String(error?.message||error))){
   const previous=await env.DB.prepare("SELECT id,status FROM pending_building_user_registrations WHERE building_id=? AND phone=?").bind(buildingId,phone).first();
   if(previous?.status==="rejected"){
    await env.DB.prepare("UPDATE pending_building_user_registrations SET full_name=?,gender=?,birth_date=?,national_id=?,emergency_phone=?,relations_json=?,status='pending',review_note=NULL,reviewed_by=NULL,reviewed_at=NULL,created_at=CURRENT_TIMESTAMP WHERE id=?").bind(fullName,gender,birthDate||null,nationalId||null,emergencyPhone||null,JSON.stringify(relations),previous.id).run();
    return json({ok:true,id:previous.id,status:"pending",resubmitted:true},201);
   }
   return json({error:"REGISTRATION_ALREADY_PENDING"},409);
  }
  throw error;
 }
 return json({ok:true,id,status:"pending"},201);
}
async function getPendingBuildingUserRegistrations(manager,env){
 const building=await env.DB.prepare("SELECT id FROM buildings WHERE manager_id=?").bind(manager.id).first();if(!building)return json({error:"BUILDING_NOT_FOUND"},404);
 const rows=await env.DB.prepare("SELECT id,full_name,gender,birth_date,national_id,phone,emergency_phone,relations_json,created_at FROM pending_building_user_registrations WHERE building_id=? AND status='pending' ORDER BY created_at").bind(building.id).all();
 return json({registrations:(rows.results||[]).map(x=>({...x,relations:JSON.parse(x.relations_json||"[]")}))});
}
async function reviewPendingBuildingUserRegistration(id,data,manager,env){
 const building=await env.DB.prepare("SELECT id FROM buildings WHERE manager_id=?").bind(manager.id).first();if(!building)return json({error:"BUILDING_NOT_FOUND"},404);
 const req=await env.DB.prepare("SELECT * FROM pending_building_user_registrations WHERE id=? AND building_id=? AND status='pending'").bind(id,building.id).first();
 if(!req)return json({error:"REGISTRATION_NOT_FOUND_OR_REVIEWED"},404);
 const action=String(data.action||"");
 if(action==="reject"){
  const note=String(data.note||"").trim();if(note.length>1000)return json({error:"INVALID_REVIEW_NOTE"},400);
  await env.DB.prepare("UPDATE pending_building_user_registrations SET status='rejected',review_note=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").bind(note||null,manager.id,id).run();
  return json({ok:true,status:"rejected"});
 }
 if(action!=="approve")return json({error:"INVALID_REVIEW_ACTION"},400);
 const existing=await env.DB.prepare("SELECT id FROM building_users WHERE building_id=? AND phone=? LIMIT 1").bind(building.id,req.phone).first();
 if(existing)return json({error:"USER_ALREADY_REGISTERED"},409);
 const rels=JSON.parse(req.relations_json||"[]"),normalized=[];
 for(const r of rels){const unit=await env.DB.prepare("SELECT id FROM building_units WHERE building_id=? AND CAST(unit_number AS TEXT)=?").bind(building.id,normalizeDigits(r.unitNumber)).first();if(!unit)return json({error:"UNIT_NOT_FOUND",unitNumber:r.unitNumber},404);normalized.push({unitId:unit.id,relationType:r.relationType,startDate:r.startDate||"",endDate:r.endDate||""});}
 const created=await saveUser({fullName:req.full_name,gender:req.gender,birthDate:req.birth_date,nationalId:req.national_id,phone:req.phone,emergencyPhone:req.emergency_phone,relations:normalized},manager,env);
 const result=await created.json();if(!created.ok)return json(result,created.status);
 await env.DB.prepare("UPDATE pending_building_user_registrations SET status='approved',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").bind(manager.id,id).run();
 return json({ok:true,status:"approved",userId:result.id});
}
async function logoutBuildingUser(request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 if(user.sessionId)await env.DB.prepare("UPDATE building_user_sessions SET last_activity_at=CURRENT_TIMESTAMP,logged_out_at=COALESCE(logged_out_at,CURRENT_TIMESTAMP) WHERE id=? AND user_id=?").bind(user.sessionId,user.id).run();
 return json({ok:true});
}
async function getManagementOverview(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const role=await env.DB.prepare("SELECT 1 AS ok FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id WHERE a.building_id=? AND a.user_id=? AND r.is_active=1 LIMIT 1").bind(user.buildingId,user.id).first();
 if(!role)return json({error:"FORBIDDEN"},403);
 const queries=[
  ["users","SELECT COUNT(*) AS n FROM building_users WHERE building_id=?"],
  ["logins","SELECT COUNT(*) AS n FROM building_user_sessions WHERE building_id=?"],
  ["activeUsers30d","SELECT COUNT(DISTINCT user_id) AS n FROM building_user_sessions WHERE building_id=? AND last_activity_at>=datetime('now','-30 days')"],
  ["activeDays","SELECT COUNT(*) AS n FROM (SELECT DISTINCT user_id,date(logged_in_at) AS d FROM building_user_sessions WHERE building_id=?)"],
  ["avgSessionMinutes","SELECT COALESCE(AVG((julianday(COALESCE(logged_out_at,last_activity_at))-julianday(logged_in_at))*1440),0) AS n FROM building_user_sessions WHERE building_id=?"],
  ["openIssues","SELECT COUNT(*) AS n FROM building_issues WHERE building_id=? AND status<>'resolved'"],
  ["resolvedIssues","SELECT COUNT(*) AS n FROM building_issues WHERE building_id=? AND status='resolved'"],
  ["openSuggestions","SELECT COUNT(*) AS n FROM user_suggestions WHERE building_id=? AND status='open'"],
  ["suggestions","SELECT COUNT(*) AS n FROM user_suggestions WHERE building_id=? AND type='suggestion'"],
  ["criticisms","SELECT COUNT(*) AS n FROM user_suggestions WHERE building_id=? AND type='criticism'"],
  ["suggestionIssues","SELECT COUNT(*) AS n FROM user_suggestions WHERE building_id=? AND type='issue'"],
  ["pendingProfileRequests","SELECT COUNT(*) AS n FROM user_profile_requests WHERE building_id=? AND status='pending'"],
  ["openLostFound","SELECT COUNT(*) AS n FROM lost_found_items WHERE building_id=? AND status='open'"],
  ["publicPosts","SELECT COUNT(*) AS n FROM public_posts WHERE building_id=?"],
  ["publicComments","SELECT COUNT(*) AS n FROM public_post_comments WHERE building_id=? AND deleted_at IS NULL"],
  ["publicReactions","SELECT COUNT(*) AS n FROM public_post_reactions WHERE building_id=?"],
  ["publicPostViews","SELECT COUNT(*) AS n FROM public_post_views WHERE building_id=?"],
  ["privateMessages","SELECT COUNT(*) AS n FROM private_messages WHERE building_id=?"],
  ["unreadPrivateMessages","SELECT COUNT(*) AS n FROM private_messages WHERE building_id=? AND read_at IS NULL"],
  ["messagesToManagement","SELECT COUNT(*) AS n FROM private_messages m WHERE m.building_id=? AND EXISTS (SELECT 1 FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id AND r.is_active=1 JOIN manager_role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id AND p.permission_key='manage_private_messages' WHERE a.building_id=m.building_id AND a.user_id=m.recipient_id)"],
  ["managementMessagesSent","SELECT COUNT(*) AS n FROM private_messages m WHERE m.building_id=? AND EXISTS (SELECT 1 FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id AND r.is_active=1 JOIN manager_role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id AND p.permission_key='manage_private_messages' WHERE a.building_id=m.building_id AND a.user_id=m.sender_id)"],
  ["managementReplies","SELECT COUNT(*) AS n FROM private_messages m WHERE m.building_id=? AND m.response_body IS NOT NULL AND EXISTS (SELECT 1 FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id AND r.is_active=1 JOIN manager_role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id AND p.permission_key='manage_private_messages' WHERE a.building_id=m.building_id AND a.user_id=m.recipient_id)"],
  ["unansweredMessages","SELECT COUNT(*) AS n FROM private_messages m WHERE m.building_id=? AND m.response_body IS NULL AND EXISTS (SELECT 1 FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id AND r.is_active=1 JOIN manager_role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id AND p.permission_key='manage_private_messages' WHERE a.building_id=m.building_id AND a.user_id=m.recipient_id)"],
  ["avgResponseMinutes","SELECT COALESCE(AVG((julianday(m.responded_at)-julianday(m.created_at))*1440),0) AS n FROM private_messages m WHERE m.building_id=? AND m.response_body IS NOT NULL AND EXISTS (SELECT 1 FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id AND r.is_active=1 JOIN manager_role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id AND p.permission_key='manage_private_messages' WHERE a.building_id=m.building_id AND a.user_id=m.recipient_id)"],
  ["pendingPayments","SELECT COUNT(*) AS n FROM charge_payments WHERE building_id=? AND status='pending'"]
 ];
 const out={};for(const [key,sql] of queries){const row=await env.DB.prepare(sql).bind(user.buildingId).first();out[key]=Number(row?.n)||0;}
 const activity=await env.DB.prepare("SELECT MAX(last_activity_at) AS lastActivityAt FROM building_user_sessions WHERE building_id=?").bind(user.buildingId).first();
 out.lastActivityAt=activity?.lastActivityAt||null;
 return json({overview:out});
}
async function getUserOfficialDocuments(request,env){
 const access=await requireBuildingPermission(request,env,"view_official_archive");if(access.error)return access.error;
 const url=new URL(request.url),type=url.searchParams.get("type")||"",query=String(url.searchParams.get("q")||"").trim().slice(0,120);
 if(type&&!OFFICIAL_DOCUMENT_TYPES[type])return json({error:"INVALID_DOCUMENT_TYPE"},400);
 let sql="SELECT id,document_type,document_number,issue_date,title,description,created_at FROM official_documents WHERE building_id=?",params=[access.user.buildingId];
 if(type){sql+=" AND document_type=?";params.push(type)}
 if(query){sql+=" AND (document_number LIKE ? OR title LIKE ? OR description LIKE ?)";const term="%"+query+"%";params.push(term,term,term)}
 sql+=" ORDER BY jalali_year DESC,sequence_number DESC LIMIT 200";
 const rows=await env.DB.prepare(sql).bind(...params).all();
 return json({documents:rows.results||[]});
}
async function registerUserOfficialDocument(data,request,env){
 const access=await requireBuildingPermission(request,env,"register_archive_documents");if(access.error)return access.error;
 const documentType=String(data.documentType||"").trim(),prefix=OFFICIAL_DOCUMENT_TYPES[documentType],title=String(data.title||"").trim(),description=String(data.description||"").trim().slice(0,2000)||null;
 if(!prefix||title.length<2||title.length>200)return json({error:"INVALID_OFFICIAL_DOCUMENT_DATA"},400);
 const building=await env.DB.prepare("SELECT manager_id FROM buildings WHERE id=?").bind(access.user.buildingId).first();if(!building)return json({error:"BUILDING_NOT_FOUND"},404);
 const jalali=iranJalaliFullDate(),id=crypto.randomUUID();
 const statements=[
  env.DB.prepare("INSERT INTO official_document_number_counters (building_id,document_type,jalali_year,last_sequence) VALUES (?,?,?,1) ON CONFLICT(building_id,document_type,jalali_year) DO UPDATE SET last_sequence=last_sequence+1,updated_at=CURRENT_TIMESTAMP WHERE last_sequence<9999").bind(access.user.buildingId,documentType,jalali.year),
  env.DB.prepare("INSERT INTO official_documents (id,building_id,document_type,document_number,jalali_year,jalali_month,sequence_number,issue_date,title,description,created_by,created_by_user) SELECT ?,?,?,? || '-' || substr(CAST(jalali_year AS TEXT),-2) || '-' || printf('%02d',?) || '-' || printf('%04d',last_sequence),jalali_year,?,last_sequence,?,?,?, ?,? FROM official_document_number_counters WHERE building_id=? AND document_type=? AND jalali_year=? RETURNING id,document_type,document_number,issue_date,title,description,created_at").bind(id,access.user.buildingId,documentType,prefix,jalali.month,jalali.month,jalali.date,title,description,building.manager_id,access.user.id,access.user.buildingId,documentType,jalali.year)
 ];
 let result;try{result=await env.DB.batch(statements)}catch(error){if(/UNIQUE constraint failed: official_documents/i.test(String(error?.message||error)))return json({error:"DOCUMENT_SEQUENCE_LIMIT_REACHED"},409);throw error}
 const document=result?.[1]?.results?.[0];return document?json({ok:true,document},201):json({error:"DOCUMENT_SEQUENCE_LIMIT_REACHED"},409);
}
async function getBuildingFinancialReports(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const role=await env.DB.prepare("SELECT 1 AS ok FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id WHERE a.building_id=? AND a.user_id=? AND r.is_active=1 LIMIT 1").bind(user.buildingId,user.id).first();
 if(!role)return json({error:"FORBIDDEN"},403);
 const income=await env.DB.prepare("SELECT CASE WHEN a.period_key LIKE 'owner:%' THEN 'owner' ELSE 'current' END AS fund,a.period_key,a.period_label,SUM(a.amount) AS amount,COUNT(DISTINCT p.id) AS payments FROM charge_payment_allocations a JOIN charge_payments p ON p.id=a.payment_id WHERE p.building_id=? AND p.status='approved' GROUP BY fund,a.period_key,a.period_label ORDER BY a.period_key DESC LIMIT 48").bind(user.buildingId).all();
 const expenses=await env.DB.prepare("SELECT CASE WHEN e.fund='capital' THEN 'owner' ELSE 'current' END AS fund,e.category_id,COALESCE(c.name,'بدون سرفصل') AS category_name,SUM(e.amount) AS amount,COUNT(*) AS records FROM building_expenses e LEFT JOIN expense_categories c ON c.id=e.category_id WHERE e.building_id=? GROUP BY CASE WHEN e.fund='capital' THEN 'owner' ELSE 'current' END,e.category_id,c.name ORDER BY fund,c.name").bind(user.buildingId).all();
 return json({income:income.results||[],expenses:expenses.results||[]});
}
async function getBuildingFinanceSummary(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const rows=await env.DB.prepare("SELECT CASE WHEN a.period_key LIKE 'owner:%' THEN 'owner' ELSE 'current' END AS fund,p.status,SUM(a.amount) AS amount,COUNT(DISTINCT p.id) AS payments FROM charge_payment_allocations a JOIN charge_payments p ON p.id=a.payment_id WHERE p.building_id=? AND p.status IN ('approved','pending') GROUP BY fund,p.status").bind(user.buildingId).all();
 const summary={current:{approved:0,pending:0,payments:0,expenses:0,balance:0},owner:{approved:0,pending:0,payments:0,expenses:0,balance:0}};
 for(const row of rows.results||[]){const target=summary[row.fund];if(target){target[row.status]=Number(row.amount)||0;target.payments+=Number(row.payments)||0;}}
 const settingsRow=await env.DB.prepare("SELECT settings_json FROM finance_settings WHERE building_id=?").bind(user.buildingId).first();const settings=settingsRow?JSON.parse(settingsRow.settings_json):{};
 summary.current.openingBalance=Number(settings.currentOpeningBalance)||0;summary.owner.openingBalance=Number(settings.ownerOpeningBalance)||0;
 const expenseRows=await env.DB.prepare("SELECT fund,SUM(amount) AS amount FROM building_expenses WHERE building_id=? GROUP BY fund").bind(user.buildingId).all();
 for(const row of expenseRows.results||[]){const target=summary[row.fund==='capital'?'owner':row.fund];if(target)target.expenses=Number(row.amount)||0;}
 for(const fund of Object.values(summary))fund.balance=fund.openingBalance+fund.approved-fund.expenses;
 const latest=await env.DB.prepare("SELECT e.id,e.fund,e.title,e.amount,e.paid_at,e.description,c.name AS category_name FROM building_expenses e LEFT JOIN expense_categories c ON c.id=e.category_id WHERE e.building_id=? ORDER BY e.paid_at DESC,e.created_at DESC LIMIT 50").bind(user.buildingId).all();
 return json({funds:summary,expenses:latest.results||[],asOf:new Date().toISOString(),includesOpeningBalance:true});
}
async function getBuildingExpenses(manager,env){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const rows=await env.DB.prepare("SELECT e.id,e.fund,e.category_id,e.title,e.amount,e.paid_at,e.description,e.created_at,c.name AS category_name FROM building_expenses e LEFT JOIN expense_categories c ON c.id=e.category_id WHERE e.building_id=? ORDER BY e.paid_at DESC,e.created_at DESC LIMIT 500").bind(b.id).all();
 return json({expenses:rows.results||[]});
}
async function createBuildingExpense(data,manager,env){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const fund=data.fund==="capital"?"capital":data.fund==="current"?"current":"",title=String(data.title||"").trim(),amount=Number(normalizeDigits(String(data.amount||"").replace(/[^0-9۰-۹٠-٩]/g,""))),paidAt=normalizeDigits(String(data.paidAt||"").trim().replace(/-/g,"/")),description=String(data.description||"").trim().slice(0,2000)||null,categoryId=String(data.categoryId||"").trim()||null;
 if(!fund||title.length<2||title.length>160||!Number.isSafeInteger(amount)||amount<=0||!parseJalaliDate(paidAt))return json({error:"INVALID_EXPENSE"},400);
 if(categoryId){const category=await env.DB.prepare("SELECT id FROM expense_categories WHERE id=? AND building_id=?").bind(categoryId,b.id).first();if(!category)return json({error:"INVALID_EXPENSE_CATEGORY"},400);}
 const id=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO building_expenses (id,building_id,fund,category_id,title,amount,paid_at,description,created_by) VALUES (?,?,?,?,?,?,?,?,?)").bind(id,b.id,fund,categoryId,title,amount,paidAt,description,manager.id).run();
 return json({ok:true,id},201);
}

async function getBuildingRulesForUser(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const rows=await env.DB.prepare("SELECT id,version,title,body,is_enforced,created_at FROM building_rules WHERE building_id=? AND is_active=1 ORDER BY version DESC").bind(user.buildingId).all();
 const docs=await env.DB.prepare("SELECT id,title,doc_type,body,published_at,created_at FROM building_rule_documents WHERE building_id=? AND status='published' ORDER BY published_at DESC,created_at DESC").bind(user.buildingId).all();
 return json({rules:rows.results||[],documents:docs.results||[]});
}
async function getBuildingEvents(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const rows=await env.DB.prepare("SELECT id,title,description,location,event_date,created_at FROM building_events WHERE building_id=? ORDER BY event_date DESC LIMIT 100").bind(user.buildingId).all();
 return json({events:rows.results||[]});
}
async function deleteBuildingEvent(id,request,env){
 const access=await requireBuildingPermission(request,env,"send_public_announcements");if(access.error)return access.error;
 const result=await env.DB.prepare("DELETE FROM building_events WHERE id=? AND building_id=?").bind(id,access.user.buildingId).run();
 return result.meta?.changes?json({ok:true}):json({error:"EVENT_NOT_FOUND"},404);
}
async function createBuildingEvent(data,request,env){
 const access=await requireBuildingPermission(request,env,"send_public_announcements");if(access.error)return access.error;
 const title=String(data.title||"").trim(),description=String(data.description||"").trim(),location=String(data.location||"").trim(),eventDate=String(data.eventDate||"").trim();
 if(title.length<2||title.length>160||description.length>3000||location.length>160||eventDate.length<8||eventDate.length>30)return json({error:"INVALID_EVENT"},400);
 const id=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO building_events (id,building_id,title,description,location,event_date,created_by) VALUES (?,?,?,?,?,?,?)").bind(id,access.user.buildingId,title,description||null,location||null,eventDate,access.user.id).run();
 return json({ok:true,id},201);
}
async function getBuildingPolls(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const polls=await env.DB.prepare("SELECT p.id,p.title,p.description,p.status,p.ends_at,p.created_at,(SELECT COUNT(*) FROM building_poll_votes v WHERE v.poll_id=p.id) AS total_votes,(SELECT option_id FROM building_poll_votes v WHERE v.poll_id=p.id AND v.user_id=?) AS my_vote FROM building_polls p WHERE p.building_id=? ORDER BY p.created_at DESC").bind(user.id,user.buildingId).all();
 const out=[];
 for(const p of polls.results||[]){
  const options=await env.DB.prepare("SELECT o.id,o.label,o.sort_order,(SELECT COUNT(*) FROM building_poll_votes v WHERE v.option_id=o.id) AS votes FROM building_poll_options o WHERE o.poll_id=? ORDER BY o.sort_order,o.id").bind(p.id).all();
  out.push({...p,options:options.results||[]});
 }
 return json({polls:out});
}
async function voteBuildingPoll(id,data,request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const poll=await env.DB.prepare("SELECT id,status,ends_at FROM building_polls WHERE id=? AND building_id=?").bind(id,user.buildingId).first();
 if(!poll)return json({error:"POLL_NOT_FOUND"},404);
 if(poll.status!=="open")return json({error:"POLL_CLOSED"},409);
 const optionId=String(data.optionId||"");
 const option=await env.DB.prepare("SELECT id FROM building_poll_options WHERE id=? AND poll_id=?").bind(optionId,id).first();
 if(!option)return json({error:"INVALID_POLL_OPTION"},400);
 await env.DB.prepare("INSERT INTO building_poll_votes (id,poll_id,option_id,user_id) VALUES (?,?,?,?) ON CONFLICT(poll_id,user_id) DO UPDATE SET option_id=excluded.option_id,created_at=CURRENT_TIMESTAMP").bind(crypto.randomUUID(),id,optionId,user.id).run();
 return json({ok:true});
}
async function createBuildingPoll(data,request,env){
 const access=await requireBuildingPermission(request,env,"send_public_announcements");if(access.error)return access.error;
 const title=String(data.title||"").trim(),description=String(data.description||"").trim(),options=Array.isArray(data.options)?data.options.map(x=>String(x||"").trim()).filter(Boolean):[];
 if(title.length<2||title.length>160||description.length>2000||options.length<2||options.length>10||options.some(x=>x.length>160))return json({error:"INVALID_POLL"},400);
 const id=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO building_polls (id,building_id,title,description,ends_at,created_by) VALUES (?,?,?,?,?,?)").bind(id,access.user.buildingId,title,description||null,String(data.endsAt||"")||null,access.user.id).run();
 await env.DB.batch(options.map((label,i)=>env.DB.prepare("INSERT INTO building_poll_options (id,poll_id,label,sort_order) VALUES (?,?,?,?)").bind(crypto.randomUUID(),id,label,i+1)));
 return json({ok:true,id},201);
}
async function closeBuildingPoll(id,request,env){
 const access=await requireBuildingPermission(request,env,"send_public_announcements");if(access.error)return access.error;
 const result=await env.DB.prepare("UPDATE building_polls SET status='closed',updated_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=? AND status='open'").bind(id,access.user.buildingId).run();
 return result.meta?.changes?json({ok:true}):json({error:"POLL_NOT_FOUND_OR_CLOSED"},404);
}
async function getUserProfileRequests(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const rows=await env.DB.prepare("SELECT id,field_key,old_value,new_value,relation_type,reason,status,manager_note,reviewed_at,created_at FROM user_profile_requests WHERE building_id=? AND user_id=? ORDER BY created_at DESC").bind(user.buildingId,user.id).all();
 return json({requests:rows.results||[]});
}
async function createUserProfileRequest(data,request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const today=iranJalaliFullDate().date;
 const field=String(data.field||""),newValue=String(data.newValue||"").trim(),reason=String(data.reason||"").trim();
 if(!["phone","unit"].includes(field)||newValue.length<2||newValue.length>80||reason.length<3||reason.length>1000)return json({error:"INVALID_PROFILE_REQUEST"},400);
 let oldValue=null,relationType=null;
 if(field==="phone"){
  const current=await env.DB.prepare("SELECT phone FROM building_users WHERE id=? AND building_id=?").bind(user.id,user.buildingId).first();oldValue=current?.phone||"";
  if(!/^09\d{9}$/.test(normalizeDigits(newValue)))return json({error:"INVALID_PHONE"},400);
  if(normalizeDigits(newValue)===normalizeDigits(oldValue))return json({error:"UNCHANGED_VALUE"},400);
 }else{
  relationType=data.relationType==="owner"?"owner":"resident";
  const current=await env.DB.prepare("SELECT u.unit_number FROM building_user_unit_relations r JOIN building_units u ON u.id=r.unit_id WHERE r.building_id=? AND r.user_id=? AND r.relation_type=? AND (r.end_date IS NULL OR r.end_date='' OR r.end_date>=?) ORDER BY r.created_at LIMIT 1").bind(user.buildingId,user.id,relationType,today).first();
  oldValue=current?String(current.unit_number):"";
  const target=await env.DB.prepare("SELECT id FROM building_units WHERE building_id=? AND CAST(unit_number AS TEXT)=?").bind(user.buildingId,normalizeDigits(newValue)).first();
  if(!target)return json({error:"UNIT_NOT_FOUND"},404);
  if(normalizeDigits(newValue)===normalizeDigits(oldValue))return json({error:"UNCHANGED_VALUE"},400);
 }
 const pending=await env.DB.prepare("SELECT id FROM user_profile_requests WHERE building_id=? AND user_id=? AND field_key=? AND status='pending' LIMIT 1").bind(user.buildingId,user.id,field).first();
 if(pending)return json({error:"REQUEST_ALREADY_PENDING"},409);
 const id=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO user_profile_requests (id,building_id,user_id,field_key,old_value,new_value,relation_type,reason) VALUES (?,?,?,?,?,?,?,?)").bind(id,user.buildingId,user.id,field,oldValue,newValue,relationType,reason).run();
 return json({ok:true,id},201);
}
async function requireProfileRequestPermission(request,env){
 const reviewAccess=await requireBuildingPermission(request,env,"review_user_requests");
 if(!reviewAccess.error)return reviewAccess;
 return await requireBuildingPermission(request,env,"edit_users");
}
async function getManagedProfileRequests(request,env){
 const access=await requireProfileRequestPermission(request,env);if(access.error)return access.error;
 const rows=await env.DB.prepare("SELECT r.*,u.full_name AS user_name,u.phone AS user_phone FROM user_profile_requests r JOIN building_users u ON u.id=r.user_id WHERE r.building_id=? ORDER BY CASE r.status WHEN 'pending' THEN 0 ELSE 1 END,r.created_at DESC").bind(access.user.buildingId).all();
 return json({requests:rows.results||[]});
}
async function reviewUserProfileRequest(id,data,request,env){
 const access=await requireProfileRequestPermission(request,env);if(access.error)return access.error;
 const today=iranJalaliFullDate().date;
 const status=String(data.status||""),note=String(data.managerNote||"").trim();
 if(!["approved","rejected"].includes(status)||note.length>1000)return json({error:"INVALID_REVIEW"},400);
 const req=await env.DB.prepare("SELECT * FROM user_profile_requests WHERE id=? AND building_id=? AND status='pending'").bind(id,access.user.buildingId).first();
 if(!req)return json({error:"REQUEST_NOT_FOUND_OR_REVIEWED"},404);
 if(status==="approved"){
  if(req.field_key==="phone"){
   const exists=await env.DB.prepare("SELECT id FROM building_users WHERE building_id=? AND phone=? AND id<>? LIMIT 1").bind(access.user.buildingId,req.new_value,req.user_id).first();
   if(exists)return json({error:"PHONE_ALREADY_USED"},409);
   await env.DB.prepare("UPDATE building_users SET phone=? WHERE id=? AND building_id=?").bind(req.new_value,req.user_id,access.user.buildingId).run();
  }else{
   const target=await env.DB.prepare("SELECT id FROM building_units WHERE building_id=? AND CAST(unit_number AS TEXT)=?").bind(access.user.buildingId,normalizeDigits(req.new_value)).first();
   if(!target)return json({error:"UNIT_NOT_FOUND"},404);
   const old=await env.DB.prepare("SELECT r.id FROM building_user_unit_relations r JOIN building_units u ON u.id=r.unit_id WHERE r.building_id=? AND r.user_id=? AND r.relation_type=? AND CAST(u.unit_number AS TEXT)=? AND (r.end_date IS NULL OR r.end_date='' OR r.end_date>=?) LIMIT 1").bind(access.user.buildingId,req.user_id,req.relation_type,normalizeDigits(req.old_value||""),today).first();
   if(old)await env.DB.prepare("UPDATE building_user_unit_relations SET end_date=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(today,old.id).run();
   const duplicate=await env.DB.prepare("SELECT id FROM building_user_unit_relations WHERE building_id=? AND user_id=? AND unit_id=? AND relation_type=? AND (end_date IS NULL OR end_date='' OR end_date>=?)").bind(access.user.buildingId,req.user_id,target.id,req.relation_type,today).first();
   if(!duplicate)await env.DB.prepare("INSERT INTO building_user_unit_relations (id,building_id,user_id,unit_id,relation_type,start_date) VALUES (?,?,?,?,?,?)").bind(crypto.randomUUID(),access.user.buildingId,req.user_id,target.id,req.relation_type,today).run();
  }
 }
 await env.DB.prepare("UPDATE user_profile_requests SET status=?,manager_note=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=?").bind(status,note||null,access.user.id,id,access.user.buildingId).run();
 return json({ok:true,status});
}
async function getUserPreferences(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const row=await env.DB.prepare("SELECT notification_mode FROM user_preferences WHERE user_id=? AND building_id=?").bind(user.id,user.buildingId).first();
 return json({notificationMode:row?.notification_mode||"both"});
}
async function saveUserPreferences(data,request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const mode=data.notificationMode==="in_app"?"in_app":data.notificationMode==="both"?"both":null;
 if(!mode)return json({error:"INVALID_NOTIFICATION_MODE"},400);
 await env.DB.prepare("INSERT INTO user_preferences (user_id,building_id,notification_mode,updated_at) VALUES (?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET notification_mode=excluded.notification_mode,updated_at=CURRENT_TIMESTAMP").bind(user.id,user.buildingId,mode).run();
 return json({ok:true,notificationMode:mode});
}
async function getPrivateMessageRecipients(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const rows=await env.DB.prepare("SELECT DISTINCT u.id,u.full_name,u.phone FROM building_users u JOIN manager_role_assignments a ON a.user_id=u.id AND a.building_id=u.building_id JOIN manager_roles r ON r.id=a.role_id AND r.building_id=u.building_id AND r.is_active=1 JOIN manager_role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id AND p.permission_key='manage_private_messages' WHERE u.building_id=? AND u.id<>? ORDER BY u.full_name").bind(user.buildingId,user.id).all();
 return json({recipients:rows.results||[]});
}
async function getPrivateMessages(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const box=new URL(request.url).searchParams.get("box")==="sent"?"sent":"received";
 const column=box==="sent"?"sender_id":"recipient_id",join=box==="sent"?"recipient_id":"sender_id",name=box==="sent"?"recipient_name":"sender_name";
 const rows=await env.DB.prepare("SELECT m.id,m.subject,m.body,m.created_at,m.read_at,m.sender_id,m.recipient_id,m.response_body,m.responded_at,u.full_name AS "+name+" FROM private_messages m JOIN building_users u ON u.id=m."+join+" WHERE m.building_id=? AND m."+column+"=? ORDER BY m.created_at DESC LIMIT 100").bind(user.buildingId,user.id).all();
 return json({messages:rows.results||[],box});
}
async function sendPrivateMessage(data,request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const recipientId=String(data.recipientId||""),subject=String(data.subject||"").trim(),body=String(data.body||"").trim();
 if(!recipientId||subject.length<2||subject.length>160||body.length<3||body.length>5000)return json({error:"INVALID_MESSAGE"},400);
 const allowed=await env.DB.prepare("SELECT 1 AS ok FROM manager_role_assignments a JOIN manager_roles r ON r.id=a.role_id AND r.building_id=a.building_id AND r.is_active=1 JOIN manager_role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id AND p.permission_key='manage_private_messages' JOIN building_users u ON u.id=a.user_id AND u.building_id=a.building_id WHERE a.building_id=? AND a.user_id=? LIMIT 1").bind(user.buildingId,recipientId).first();
 if(!allowed)return json({error:"INVALID_RECIPIENT"},400);
 const id=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO private_messages (id,building_id,sender_id,recipient_id,subject,body) VALUES (?,?,?,?,?,?)").bind(id,user.buildingId,user.id,recipientId,subject,body).run();
 return json({ok:true,id},201);
}
async function respondToPrivateMessage(id,data,request,env){
 const access=await requireBuildingPermission(request,env,"manage_private_messages");if(access.error)return access.error;
 const body=String(data.responseBody||"").trim();
 if(body.length<2||body.length>5000)return json({error:"INVALID_RESPONSE"},400);
 const result=await env.DB.prepare("UPDATE private_messages SET response_body=?,responded_by=?,responded_at=CURRENT_TIMESTAMP,read_at=COALESCE(read_at,CURRENT_TIMESTAMP) WHERE id=? AND building_id=? AND recipient_id=?").bind(body,access.user.id,id,access.user.buildingId,access.user.id).run();
 return result.meta?.changes?json({ok:true}):json({error:"MESSAGE_NOT_FOUND"},404);
}
async function markPrivateMessageRead(id,request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const result=await env.DB.prepare("UPDATE private_messages SET read_at=COALESCE(read_at,CURRENT_TIMESTAMP) WHERE id=? AND building_id=? AND recipient_id=?").bind(id,user.buildingId,user.id).run();
 return result.meta?.changes?json({ok:true}):json({error:"MESSAGE_NOT_FOUND"},404);
}
async function getBuildingIssues(request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const rows=await env.DB.prepare("SELECT id,title,category,priority,location,description,status,manager_note,created_at,updated_at,resolved_at FROM building_issues WHERE building_id=? AND reporter_id=? ORDER BY created_at DESC").bind(user.buildingId,user.id).all();
 return json({issues:rows.results||[]});
}
async function createBuildingIssue(data,request,env){
 const user=await getBuildingUserSession(request,env);if(!user)return json({error:"UNAUTHORIZED"},401);
 const category=String(data.category||"").trim(),description=String(data.description||"").trim(),location=String(data.location||"").trim(),priority=String(data.priority||"normal");
 if(category.length<2||category.length>100||description.length<3||description.length>5000||location.length>160||!["normal","important","urgent"].includes(priority))return json({error:"INVALID_ISSUE_DATA"},400);
 const id=crypto.randomUUID(),title=category+"؛ "+description.slice(0,110);
 await env.DB.prepare("INSERT INTO building_issues (id,building_id,reporter_id,title,category,priority,location,description,status) VALUES (?,?,?,?,?,?,?,?, 'new')").bind(id,user.buildingId,user.id,title,category,priority,location||null,description).run();
 return json({ok:true,id},201);
}
async function getManagedBuildingIssues(request,env){
 const access=await requireBuildingPermission(request,env,"manage_building_issues");if(access.error)return access.error;
 const rows=await env.DB.prepare("SELECT i.id,i.title,i.category,i.priority,i.location,i.description,i.status,i.manager_note,i.created_at,i.updated_at,u.full_name AS reporter_name,u.phone AS reporter_phone FROM building_issues i JOIN building_users u ON u.id=i.reporter_id WHERE i.building_id=? ORDER BY CASE i.status WHEN 'new' THEN 0 WHEN 'reviewing' THEN 1 ELSE 2 END,i.created_at DESC").bind(access.user.buildingId).all();
 return json({issues:rows.results||[]});
}
async function updateManagedBuildingIssue(id,data,request,env){
 const access=await requireBuildingPermission(request,env,"manage_building_issues");if(access.error)return access.error;
 const status=String(data.status||""),note=String(data.managerNote||"").trim();
 if(!["new","reviewing","resolved"].includes(status)||note.length>2000)return json({error:"INVALID_ISSUE_UPDATE"},400);
 const result=await env.DB.prepare("UPDATE building_issues SET status=?,manager_note=?,resolved_at=CASE WHEN ?='resolved' THEN CURRENT_TIMESTAMP ELSE NULL END,updated_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=?").bind(status,note||null,status,id,access.user.buildingId).run();
 return result.meta?.changes?json({ok:true}):json({error:"ISSUE_NOT_FOUND"},404);
}
async function getUserSuggestions(request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 const rows=await env.DB.prepare("SELECT s.id,s.type,s.title,s.body,s.visibility,s.status,s.closure_reason,s.closed_at,s.created_at,u.full_name AS author_name,(SELECT COUNT(*) FROM user_suggestion_comments c WHERE c.topic_id=s.id) AS comment_count FROM user_suggestions s JOIN building_users u ON u.id=s.author_id WHERE s.building_id=? AND (s.visibility='public' OR s.author_id=? OR EXISTS (SELECT 1 FROM user_suggestion_comments pc WHERE pc.topic_id=s.id AND pc.author_id=?)) ORDER BY s.created_at DESC").bind(user.buildingId,user.id,user.id).all();
 return json({topics:rows.results||[]});
}
async function createUserSuggestion(data,request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 const type=String(data.type||"").trim(),title=String(data.title||"").trim(),body=String(data.body||"").trim(),visibility=data.visibility==="private"?"private":"public";
 if(!["suggestion","criticism","issue"].includes(type)||title.length<2||title.length>160||body.length<3||body.length>5000)return json({error:"INVALID_SUGGESTION_DATA"},400);
 const id=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO user_suggestions (id,building_id,author_id,type,title,body,visibility) VALUES (?,?,?,?,?,?,?)").bind(id,user.buildingId,user.id,type,title,body,visibility).run();
 return json({ok:true,id},201);
}
async function getUserSuggestionDetail(id,request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 const topic=await env.DB.prepare("SELECT s.id,s.building_id,s.author_id,s.type,s.title,s.body,s.visibility,s.status,s.closure_reason,s.closed_at,s.created_at,s.closed_by,u.full_name AS author_name,cu.full_name AS closed_by_name FROM user_suggestions s JOIN building_users u ON u.id=s.author_id LEFT JOIN building_users cu ON cu.id=s.closed_by WHERE s.id=? AND s.building_id=?").bind(id,user.buildingId).first();
 if(!topic)return json({error:"SUGGESTION_NOT_FOUND"},404);
 const canManage=await hasUserSuggestionManagement(user,env);
 const participant=topic.author_id===user.id||!!(await env.DB.prepare("SELECT 1 AS ok FROM user_suggestion_comments WHERE topic_id=? AND author_id=? LIMIT 1").bind(id,user.id).first());
 if(topic.visibility==="private"&&!participant&&!canManage)return json({error:"FORBIDDEN"},403);
 const rows=await env.DB.prepare("SELECT c.id,c.body,c.created_at,c.author_id,u.full_name AS author_name FROM user_suggestion_comments c JOIN building_users u ON u.id=c.author_id WHERE c.topic_id=? AND c.building_id=? ORDER BY c.created_at,c.id").bind(id,user.buildingId).all();
 return json({topic,comments:rows.results||[],canManage});
}
async function addUserSuggestionComment(id,data,request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 const topic=await env.DB.prepare("SELECT id,author_id,visibility,status FROM user_suggestions WHERE id=? AND building_id=?").bind(id,user.buildingId).first();
 if(!topic)return json({error:"SUGGESTION_NOT_FOUND"},404);
 const participant=topic.author_id===user.id||!!(await env.DB.prepare("SELECT 1 AS ok FROM user_suggestion_comments WHERE topic_id=? AND author_id=? LIMIT 1").bind(id,user.id).first());
 if(topic.visibility==="private"&&!participant&&!await hasUserSuggestionManagement(user,env))return json({error:"FORBIDDEN"},403);
 if(topic.status==="closed")return json({error:"SUGGESTION_CLOSED"},409);
 const body=String(data.body||"").trim();
 if(body.length<1||body.length>3000)return json({error:"INVALID_SUGGESTION_COMMENT"},400);
 const commentId=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO user_suggestion_comments (id,topic_id,building_id,author_id,body) VALUES (?,?,?,?,?)").bind(commentId,id,user.buildingId,user.id,body).run();
 await notifyUserSuggestionParticipants(id,user.buildingId,user.id,"comment",commentId,env);
 return json({ok:true,id:commentId},201);
}
async function getManagedUserSuggestions(request,env){
 const access=await requireBuildingPermission(request,env,"manage_user_suggestions");
 if(access.error)return access.error;
 const rows=await env.DB.prepare("SELECT s.id,s.type,s.title,s.body,s.visibility,s.status,s.closure_reason,s.closed_at,s.created_at,u.full_name AS author_name,(SELECT COUNT(*) FROM user_suggestion_comments c WHERE c.topic_id=s.id) AS comment_count FROM user_suggestions s JOIN building_users u ON u.id=s.author_id WHERE s.building_id=? ORDER BY CASE s.status WHEN 'open' THEN 0 ELSE 1 END,s.created_at DESC").bind(access.user.buildingId).all();
 return json({topics:rows.results||[]});
}
async function closeUserSuggestion(id,data,request,env){
 const access=await requireBuildingPermission(request,env,"manage_user_suggestions");
 if(access.error)return access.error;
 const reason=String(data.reason||"").trim();
 if(reason.length<2||reason.length>1000)return json({error:"INVALID_CLOSURE_REASON"},400);
 const result=await env.DB.prepare("UPDATE user_suggestions SET status='closed',closure_reason=?,closed_by=?,closed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=? AND status='open'").bind(reason,access.user.id,id,access.user.buildingId).run();
 if(!result.meta?.changes){
  const existing=await env.DB.prepare("SELECT status FROM user_suggestions WHERE id=? AND building_id=?").bind(id,access.user.buildingId).first();
  return existing?json({error:"SUGGESTION_ALREADY_CLOSED"},409):json({error:"SUGGESTION_NOT_FOUND"},404);
 }
 await notifyUserSuggestionParticipants(id,access.user.buildingId,access.user.id,"closed",null,env);
 return json({ok:true,status:"closed"});
}
async function notifyUserSuggestionParticipants(topicId,buildingId,actorId,eventType,commentId,env){
 const rows=await env.DB.prepare("SELECT author_id AS user_id FROM user_suggestions WHERE id=? UNION SELECT DISTINCT author_id AS user_id FROM user_suggestion_comments WHERE topic_id=?").bind(topicId,topicId).all();
 const recipients=(rows.results||[]).map(r=>r.user_id).filter(id=>id&&id!==actorId);
 if(!recipients.length)return;
 await env.DB.batch(recipients.map(recipientId=>env.DB.prepare("INSERT INTO user_suggestion_notifications (id,building_id,recipient_id,topic_id,comment_id,event_type) VALUES (?,?,?,?,?,?)").bind(crypto.randomUUID(),buildingId,recipientId,topicId,commentId,eventType)));
}
async function getUserSuggestionNotifications(request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 const rows=await env.DB.prepare("SELECT n.id,n.topic_id,n.event_type,n.created_at,n.read_at,s.title,s.visibility,CASE WHEN n.event_type='closed' THEN s.closure_reason ELSE c.body END AS preview,CASE WHEN n.event_type='closed' THEN closed_user.full_name ELSE comment_user.full_name END AS actor_name FROM user_suggestion_notifications n JOIN user_suggestions s ON s.id=n.topic_id LEFT JOIN user_suggestion_comments c ON c.id=n.comment_id LEFT JOIN building_users comment_user ON comment_user.id=c.author_id LEFT JOIN building_users closed_user ON closed_user.id=s.closed_by WHERE n.recipient_id=? AND n.building_id=? ORDER BY n.created_at DESC LIMIT 50").bind(user.id,user.buildingId).all();
 return json({notifications:rows.results||[]});
}
async function markUserSuggestionNotificationRead(id,request,env){
 const user=await getBuildingUserSession(request,env);
 if(!user)return json({error:"UNAUTHORIZED"},401);
 const result=await env.DB.prepare("UPDATE user_suggestion_notifications SET read_at=COALESCE(read_at,CURRENT_TIMESTAMP) WHERE id=? AND recipient_id=? AND building_id=?").bind(id,user.id,user.buildingId).run();
 return result.meta?.changes?json({ok:true}):json({error:"NOTIFICATION_NOT_FOUND"},404);
}

async function getExpenseCategories(manager,env){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const rows=await env.DB.prepare("SELECT id,building_id,parent_id,name,sort_order,created_at,updated_at FROM expense_categories WHERE building_id=? ORDER BY sort_order,name").bind(b.id).all();
 return json({categories:rows.results||[]});
}
async function saveExpenseCategory(data,manager,env,id=null){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const name=String(data.name||"").trim();
 const parentId=data.parentId?String(data.parentId):null;
 if(!name||name.length>80)return json({error:"INVALID_CATEGORY_NAME"},400);
 if(parentId){
  const parent=await env.DB.prepare("SELECT id FROM expense_categories WHERE id=? AND building_id=? AND parent_id IS NULL").bind(parentId,b.id).first();
  if(!parent)return json({error:"INVALID_CATEGORY_PARENT"},400);
 }
 if(id){
  const current=await env.DB.prepare("SELECT id,parent_id FROM expense_categories WHERE id=? AND building_id=?").bind(id,b.id).first();
  if(!current)return json({error:"CATEGORY_NOT_FOUND"},404);
  if(current.parent_id!==null&&parentId!==current.parent_id)return json({error:"CATEGORY_PARENT_IMMUTABLE"},400);
  if(current.parent_id===null&&parentId!==null)return json({error:"CATEGORY_PARENT_IMMUTABLE"},400);
  await env.DB.prepare("UPDATE expense_categories SET name=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=?").bind(name,id,b.id).run();
  return json({ok:true,id});
 }
 const sibling=parentId
  ? await env.DB.prepare("SELECT COALESCE(MAX(sort_order),0)+1 AS next_order FROM expense_categories WHERE building_id=? AND parent_id=?").bind(b.id,parentId).first()
  : await env.DB.prepare("SELECT COALESCE(MAX(sort_order),0)+1 AS next_order FROM expense_categories WHERE building_id=? AND parent_id IS NULL").bind(b.id).first();
 const newId=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO expense_categories (id,building_id,parent_id,name,sort_order) VALUES (?,?,?,?,?)").bind(newId,b.id,parentId,name,Number(sibling?.next_order)||1).run();
 return json({ok:true,id:newId},201);
}
async function deleteExpenseCategory(id,manager,env){
 const b=await managerBuilding(manager,env);if(!b)return json({error:"BUILDING_NOT_FOUND"},404);
 const current=await env.DB.prepare("SELECT id,parent_id FROM expense_categories WHERE id=? AND building_id=?").bind(id,b.id).first();
 if(!current)return json({error:"CATEGORY_NOT_FOUND"},404);
 if(current.parent_id===null){
  await env.DB.batch([
   env.DB.prepare("DELETE FROM expense_categories WHERE building_id=? AND parent_id=?").bind(b.id,id),
   env.DB.prepare("DELETE FROM expense_categories WHERE id=? AND building_id=?").bind(id,b.id)
  ]);
 }else{
  await env.DB.prepare("DELETE FROM expense_categories WHERE id=? AND building_id=?").bind(id,b.id).run();
 }
 return json({ok:true});
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { headers: cors });
    let response;
    try {
      const sessionPayload = await readSignedPayload(request, env);
      const isUserAcceptanceRoute = url.pathname === "/auth/user-me" || url.pathname === "/auth/user-logout" || url.pathname === "/user/rules/acceptance" || url.pathname === "/health";
      if (sessionPayload?.typ === "building_user" && !isUserAcceptanceRoute) {
        const gatedUser = await getBuildingUserSession(request, env);
        if (gatedUser && await hasRequiredRuleAcceptance(gatedUser, env)) {
          response = json({ error:"RULE_ACCEPTANCE_REQUIRED" },403);
        }
      }
      if (response) {
        // A pending mandatory rules acceptance blocks all authenticated user API routes.
      } else if (url.pathname === "/health" && request.method === "GET") {
        response = json({ ok: true, service: "building-app-api", database: !!env.DB, emailBinding: !!env.EMAIL, emailSenderConfigured: !!env.MAIL_FROM, tokenSecretConfigured: !!env.JWT_SECRET });
      } else if (url.pathname === "/auth/user-register" && request.method === "POST") {
        response = await createPendingBuildingUserRegistration(await bodyJson(request),env);
      } else if (url.pathname === "/pending-building-user-registrations" && request.method === "GET") {
        const manager=await getManager(request,env);
        response=manager?await getPendingBuildingUserRegistrations(manager,env):json({error:"UNAUTHORIZED"},401);
      } else if (/^\/pending-building-user-registrations\/[^/]+\/review$/.test(url.pathname) && request.method === "POST") {
        const manager=await getManager(request,env);
        response=manager?await reviewPendingBuildingUserRegistration(decodeURIComponent(url.pathname.split("/")[2]),await bodyJson(request),manager,env):json({error:"UNAUTHORIZED"},401);
      } else if (url.pathname === "/auth/register" && request.method === "POST") {
        response = await registerManager(await bodyJson(request), env);
      } else if (url.pathname === "/auth/register/request-otp" && request.method === "POST") {
        response = await requestSignupOtp(await bodyJson(request), env);
      } else if (url.pathname === "/auth/register/verify-otp" && request.method === "POST") {
        response = await verifySignup(await bodyJson(request), env);
      } else if (url.pathname === "/auth/login" && request.method === "POST") {
        response = await login(await bodyJson(request), env);
      } else if (url.pathname === "/auth/user-login" && request.method === "POST") {
        response = await loginBuildingUser(await bodyJson(request), env);
      } else if (url.pathname === "/user/rules/acceptance" && request.method === "GET") {
        response = await getUserRuleAcceptance(request, env);
      } else if (url.pathname === "/user/rules/acceptance" && request.method === "POST") {
        response = await saveUserRuleAcceptance(await bodyJson(request), request, env);
      } else if (url.pathname === "/building/rule-acceptances" && request.method === "GET") {
        const manager = await getManager(request, env);
        response = manager ? await getBuildingRuleAcceptances(manager, env) : json({ error:"UNAUTHORIZED" },401);
      } else if (url.pathname === "/auth/user-logout" && request.method === "POST") {
        response = await logoutBuildingUser(request,env);
      } else if (url.pathname === "/auth/user-me" && request.method === "GET") {
        const user = await getBuildingUserProfile(request, env);
        response = user ? json({ user }) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/auth/user-manager-access" && request.method === "GET") {
        response = await getBuildingUserManagerAccess(request, env);
      } else if (url.pathname === "/auth/me" && request.method === "GET") {
        const manager = await getManager(request, env);
        response = manager ? json({ manager }) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/official-documents" && request.method === "GET") {
        const manager = await getManager(request, env);
        response = manager ? await getOfficialDocuments(request, manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/official-documents" && request.method === "POST") {
        const manager = await getManager(request, env);
        response = manager ? await registerOfficialDocument(await bodyJson(request), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/building" && request.method === "GET") {
        const manager = await getManager(request, env);
        if (manager) response = await getBuilding(manager, env);
        else {
          const user = await getBuildingUserSession(request, env);
          response = user ? await getBuildingForUser(user, env) : json({ error: "UNAUTHORIZED" }, 401);
        }
      } else if (url.pathname === "/building" && request.method === "POST") {
        const manager = await getManager(request, env);
        response = manager ? await saveBuilding(await bodyJson(request), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/building" && request.method === "PUT") {
        console.log("nika building PUT received", {
          contentLength: request.headers.get("content-length"),
          contentType: request.headers.get("content-type"),
          authorizationPresent: !!request.headers.get("authorization")
        });
        const manager = await getManager(request, env);
        if (!manager) {
          response = json({ error: "UNAUTHORIZED" }, 401);
        } else {
          const data = await bodyJson(request);
          console.log("nika building PUT parsed", {
            logoPresent: !!data.logoBase64,
            logoBase64Length: typeof data.logoBase64 === "string" ? data.logoBase64.length : 0,
            logoMime: data.logoMime || null
          });
          response = await updateBuilding(data, manager, env);
          console.log("nika building PUT completed", { status: response.status });
        }
      } else if (url.pathname === "/units" && request.method === "GET") {
        const manager = await getManager(request, env);
        response = manager ? await getUnits(manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/units" && request.method === "POST") {
        const manager = await getManager(request, env);
        response = manager ? await saveUnits(await bodyJson(request), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname.startsWith("/units/") && request.method === "PUT") {
        const manager = await getManager(request, env);
        response = manager ? await saveUnits(await bodyJson(request), manager, env, decodeURIComponent(url.pathname.slice(7))) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname.startsWith("/units/") && request.method === "DELETE") {
        const manager = await getManager(request, env);
        response = manager ? await deleteUnit(decodeURIComponent(url.pathname.slice(7)), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/manager-roles" && request.method === "GET") {
        const manager = await getManager(request, env);
        response = manager ? await getManagerRoles(manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/manager-roles" && request.method === "POST") {
        const manager = await getManager(request, env);
        response = manager ? await saveManagerRole(await bodyJson(request), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (/^\/manager-roles\/[^/]+\/permissions$/.test(url.pathname) && request.method === "PUT") {
        const manager = await getManager(request, env);
        const roleId = decodeURIComponent(url.pathname.split("/")[2]);
        response = manager ? await saveManagerRolePermissions(await bodyJson(request), roleId, manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname.startsWith("/manager-roles/") && request.method === "PUT") {
        const manager = await getManager(request, env);
        response = manager ? await saveManagerRole(await bodyJson(request), manager, env, decodeURIComponent(url.pathname.slice(14))) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname.startsWith("/manager-roles/") && request.method === "DELETE") {
        const manager = await getManager(request, env);
        response = manager ? await deleteManagerRole(decodeURIComponent(url.pathname.slice(14)), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/emergency-contacts" && request.method === "GET") {
        const user = await getBuildingUserSession(request, env);
        response = user ? await getEmergencyContactsForUser(user, env) : json({ error:"UNAUTHORIZED" },401);
      } else if (url.pathname === "/emergency-contacts" && request.method === "POST") {
        response = await saveEmergencyContact(await bodyJson(request),request,env);
      } else if (/^\/emergency-contacts\/[^/]+$/.test(url.pathname) && request.method === "PUT") {
        response = await saveEmergencyContact(await bodyJson(request),request,env,decodeURIComponent(url.pathname.split("/")[2]));
      } else if (/^\/emergency-contacts\/[^/]+$/.test(url.pathname) && request.method === "DELETE") {
        response = await deleteEmergencyContact(decodeURIComponent(url.pathname.split("/")[2]),request,env);
      } else if (url.pathname === "/lost-found" && request.method === "GET") {
        response = await getLostFoundItems(request,env);
      } else if (url.pathname === "/lost-found" && request.method === "POST") {
        response = await createLostFoundItem(await bodyJson(request),request,env);
      } else if (/^\/lost-found\/[^/]+\/link$/.test(url.pathname) && request.method === "POST") {
        response = await linkLostFoundItems(decodeURIComponent(url.pathname.split("/")[2]),await bodyJson(request),request,env);
      } else if (/^\/lost-found\/[^/]+\/deliver$/.test(url.pathname) && request.method === "POST") {
        response = await completeLostFoundDelivery(decodeURIComponent(url.pathname.split("/")[2]),await bodyJson(request),request,env);
      } else if (/^\/manager\/lost-found\/[^/]+\/deliver$/.test(url.pathname) && request.method === "POST") {
        response = await confirmManagedLostFoundDelivery(decodeURIComponent(url.pathname.split("/")[3]),request,env);
      } else if (url.pathname === "/public-posts" && request.method === "GET") {
        response = await getPublicPosts(request,env);
      } else if (url.pathname === "/public-posts" && request.method === "POST") {
        response = await createPublicPost(await bodyJson(request),request,env);
      } else if (/^\/public-posts\/[^/]+$/.test(url.pathname) && request.method === "GET") {
        response = await getPublicPostDetail(decodeURIComponent(url.pathname.split("/")[2]),request,env);
      } else if (/^\/public-posts\/[^/]+\/reactions$/.test(url.pathname) && request.method === "POST") {
        response = await reactToPublicPost(decodeURIComponent(url.pathname.split("/")[2]),await bodyJson(request),request,env);
      } else if (/^\/public-posts\/[^/]+\/comments$/.test(url.pathname) && request.method === "POST") {
        response = await addPublicPostComment(decodeURIComponent(url.pathname.split("/")[2]),await bodyJson(request),request,env);
      } else if (/^\/public-post-comments\/[^/]+$/.test(url.pathname) && request.method === "PUT") {
        response = await editPublicPostComment(decodeURIComponent(url.pathname.split("/")[2]),await bodyJson(request),request,env);
      } else if (/^\/public-post-comments\/[^/]+$/.test(url.pathname) && request.method === "DELETE") {
        response = await deletePublicPostComment(decodeURIComponent(url.pathname.split("/")[2]),await bodyJson(request),request,env);
      } else if (url.pathname === "/building-issues" && request.method === "GET") {
        response = await getBuildingIssues(request,env);
      } else if (url.pathname === "/building-issues" && request.method === "POST") {
        response = await createBuildingIssue(await bodyJson(request),request,env);
      } else if (url.pathname === "/manager/building-issues" && request.method === "GET") {
        response = await getManagedBuildingIssues(request,env);
      } else if (/^\/manager\/building-issues\/[^/]+$/.test(url.pathname) && request.method === "PUT") {
        response = await updateManagedBuildingIssue(decodeURIComponent(url.pathname.split("/")[3]),await bodyJson(request),request,env);
      } else if (url.pathname === "/manager/overview" && request.method === "GET") {
        response = await getManagementOverview(request,env);
      } else if (url.pathname === "/user/official-documents" && request.method === "GET") {
        response = await getUserOfficialDocuments(request,env);
      } else if (url.pathname === "/user/official-documents" && request.method === "POST") {
        response = await registerUserOfficialDocument(await bodyJson(request),request,env);
      } else if (url.pathname === "/building/financial-reports" && request.method === "GET") {
        response = await getBuildingFinancialReports(request,env);
      } else if (url.pathname === "/building/finance-summary" && request.method === "GET") {
        response = await getBuildingFinanceSummary(request,env);
      } else if (url.pathname === "/building/rules" && request.method === "POST") {
        response = await createBuildingRule(await bodyJson(request),request,env);
      } else if (url.pathname === "/building/rules" && request.method === "GET") {
        response = await getBuildingRulesForUser(request,env);
      } else if (url.pathname === "/building-events" && request.method === "GET") {
        response = await getBuildingEvents(request,env);
      } else if (/^\/building-events\/[^/]+$/.test(url.pathname) && request.method === "DELETE") {
        response = await deleteBuildingEvent(decodeURIComponent(url.pathname.split("/")[2]),request,env);
      } else if (url.pathname === "/building-events" && request.method === "POST") {
        response = await createBuildingEvent(await bodyJson(request),request,env);
      } else if (url.pathname === "/polls" && request.method === "GET") {
        response = await getBuildingPolls(request,env);
      } else if (url.pathname === "/polls" && request.method === "POST") {
        response = await createBuildingPoll(await bodyJson(request),request,env);
      } else if (/^\/polls\/[^/]+\/vote$/.test(url.pathname) && request.method === "POST") {
        response = await voteBuildingPoll(decodeURIComponent(url.pathname.split("/")[2]),await bodyJson(request),request,env);
      } else if (/^\/polls\/[^/]+\/close$/.test(url.pathname) && request.method === "POST") {
        response = await closeBuildingPoll(decodeURIComponent(url.pathname.split("/")[2]),request,env);
      } else if (url.pathname === "/user/profile-requests" && request.method === "GET") {
        response = await getUserProfileRequests(request,env);
      } else if (url.pathname === "/user/profile-requests" && request.method === "POST") {
        response = await createUserProfileRequest(await bodyJson(request),request,env);
      } else if (url.pathname === "/manager/profile-requests" && request.method === "GET") {
        response = await getManagedProfileRequests(request,env);
      } else if (/^\/manager\/profile-requests\/[^/]+$/.test(url.pathname) && request.method === "PUT") {
        response = await reviewUserProfileRequest(decodeURIComponent(url.pathname.split("/")[3]),await bodyJson(request),request,env);
      } else if (url.pathname === "/user/preferences" && request.method === "GET") {
        response = await getUserPreferences(request,env);
      } else if (url.pathname === "/user/preferences" && request.method === "PUT") {
        response = await saveUserPreferences(await bodyJson(request),request,env);
      } else if (url.pathname === "/private-message-recipients" && request.method === "GET") {
        response = await getPrivateMessageRecipients(request,env);
      } else if (url.pathname === "/private-messages" && request.method === "GET") {
        response = await getPrivateMessages(request,env);
      } else if (url.pathname === "/private-messages" && request.method === "POST") {
        response = await sendPrivateMessage(await bodyJson(request),request,env);
      } else if (/^\/private-messages\/[^/]+\/response$/.test(url.pathname) && request.method === "POST") {
        response = await respondToPrivateMessage(decodeURIComponent(url.pathname.split("/")[2]),await bodyJson(request),request,env);
      } else if (/^\/private-messages\/[^/]+\/read$/.test(url.pathname) && request.method === "POST") {
        response = await markPrivateMessageRead(decodeURIComponent(url.pathname.split("/")[2]),request,env);
      } else if (url.pathname === "/user-suggestions" && request.method === "GET") {
        response = await getUserSuggestions(request,env);
      } else if (url.pathname === "/user-suggestions" && request.method === "POST") {
        response = await createUserSuggestion(await bodyJson(request),request,env);
      } else if (/^\/user-suggestions\/[^/]+$/.test(url.pathname) && request.method === "GET") {
        response = await getUserSuggestionDetail(decodeURIComponent(url.pathname.split("/")[2]),request,env);
      } else if (/^\/user-suggestions\/[^/]+\/comments$/.test(url.pathname) && request.method === "POST") {
        response = await addUserSuggestionComment(decodeURIComponent(url.pathname.split("/")[2]),await bodyJson(request),request,env);
      } else if (url.pathname === "/user-suggestion-notifications" && request.method === "GET") {
        response = await getUserSuggestionNotifications(request,env);
      } else if (/^\/user-suggestion-notifications\/[^/]+\/read$/.test(url.pathname) && request.method === "POST") {
        response = await markUserSuggestionNotificationRead(decodeURIComponent(url.pathname.split("/")[2]),request,env);
      } else if (url.pathname === "/manager/building-users" && request.method === "GET") {
        const context=await getDelegatedManagerContext(request,env,["edit_users","manage_user_roles"]);
        if(context.error)response=context.error;
        else if(context.permissions.has("edit_users"))response=await getUsers(context.manager,env);
        else {const rows=await env.DB.prepare("SELECT id,full_name,phone,is_board_member FROM building_users WHERE building_id=? ORDER BY full_name").bind(context.user.buildingId).all();response=json({users:(rows.results||[]).map(u=>({...u,relations:[]}))});}
      } else if (url.pathname === "/manager/building-users" && request.method === "POST") {
        const context=await getDelegatedManagerContext(request,env,["create_user"]);
        response=context.error||await saveUser(await bodyJson(request),context.manager,env);
      } else if (/^\/manager\/building-users\/[^/]+$/.test(url.pathname) && request.method === "PUT") {
        const context=await getDelegatedManagerContext(request,env,["edit_users"]);
        response=context.error||await saveUser(await bodyJson(request),context.manager,env,decodeURIComponent(url.pathname.split("/")[3]));
      } else if (url.pathname === "/manager/building-units" && request.method === "GET") {
        const context=await getDelegatedManagerContext(request,env,["create_user","edit_users","manage_user_roles"]);
        response=context.error||await getUnits(context.manager,env);
      } else if (url.pathname === "/manager/roles" && request.method === "GET") {
        const context=await getDelegatedManagerContext(request,env,["manage_user_roles"]);
        response=context.error||await getManagerRoles(context.manager,env);
      } else if (url.pathname === "/manager/roles" && request.method === "POST") {
        const context=await getDelegatedManagerContext(request,env,["manage_user_roles"]);
        response=await saveDelegatedManagerRole(await bodyJson(request),request,env);
      } else if (/^\/manager\/roles\/[^/]+\/permissions$/.test(url.pathname) && request.method === "PUT") {
        const context=await getDelegatedManagerContext(request,env,["manage_user_roles"]);
        response=await saveDelegatedManagerRolePermissions(await bodyJson(request),decodeURIComponent(url.pathname.split("/")[3]),request,env);
      } else if (/^\/manager\/roles\/[^/]+$/.test(url.pathname) && request.method === "PUT") {
        const context=await getDelegatedManagerContext(request,env,["manage_user_roles"]);
        response=await saveDelegatedManagerRole(await bodyJson(request),request,env,decodeURIComponent(url.pathname.split("/")[3]));
      } else if (/^\/manager\/roles\/[^/]+$/.test(url.pathname) && request.method === "DELETE") {
        const context=await getDelegatedManagerContext(request,env,["manage_user_roles"]);
        response=context.error||await deleteManagerRole(decodeURIComponent(url.pathname.split("/")[3]),context.manager,env);
      } else if (url.pathname === "/manager/permissions" && request.method === "GET") {
        response=await getDelegatedPermissions(request,env);
      } else if (url.pathname === "/manager/user-suggestions" && request.method === "GET") {
        response = await getManagedUserSuggestions(request,env);
      } else if (/^\/manager\/user-suggestions\/[^/]+\/close$/.test(url.pathname) && request.method === "POST") {
        response = await closeUserSuggestion(decodeURIComponent(url.pathname.split("/")[3]),await bodyJson(request),request,env);
      } else if (url.pathname === "/building-emergency-contacts" && request.method === "GET") {
        const manager=await getManager(request,env);
        response=manager?await getManagerEmergencyContacts(manager,env):json({error:"UNAUTHORIZED"},401);
      } else if (url.pathname === "/building-emergency-contacts" && request.method === "POST") {
        const manager=await getManager(request,env);
        response=manager?await saveManagerEmergencyContact(await bodyJson(request),manager,env):json({error:"UNAUTHORIZED"},401);
      } else if (/^\/building-emergency-contacts\/[^/]+$/.test(url.pathname) && request.method === "PUT") {
        const manager=await getManager(request,env);
        response=manager?await saveManagerEmergencyContact(await bodyJson(request),manager,env,decodeURIComponent(url.pathname.split("/")[2])):json({error:"UNAUTHORIZED"},401);
      } else if (/^\/building-emergency-contacts\/[^/]+$/.test(url.pathname) && request.method === "DELETE") {
        const manager=await getManager(request,env);
        response=manager?await deleteManagerEmergencyContact(decodeURIComponent(url.pathname.split("/")[2]),manager,env):json({error:"UNAUTHORIZED"},401);
      } else if (url.pathname === "/building-expenses" && request.method === "GET") {
        const manager=await getManager(request,env);
        response=manager?await getBuildingExpenses(manager,env):json({error:"UNAUTHORIZED"},401);
      } else if (url.pathname === "/building-expenses" && request.method === "POST") {
        const manager=await getManager(request,env);
        response=manager?await createBuildingExpense(await bodyJson(request),manager,env):json({error:"UNAUTHORIZED"},401);
      } else if (url.pathname === "/expense-categories" && request.method === "GET") {
        const manager = await getManager(request, env);
        response = manager ? await getExpenseCategories(manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/expense-categories" && request.method === "POST") {
        const manager = await getManager(request, env);
        response = manager ? await saveExpenseCategory(await bodyJson(request), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname.startsWith("/expense-categories/") && request.method === "PUT") {
        const manager = await getManager(request, env);
        response = manager ? await saveExpenseCategory(await bodyJson(request), manager, env, decodeURIComponent(url.pathname.slice(20))) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname.startsWith("/expense-categories/") && request.method === "DELETE") {
        const manager = await getManager(request, env);
        response = manager ? await deleteExpenseCategory(decodeURIComponent(url.pathname.slice(19)), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/finance-settings" && request.method === "GET") {
        const manager = await getManager(request, env);
        response = manager ? await getFinanceSettings(manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/finance-settings" && request.method === "POST") {
        const manager = await getManager(request, env);
        response = manager ? await saveFinanceSettings(await bodyJson(request), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/user/charges" && request.method === "GET") {
        response = await getUserCharges(request, env);
      } else if (url.pathname === "/user/charge-payments" && request.method === "POST") {
        response = await submitChargePayment(await bodyJson(request), request, env);
      } else if (url.pathname === "/user/charge-credit-refunds" && request.method === "POST") {
        response = await createChargeCreditRefundRequest(await bodyJson(request),request,env);
      } else if (url.pathname === "/charge-credit-refunds" && request.method === "GET") {
        const manager=await getManager(request,env);
        response=manager?await getChargeCreditRefundRequests(manager,env):json({error:"UNAUTHORIZED"},401);
      } else if (/^\/charge-credit-refunds\/[^/]+$/.test(url.pathname) && request.method === "PUT") {
        const manager=await getManager(request,env);
        response=manager?await reviewChargeCreditRefundRequest(decodeURIComponent(url.pathname.split("/")[2]),await bodyJson(request),manager,env):json({error:"UNAUTHORIZED"},401);
      } else if (url.pathname === "/charge-payments" && request.method === "GET") {
        const manager = await getManager(request, env);
        response = manager ? await getChargePayments(manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname.startsWith("/charge-payments/") && request.method === "PUT") {
        const manager = await getManager(request, env);
        response = manager ? await reviewChargePayment(decodeURIComponent(url.pathname.slice(17)), await bodyJson(request), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/users" && request.method === "GET") {
        const manager = await getManager(request, env);
        response = manager ? await getUsers(manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/users" && request.method === "POST") {
        const manager = await getManager(request, env);
        response = manager ? await saveUser(await bodyJson(request), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname.startsWith("/users/") && request.method === "PUT") {
        const manager = await getManager(request, env);
        response = manager ? await saveUser(await bodyJson(request), manager, env, decodeURIComponent(url.pathname.slice(7))) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname.startsWith("/users/") && request.method === "DELETE") {
        const manager = await getManager(request, env);
        response = manager ? await deleteUser(decodeURIComponent(url.pathname.slice(7)), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else {
        response = json({ error: "NOT_FOUND" }, 404);
      }
    } catch (error) {
      console.error("building-app-api request failed", { path: url.pathname, method: request.method, name: error?.name, message: error?.message });
      response = json({ error: "INTERNAL_ERROR" }, 500);
    }
    const headers = new Headers(response.headers);
    for (const [key, value] of Object.entries(cors)) headers.set(key, value);
    return new Response(response.body, { status: response.status, headers });
  }
};