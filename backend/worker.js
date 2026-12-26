const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store, no-cache, must-revalidate" } });
const cors = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS", "Access-Control-Allow-Headers": "Content-Type,Authorization", "Access-Control-Max-Age": "86400" };
const enc = new TextEncoder();
const b64 = (bytes) => btoa(String.fromCharCode(...bytes));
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
  return {
    id: payload.sub,
    fullName: payload.full_name || "",
    phone: payload.phone || "",
    buildingId: payload.building_id,
    buildingName: payload.building_name,
    relations: Array.isArray(payload.relations) ? payload.relations : []
  };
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
  if (!validPhone(phone) || !password || password.length > 128) return json({ error: "INVALID_CREDENTIALS" }, 401);
  const manager = await env.DB.prepare("SELECT id,full_name,phone,email,email_verified,password_hash,created_at FROM managers WHERE phone = ? LIMIT 1").bind(phone).first();
  if (!manager || !(await passwordVerify(password, manager.password_hash))) return json({ error: "INVALID_CREDENTIALS" }, 401);
  delete manager.password_hash;
  return json({ ok: true, token: await createToken(manager, env), manager });
}
async function loginBuildingUser(data, env) {
  const phone = normalizeDigits(String(data.phone || "").trim());
  const password = String(data.password || "");
  if (!validPhone(phone) || !password || password.length > 128 || !env.JWT_SECRET) return json({ error: "INVALID_CREDENTIALS" }, 401);
  const rows = await env.DB.prepare("SELECT u.id,u.full_name,u.phone,u.password_hash,b.id AS building_id,b.name AS building_name,(SELECT bu.unit_number FROM building_user_unit_relations r JOIN building_units bu ON bu.id=r.unit_id WHERE r.user_id=u.id AND r.building_id=u.building_id ORDER BY r.created_at,r.id LIMIT 1) AS default_unit_number FROM building_users u JOIN buildings b ON b.id=u.building_id WHERE u.phone=? ORDER BY u.created_at,u.id").bind(phone).all();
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
  const relationRows = await env.DB.prepare("SELECT r.relation_type,u.unit_number,u.floor_number FROM building_user_unit_relations r JOIN building_units u ON u.id=r.unit_id WHERE r.user_id=? AND r.building_id=? ORDER BY u.floor_number,u.unit_number,r.created_at").bind(user.id,user.building_id).all();
  const relations = (relationRows.results || []).map(r => ({
    unitNumber: r.unit_number,
    floorNumber: r.floor_number,
    relationType: r.relation_type
  }));
  const sessionUser = { ...user, relations };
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
  const floors = Number(data.residentialFloors);
  const parking = Number(data.parkingFloors ?? 0);
  const perFloor = data.unitsPerFloor;
  if (name.length < 2 || name.length > 160 || address.length < 5 || address.length > 1000 ||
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
  const statements = [env.DB.prepare("INSERT INTO buildings (id,manager_id,name,address,residential_floors,parking_floors,total_units,logo_mime,logo_data) VALUES (?,?,?,?,?,?,?,?,?)").bind(buildingId, manager.id, name, address, floors, parking, total, logoMime, logoBytes)];
  for (let i = 0; i < floors; i++) {
    statements.push(env.DB.prepare("INSERT INTO building_floors (id,building_id,floor_number,units_count) VALUES (?,?,?,?)").bind(crypto.randomUUID(), buildingId, i + 1, perFloor[i]));
    for (let unit = 1; unit <= perFloor[i]; unit++) {
      statements.push(env.DB.prepare("INSERT INTO building_units (id,building_id,floor_number,unit_number) VALUES (?,?,?,?)").bind(crypto.randomUUID(), buildingId, i + 1, unit));
    }
  }
  await env.DB.batch(statements);
  return json({ ok: true, building: { id: buildingId, name, address, residentialFloors: floors, parkingFloors: parking, unitsPerFloor: perFloor, totalUnits: total, hasLogo: !!logoBytes } }, 201);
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
  const rows = await env.DB.prepare("SELECT id,gender,full_name,birth_date,national_id,phone,emergency_phone,created_at FROM building_users WHERE building_id = ? ORDER BY created_at DESC").bind(building.id).all();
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
  const gender = clean(data.gender, 20), fullName = clean(data.fullName, 160), birthDate = clean(normalizeDigits(data.birthDate ?? ""), 20), nationalId = clean(normalizeDigits(data.nationalId ?? ""), 20), phone = clean(normalizeDigits(data.phone ?? ""), 20), emergencyPhone = clean(normalizeDigits(data.emergencyPhone ?? ""), 20);
  if ((gender && !["مرد","زن","نامشخص"].includes(gender)) || (phone && !/^\+?[0-9]{7,15}$/.test(phone)) || (emergencyPhone && !/^\+?[0-9]{7,15}$/.test(emergencyPhone)) || (nationalId && !/^[0-9]{5,20}$/.test(nationalId))) return json({ error: "INVALID_USER_DATA" }, 400);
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
      await env.DB.prepare("UPDATE building_users SET gender=?,full_name=?,birth_date=?,national_id=?,phone=?,emergency_phone=?,password_hash=? WHERE id=? AND building_id=?").bind(gender,fullName,birthDate,nationalId,phone,emergencyPhone,hashedPassword,editId,building.id).run();
    } else {
      await env.DB.prepare("UPDATE building_users SET gender=?,full_name=?,birth_date=?,national_id=?,phone=?,emergency_phone=? WHERE id=? AND building_id=?").bind(gender,fullName,birthDate,nationalId,phone,emergencyPhone,editId,building.id).run();
    }
  } else {
    const firstUnit = normalizedRelations.length ? await env.DB.prepare("SELECT unit_number FROM building_units WHERE id=? AND building_id=?").bind(normalizedRelations[0].unitId,building.id).first() : null;
    const initialPassword = firstUnit ? normalizeDigits(String(firstUnit.unit_number)) : String(data.password || "").trim();
    if (!initialPassword || (!firstUnit && initialPassword.length < 6) || initialPassword.length > 128) return json({error:"USER_PASSWORD_REQUIRED"},400);
    const hashedPassword = await passwordHash(initialPassword);
    await env.DB.prepare("INSERT INTO building_users (id,building_id,gender,full_name,birth_date,national_id,phone,emergency_phone,password_hash) VALUES (?,?,?,?,?,?,?,?,?)").bind(userId, building.id, gender, fullName, birthDate, nationalId, phone, emergencyPhone, hashedPassword).run();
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
  return json({ roles:(rows.results || []).map(r=>({ id:r.id,title:r.title,description:r.description,isActive:!!r.is_active,createdAt:r.created_at,updatedAt:r.updated_at,userId:r.user_id||null,userName:r.full_name||null,userPhone:r.phone||null,permissions:byRole.get(r.id)||[] })) });
}
async function saveManagerRole(data, manager, env, editId = null) {
  const building = await env.DB.prepare("SELECT id FROM buildings WHERE manager_id=?").bind(manager.id).first();
  if (!building) return json({ error:"BUILDING_NOT_FOUND" },404);
  const title = String(data.title || "").trim();
  const description = String(data.description || "").trim().slice(0,500) || null;
  const isActive = data.isActive === false || data.isActive === 0 ? 0 : 1;
  const userId = String(data.userId || "").trim() || null;
  if (title.length < 2 || title.length > 80) return json({error:"INVALID_ROLE_TITLE",message:"عنوان نقش باید بین ۲ تا ۸۰ نویسه باشد."},400);
  const duplicate = await env.DB.prepare("SELECT id FROM manager_roles WHERE building_id=? AND title=? COLLATE NOCASE AND (? IS NULL OR id!=?) LIMIT 1").bind(building.id,title,editId,editId).first();
  if (duplicate) return json({error:"ROLE_TITLE_EXISTS",message:"این عنوان نقش قبلاً ثبت شده است."},409);
  if (userId) {
    const user = await env.DB.prepare("SELECT id FROM building_users WHERE id=? AND building_id=?").bind(userId,building.id).first();
    if (!user) return json({error:"USER_NOT_FOUND"},404);
  }
  const roleId = editId || crypto.randomUUID();
  if (editId) {
    const existing = await env.DB.prepare("SELECT id FROM manager_roles WHERE id=? AND building_id=?").bind(editId,building.id).first();
    if (!existing) return json({error:"ROLE_NOT_FOUND"},404);
  }
  const statements = editId
    ? [env.DB.prepare("UPDATE manager_roles SET title=?,description=?,is_active=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND building_id=?").bind(title,description,isActive,roleId,building.id),env.DB.prepare("DELETE FROM manager_role_assignments WHERE role_id=?").bind(roleId)]
    : [env.DB.prepare("INSERT INTO manager_roles (id,building_id,title,description,is_active) VALUES (?,?,?,?,?)").bind(roleId,building.id,title,description,isActive)];
  if (userId) statements.push(env.DB.prepare("INSERT INTO manager_role_assignments (id,building_id,role_id,user_id) VALUES (?,?,?,?)").bind(crypto.randomUUID(),building.id,roleId,userId));
  await env.DB.batch(statements);
  return json({ok:true,id:roleId,updated:!!editId},editId?200:201);
}
async function deleteManagerRole(id, manager, env) {
  const building = await env.DB.prepare("SELECT id FROM buildings WHERE manager_id=?").bind(manager.id).first();
  if (!building) return json({error:"BUILDING_NOT_FOUND"},404);
  const result = await env.DB.prepare("DELETE FROM manager_roles WHERE id=? AND building_id=?").bind(id,building.id).run();
  if (!result.meta?.changes) return json({error:"ROLE_NOT_FOUND"},404);
  return json({ok:true});
}

async function getBuilding(manager, env) {
  const building = await env.DB.prepare("SELECT id,name,address,residential_floors,parking_floors,total_units,logo_mime,logo_data,created_at,updated_at FROM buildings WHERE manager_id = ?").bind(manager.id).first();
  if (!building) return json({ error: "BUILDING_NOT_FOUND" }, 404);
  const floors = await env.DB.prepare("SELECT floor_number,units_count FROM building_floors WHERE building_id = ? ORDER BY floor_number").bind(building.id).all();
  const result = { id: building.id, name: building.name, address: building.address, residentialFloors: building.residential_floors, parkingFloors: building.parking_floors, totalUnits: building.total_units, unitsPerFloor: (floors.results || []).map(x => x.units_count), hasLogo: !!building.logo_data, logoMime: building.logo_mime, createdAt: building.created_at, updatedAt: building.updated_at };
  if (building.logo_data) result.logoBase64 = b64(new Uint8Array(building.logo_data));
  return json({ building: result });
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { headers: cors });
    let response;
    try {
      if (url.pathname === "/health" && request.method === "GET") {
        response = json({ ok: true, service: "building-app-api", database: !!env.DB, emailBinding: !!env.EMAIL, emailSenderConfigured: !!env.MAIL_FROM, tokenSecretConfigured: !!env.JWT_SECRET });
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
      } else if (url.pathname === "/auth/user-me" && request.method === "GET") {
        const user = await getBuildingUserSession(request, env);
        response = user ? json({ user }) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/auth/me" && request.method === "GET") {
        const manager = await getManager(request, env);
        response = manager ? json({ manager }) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/building" && request.method === "GET") {
        const manager = await getManager(request, env);
        response = manager ? await getBuilding(manager, env) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname === "/building" && request.method === "POST") {
        const manager = await getManager(request, env);
        response = manager ? await saveBuilding(await bodyJson(request), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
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
      } else if (url.pathname.startsWith("/manager-roles/") && request.method === "PUT") {
        const manager = await getManager(request, env);
        response = manager ? await saveManagerRole(await bodyJson(request), manager, env, decodeURIComponent(url.pathname.slice(14))) : json({ error: "UNAUTHORIZED" }, 401);
      } else if (url.pathname.startsWith("/manager-roles/") && request.method === "DELETE") {
        const manager = await getManager(request, env);
        response = manager ? await deleteManagerRole(decodeURIComponent(url.pathname.slice(14)), manager, env) : json({ error: "UNAUTHORIZED" }, 401);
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