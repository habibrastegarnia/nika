package app.nika.buildingmanager

import android.content.Context
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.foundation.Image
import androidx.compose.ui.res.painterResource
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64
import java.util.concurrent.Executors

private const val API_BASE = "https://building-app-api.habib-rastegarnia.workers.dev"
private const val PREFS = "nika_session"
private const val TOKEN_KEY = "access_token"
private val http = OkHttpClient()
private val io = Executors.newSingleThreadExecutor()
private val main = Handler(Looper.getMainLooper())
private val jsonType = "application/json; charset=utf-8".toMediaType()

private data class ApiResult(val status: Int, val data: JSONObject)
private data class UnitInfo(val id: String, val floor: Int, val number: Int, val residents: Int, val area: Double)
private data class RelationDraft(val unitId: String = "", val relationType: String = "owner", val startDate: String = "", val endDate: String = "")

private fun apiCall(path: String, method: String, body: JSONObject? = null, token: String? = null): ApiResult {
    val builder = Request.Builder().url(API_BASE + path)
    if (token != null) builder.header("Authorization", "Bearer $token")
    if (method == "POST") {
        builder.post((body ?: JSONObject()).toString().toRequestBody(jsonType))
    } else {
        builder.get()
    }
    http.newCall(builder.build()).execute().use { response ->
        val raw = response.body?.string().orEmpty()
        val data = try { JSONObject(raw) } catch (_: Exception) { JSONObject().put("error", "INVALID_SERVER_RESPONSE") }
        return ApiResult(response.code, data)
    }
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    androidx.compose.runtime.CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                        NikaApp()
                    }
                }
            }
        }
    }
}

@Composable
private fun NikaApp() {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences(PREFS, Context.MODE_PRIVATE) }
    var token by remember { mutableStateOf(prefs.getString(TOKEN_KEY, null)) }
    var screen by remember { mutableStateOf(if (token == null) "login" else "loading") }
    var loading by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    var pendingEmail by remember { mutableStateOf("") }
    var buildingName by remember { mutableStateOf("") }
    var buildingUnits by remember { mutableStateOf(0) }
    var unitRows by remember { mutableStateOf(listOf<UnitInfo>()) }
    var floorCount by remember { mutableStateOf(8) }
    var unitFormReset by remember { mutableStateOf(0) }

    fun runRequest(path: String, method: String, body: JSONObject? = null, auth: String? = token, done: (ApiResult?, Exception?) -> Unit) {
        loading = true
        message = ""
        io.execute {
            try {
                val result = apiCall(path, method, body, auth)
                main.post { loading = false; done(result, null) }
            } catch (e: Exception) {
                main.post { loading = false; done(null, e) }
            }
        }
    }

    fun acceptSession(newToken: String, checkBuilding: Boolean = true) {
        token = newToken
        prefs.edit().putString(TOKEN_KEY, newToken).apply()
        if (!checkBuilding) {
            screen = "settings"
            return
        }
        runRequest("/building", "GET", auth = newToken) { result, _ ->
            if (result?.status == 200) {
                val b = result.data.optJSONObject("building")
                buildingName = b?.optString("name").orEmpty()
                buildingUnits = b?.optInt("totalUnits") ?: 0
                screen = "building_saved"
            } else {
                screen = "settings"
            }
        }
    }

    LaunchedEffect(Unit) {
        val saved = token
        if (saved != null) {
            runRequest("/auth/me", "GET", auth = saved) { result, _ ->
                if (result?.status == 200) {
                    screen = "settings"
                } else {
                    prefs.edit().remove(TOKEN_KEY).apply()
                    token = null
                    screen = "login"
                }
            }
        }
    }

    when (screen) {
        "loading" -> CenteredContent { CircularProgressIndicator() }
        "login" -> LoginScreen(
            loading = loading, message = message,
            onLogin = { phone, password ->
                runRequest("/auth/login", "POST", JSONObject().put("phone", phone).put("password", password), auth = null) { result, error ->
                    if (result?.status == 200) {
                        acceptSession(result.data.getString("token"), checkBuilding = false)
                    } else message = error?.localizedMessage ?: "شماره موبایل یا رمز عبور صحیح نیست."
                }
            },
            onRegister = { message = ""; screen = "register" }
        )
        "register" -> RegisterScreen(
            loading = loading, message = message,
            onSubmit = { fullName, phone, password ->
                runRequest("/auth/register", "POST",
                    JSONObject().put("fullName", fullName).put("phone", phone).put("password", password),
                    auth = null) { result, error ->
                    if (result?.status == 201) acceptSession(result.data.getString("token"), checkBuilding = false)
                    else message = error?.localizedMessage ?: apiMessage(result)
                }
            },
            onBack = { message = ""; screen = "login" }
        )
        "verify" -> VerifyScreen(
            email = pendingEmail, loading = loading, message = message,
            onVerify = { code ->
                runRequest("/auth/register/verify-otp", "POST",
                    JSONObject().put("email", pendingEmail).put("code", code), auth = null) { result, error ->
                    if (result?.status == 200) acceptSession(result.data.getString("token"), checkBuilding = false)
                    else message = error?.localizedMessage ?: apiMessage(result)
                }
            },
            onBack = { message = ""; screen = "register" }
        )
        "settings" -> SettingsScreen(
            onDefineBuilding = { message = ""; screen = "building" },
            onDefineUnits = {
                runRequest("/units", "GET") { result, error ->
                    if (result?.status == 200) {
                        floorCount = result.data.optInt("floorCount", 8).coerceIn(1, 100)
                        val arr = result.data.optJSONArray("units") ?: JSONArray()
                        unitRows = (0 until arr.length()).mapNotNull { i -> arr.optJSONObject(i)?.let { UnitInfo(it.optString("id"), it.optInt("floor_number"), it.optInt("unit_number"), it.optInt("resident_count"), it.optDouble("area_m2")) } }
                        screen = "units"
                    } else message = error?.localizedMessage ?: apiMessage(result)
                }
            },
            onDefineUsers = {
                runRequest("/units", "GET") { result, error ->
                    if (result?.status == 200) {
                        val arr = result.data.optJSONArray("units") ?: JSONArray()
                        unitRows = (0 until arr.length()).mapNotNull { i -> arr.optJSONObject(i)?.let { UnitInfo(it.optString("id"), it.optInt("floor_number"), it.optInt("unit_number"), it.optInt("resident_count"), it.optDouble("area_m2")) } }
                        screen = "users"
                    } else message = error?.localizedMessage ?: apiMessage(result)
                }
            },
            onLogout = {
                prefs.edit().remove(TOKEN_KEY).apply()
                token = null
                screen = "login"
            }
        )
        "building" -> BuildingScreen(
            loading = loading, message = message,
            onSave = { payload ->
                runRequest("/building", "POST", payload) { result, error ->
                    if (result?.status == 201) {
                        val b = result.data.optJSONObject("building")
                        buildingName = b?.optString("name").orEmpty()
                        buildingUnits = b?.optInt("totalUnits") ?: 0
                        screen = "settings"
                    } else message = error?.localizedMessage ?: apiMessage(result)
                }
            },
            onBack = { message = ""; screen = "settings" }
        )
        "units" -> UnitDefinitionScreen(
            floorCount = floorCount, resetKey = unitFormReset, loading = loading, message = message,
            onSave = { number, floor, area, residents ->
                val payload = JSONObject()
                    .put("unitNumber", number ?: JSONObject.NULL)
                    .put("floorNumber", floor ?: JSONObject.NULL)
                    .put("areaM2", area ?: JSONObject.NULL)
                    .put("residentCount", residents ?: JSONObject.NULL)
                runRequest("/units", "POST", payload) { result, error ->
                    if (result?.status == 200) {
                        message = "واحد با موفقیت ثبت شد."
                        unitFormReset++
                    } else message = error?.localizedMessage ?: apiMessage(result)
                }
            },
            onBack = { message = ""; screen = "settings" }
        )
        "users" -> UserDefinitionScreen(
            units = unitRows, loading = loading, message = message,
            onSave = { payload ->
                runRequest("/users", "POST", payload) { result, error ->
                    if (result?.status == 200 || result?.status == 201) message = "کاربر با موفقیت ثبت شد."
                    else message = error?.localizedMessage ?: apiMessage(result)
                }
            },
            onBack = { message = ""; screen = "settings" }
        )
        "building_saved" -> BuildingSavedScreen(
            name = buildingName, units = buildingUnits,
            onLogout = {
                prefs.edit().remove(TOKEN_KEY).apply()
                token = null
                screen = "login"
            }
        )
        else -> CenteredContent { Text("خطای نامشخص") }
    }
}

private fun apiMessage(result: ApiResult?): String {
    return when (result?.data?.optString("error")) {
        "EMAIL_SENDING_NOT_CONFIGURED" -> "ارسال ایمیل هنوز روی سرور راه‌اندازی نشده است."
        "EMAIL_DELIVERY_FAILED" -> "ارسال کد تأیید ناموفق بود."
        "ACCOUNT_EXISTS" -> "این شماره موبایل قبلاً ثبت شده است."
        "INVALID_OTP" -> "کد تأیید اشتباه است."
        "OTP_EXPIRED_OR_MISSING" -> "کد تأیید منقضی شده یا وجود ندارد."
        "OTP_ATTEMPTS_EXCEEDED" -> "تعداد تلاش‌های وارد کردن کد بیش از حد مجاز است."
        "BUILDING_ALREADY_EXISTS" -> "برای این حساب قبلاً ساختمان ثبت شده است."
        "INVALID_BUILDING_DATA" -> "اطلاعات ساختمان را بررسی کنید."
        "INVALID_UNITS_DATA" -> "اطلاعات واحد را بررسی کنید."
        "UNIT_ALREADY_EXISTS" -> "این شماره واحد قبلاً در این طبقه ثبت شده است."
        "LOGO_TOO_LARGE" -> "حجم لوگو باید کمتر از ۲۰۰ کیلوبایت باشد."
        "UNAUTHORIZED" -> "نشست شما معتبر نیست؛ دوباره وارد شوید."
        else -> if (result == null) "ارتباط با سرور برقرار نشد." else "درخواست انجام نشد. کد خطا: ${result.status}"
    }
}

@Composable
private fun CenteredContent(content: @Composable () -> Unit) {
    Column(Modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        content()
    }
}

@Composable
private fun LoginScreen(loading: Boolean, message: String, onLogin: (String, String) -> Unit, onRegister: () -> Unit) {
    var phone by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    FormPage("ورود مدیر", loading, message) {
        OutlinedTextField(phone, { phone = it }, label = { Text("شماره موبایل") }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone), modifier = Modifier.fillMaxWidth())
        OutlinedTextField(password, { password = it }, label = { Text("رمز عبور") }, visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
        Button(onClick = { onLogin(phone.trim(), password) }, enabled = !loading && phone.isNotBlank() && password.isNotBlank(), modifier = Modifier.fillMaxWidth()) { Text("ورود") }
        TextButton(onClick = onRegister, enabled = !loading) { Text("ایجاد حساب مدیر") }
    }
}

@Composable
private fun RegisterScreen(loading: Boolean, message: String, onSubmit: (String, String, String) -> Unit, onBack: () -> Unit) {
    var fullName by remember { mutableStateOf("") }
    var phone by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    FormPage("ثبت‌نام مدیر", loading, message) {
        OutlinedTextField(fullName, { fullName = it }, label = { Text("نام و نام خانوادگی") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(phone, { phone = it }, label = { Text("شماره موبایل") }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone), modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = "فعلاً غیرفعال است", onValueChange = {}, enabled = false, label = { Text("ایمیل (در نسخهٔ بعد فعال می‌شود)") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(password, { password = it }, label = { Text("رمز عبور (حداقل ۸ کاراکتر)") }, visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
        Button(onClick = { onSubmit(fullName.trim(), phone.trim(), password) }, enabled = !loading && fullName.isNotBlank() && phone.isNotBlank() && password.length >= 8, modifier = Modifier.fillMaxWidth()) { Text("ایجاد حساب مدیر و ورود") }
        TextButton(onClick = onBack, enabled = !loading) { Text("بازگشت به ورود") }
    }
}

@Composable
private fun VerifyScreen(email: String, loading: Boolean, message: String, onVerify: (String) -> Unit, onBack: () -> Unit) {
    var code by remember { mutableStateOf("") }
    FormPage("تأیید ایمیل", loading, message) {
        Text("کد شش‌رقمی ارسال‌شده به $email را وارد کنید.")
        OutlinedTextField(code, { code = it.filter(Char::isDigit).take(6) }, label = { Text("کد تأیید") }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth())
        Button(onClick = { onVerify(code) }, enabled = !loading && code.length == 6, modifier = Modifier.fillMaxWidth()) { Text("تأیید و ادامه") }
        TextButton(onClick = onBack, enabled = !loading) { Text("بازگشت") }
    }
}

@Composable
private fun SettingsScreen(onDefineBuilding: () -> Unit, onDefineUnits: () -> Unit, onDefineUsers: () -> Unit, onLogout: () -> Unit) {
    Column(Modifier.fillMaxSize().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        Text("تنظیمات اولیه", style = MaterialTheme.typography.headlineMedium)
        Spacer(Modifier.height(28.dp))
        Card(onClick = onDefineBuilding, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(28.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Image(painter = painterResource(id = R.drawable.ic_building_2), contentDescription = "تعریف ساختمان")
                Spacer(Modifier.height(8.dp))
                Text("تعریف ساختمان", style = MaterialTheme.typography.titleMedium)
            }
        }
        Spacer(Modifier.height(12.dp))
        Card(onClick = onDefineUnits, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(28.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Text("▦", style = MaterialTheme.typography.headlineLarge)
                Spacer(Modifier.height(8.dp))
                Text("تعریف واحدها", style = MaterialTheme.typography.titleMedium)
            }
        }
        Spacer(Modifier.height(12.dp))
        Card(onClick = onDefineUsers, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(28.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Text("♙", style = MaterialTheme.typography.headlineLarge)
                Spacer(Modifier.height(8.dp))
                Text("تعریف کاربران", style = MaterialTheme.typography.titleMedium)
            }
        }
        Spacer(Modifier.height(20.dp))
        TextButton(onClick = onLogout) { Text("خروج از حساب") }
    }
}

@Composable
private fun BuildingScreen(loading: Boolean, message: String, onSave: (JSONObject) -> Unit, onBack: () -> Unit) {
    val context = LocalContext.current
    var name by remember { mutableStateOf("") }
    var address by remember { mutableStateOf("") }
    var floorsText by remember { mutableStateOf("1") }
    var unitsByFloor by remember { mutableStateOf(listOf("2")) }
    var parkingText by remember { mutableStateOf("0") }
    var logoBase64 by remember { mutableStateOf("") }
    var logoMime by remember { mutableStateOf("") }
    var logoMessage by remember { mutableStateOf("لوگویی انتخاب نشده است.") }

    val floorCount = floorsText.toIntOrNull()?.coerceIn(1, 20) ?: 1
    LaunchedEffect(floorCount) {
        if (unitsByFloor.size != floorCount) {
            unitsByFloor = List(floorCount) { index -> unitsByFloor.getOrNull(index) ?: "" }
        }
    }
    val imagePicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        if (uri != null) {
            try {
                val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: byteArrayOf()
                if (bytes.size > 200000) {
                    logoBase64 = ""
                    logoMessage = "حجم فایل بیشتر از ۲۰۰ کیلوبایت است."
                } else {
                    logoBase64 = Base64.getEncoder().encodeToString(bytes)
                    logoMime = context.contentResolver.getType(uri) ?: "image/jpeg"
                    logoMessage = "لوگو انتخاب شد."
                }
            } catch (_: Exception) {
                logoMessage = "خواندن فایل لوگو ناموفق بود."
            }
        }
    }

    FormPage("تعریف ساختمان", loading, message) {
        OutlinedTextField(name, { name = it }, label = { Text("نام ساختمان") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(address, { address = it }, label = { Text("آدرس کامل") }, modifier = Modifier.fillMaxWidth(), minLines = 2)
        OutlinedTextField(floorsText, { floorsText = it.filter(Char::isDigit).take(2) }, label = { Text("تعداد طبقات مسکونی") }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth())
        Text("تعداد واحدهای هر طبقه")
        repeat(floorCount) { index ->
            OutlinedTextField(
                value = unitsByFloor.getOrElse(index) { "" },
                onValueChange = { value -> unitsByFloor = unitsByFloor.toMutableList().also { it[index] = value.filter(Char::isDigit).take(3) } },
                label = { Text("طبقه ${index + 1}") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth()
            )
        }
        OutlinedTextField(parkingText, { parkingText = it.filter(Char::isDigit).take(2) }, label = { Text("تعداد طبقات پارکینگ") }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth())
        Button(onClick = { imagePicker.launch("image/*") }, enabled = !loading, modifier = Modifier.fillMaxWidth()) { Text("انتخاب لوگوی ساختمان") }
        Text(logoMessage, style = MaterialTheme.typography.bodySmall)
        val total = unitsByFloor.sumOf { it.toIntOrNull() ?: 0 }
        Text("تعداد کل واحدها: $total", style = MaterialTheme.typography.titleMedium)
        Button(
            onClick = {
                val payload = JSONObject()
                    .put("name", name.trim())
                    .put("address", address.trim())
                    .put("residentialFloors", floorCount)
                    .put("parkingFloors", parkingText.toIntOrNull() ?: 0)
                    .put("unitsPerFloor", JSONArray(unitsByFloor.map { it.toIntOrNull() ?: 0 }))
                if (logoBase64.isNotEmpty()) payload.put("logoBase64", logoBase64).put("logoMime", logoMime)
                onSave(payload)
            },
            enabled = !loading && name.isNotBlank() && address.length >= 5 && unitsByFloor.all { (it.toIntOrNull() ?: 0) > 0 },
            modifier = Modifier.fillMaxWidth()
        ) { Text("ذخیره اطلاعات ساختمان") }
        TextButton(onClick = onBack, enabled = !loading) { Text("بازگشت") }
    }
}

@Composable
private fun UnitDefinitionScreen(
    floorCount: Int,
    resetKey: Int,
    loading: Boolean,
    message: String,
    onSave: (String?, Int?, String?, String?) -> Unit,
    onBack: () -> Unit
) {
    var unitNumber by remember(resetKey) { mutableStateOf("") }
    var selectedFloor by remember(resetKey) { mutableStateOf<Int?>(null) }
    var area by remember(resetKey) { mutableStateOf("") }
    var residents by remember(resetKey) { mutableStateOf("") }
    var floorMenu by remember { mutableStateOf(false) }

    FormPage("تعریف واحدها", loading, message) {
        OutlinedTextField(
            value = unitNumber,
            onValueChange = { unitNumber = it.filter(Char::isDigit).take(5) },
            label = { Text("شماره واحد") },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.fillMaxWidth()
        )
        Box(modifier = Modifier.fillMaxWidth()) {
            OutlinedTextField(
                value = selectedFloor?.let { "طبقه $it" } ?: "انتخاب طبقه (اختیاری)",
                onValueChange = {},
                readOnly = true,
                label = { Text("طبقه") },
                modifier = Modifier.fillMaxWidth().clickable { floorMenu = true }
            )
            DropdownMenu(expanded = floorMenu, onDismissRequest = { floorMenu = false }) {
                (1..floorCount).forEach { floor ->
                    DropdownMenuItem(
                        text = { Text("طبقه $floor") },
                        onClick = { selectedFloor = floor; floorMenu = false }
                    )
                }
            }
        }
        OutlinedTextField(
            value = area,
            onValueChange = { area = it.filter { ch -> ch.isDigit() || ch == '.' } },
            label = { Text("متراژ (متر مربع)") },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = residents,
            onValueChange = { residents = it.filter(Char::isDigit).take(3) },
            label = { Text("تعداد ساکنان") },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.fillMaxWidth()
        )
        Button(
            onClick = {
                onSave(unitNumber.takeIf { it.isNotBlank() }, selectedFloor,
                    area.takeIf { it.isNotBlank() }, residents.takeIf { it.isNotBlank() })
            },
            enabled = !loading,
            modifier = Modifier.fillMaxWidth()
        ) { Text("ثبت واحد") }
        TextButton(onClick = onBack, enabled = !loading) { Text("بازگشت به تنظیمات اولیه") }
    }
}

@Composable
private fun JalaliDateField(label: String, value: String, onChange: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    var year by remember(value) { mutableStateOf(value.substringBefore("/").toIntOrNull() ?: 1405) }
    var month by remember(value) { mutableStateOf(value.split("/").getOrNull(1)?.toIntOrNull() ?: 1) }
    var day by remember(value) { mutableStateOf(value.split("/").getOrNull(2)?.toIntOrNull() ?: 1) }
    val months = listOf("فروردین","اردیبهشت","خرداد","تیر","مرداد","شهریور","مهر","آبان","آذر","دی","بهمن","اسفند")
    val days = if (month <= 6) 31 else if (month <= 11) 30 else if (year % 33 in listOf(1,5,9,13,17,22,26,30)) 30 else 29
    Box(Modifier.fillMaxWidth()) {
        OutlinedTextField(value = value, onValueChange = {}, readOnly = true, label = { Text(label) }, placeholder = { Text("انتخاب تاریخ شمسی (اختیاری)") }, modifier = Modifier.fillMaxWidth().clickable { open = true })
        if (open) AlertDialog(
            onDismissRequest = { open = false },
            title = { Text("انتخاب تاریخ شمسی") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        TextButton(onClick = { year-- }) { Text("−") }
                        Text(year.toString())
                        TextButton(onClick = { year++ }) { Text("+") }
                    }
                    var monthMenu by remember { mutableStateOf(false) }
                    Box {
                        TextButton(onClick = { monthMenu = true }) { Text(months[month - 1]) }
                        DropdownMenu(expanded = monthMenu, onDismissRequest = { monthMenu = false }) {
                            months.forEachIndexed { index, name -> DropdownMenuItem(text = { Text(name) }, onClick = { month = index + 1; day = day.coerceAtMost(if (month <= 6) 31 else if (month <= 11) 30 else 29); monthMenu = false }) }
                        }
                    }
                    repeat((days + 6) / 7) { row ->
                        Row(horizontalArrangement = Arrangement.SpaceEvenly, modifier = Modifier.fillMaxWidth()) {
                            (row * 7 + 1..minOf(row * 7 + 7, days)).forEach { number ->
                                TextButton(onClick = { day = number }) { Text(if (day == number) "[$number]" else number.toString()) }
                            }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { onChange("%04d/%02d/%02d".format(year, month, day.coerceAtMost(days))); open = false }) { Text("انتخاب") } },
            dismissButton = { TextButton(onClick = { open = false }) { Text("انصراف") } }
        )
    }
}

@Composable
private fun UserDefinitionScreen(units: List<UnitInfo>, loading: Boolean, message: String, onSave: (JSONObject) -> Unit, onBack: () -> Unit) {
    var gender by remember { mutableStateOf("") }
    var genderMenu by remember { mutableStateOf(false) }
    var fullName by remember { mutableStateOf("") }
    var birthDate by remember { mutableStateOf("") }
    var nationalId by remember { mutableStateOf("") }
    var phone by remember { mutableStateOf("") }
    var emergencyPhone by remember { mutableStateOf("") }
    val relations = remember { mutableStateListOf<RelationDraft>() }
    FormPage("تعریف کاربران", loading, message) {
        Box(Modifier.fillMaxWidth()) {
            OutlinedTextField(gender, {}, label = { Text("جنسیت (اختیاری)") }, readOnly = true, modifier = Modifier.fillMaxWidth().clickable { genderMenu = true })
            DropdownMenu(expanded = genderMenu, onDismissRequest = { genderMenu = false }) {
                listOf("مرد", "زن", "نامشخص").forEach { value -> DropdownMenuItem(text = { Text(value) }, onClick = { gender = value; genderMenu = false }) }
                DropdownMenuItem(text = { Text("پاک کردن") }, onClick = { gender = ""; genderMenu = false })
            }
        }
        OutlinedTextField(fullName, { fullName = it }, label = { Text("نام و نام خانوادگی (اختیاری)") }, modifier = Modifier.fillMaxWidth())
        JalaliDateField("تاریخ تولد شمسی (اختیاری)", birthDate) { birthDate = it }
        OutlinedTextField(nationalId, { nationalId = it.filter(Char::isDigit).take(20) }, label = { Text("کد ملی (اختیاری)") }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth())
        OutlinedTextField(phone, { phone = it.filter { ch -> ch.isDigit() || ch == '+' }.take(16) }, label = { Text("شماره تلفن همراه (اختیاری)") }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone), modifier = Modifier.fillMaxWidth())
        OutlinedTextField(emergencyPhone, { emergencyPhone = it.filter { ch -> ch.isDigit() || ch == '+' }.take(16) }, label = { Text("شماره تماس اضطراری (اختیاری)") }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone), modifier = Modifier.fillMaxWidth())
        Text("ارتباط با واحدها", style = MaterialTheme.typography.titleMedium)
        Text("برای مالکیت و سکونت هر واحد، یک ارتباط جداگانه اضافه کنید. همه تاریخ‌ها اختیاری هستند.")
        relations.forEachIndexed { index, relation ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    var unitMenu by remember { mutableStateOf(false) }
                    var roleMenu by remember { mutableStateOf(false) }
                    Box(Modifier.fillMaxWidth()) {
                        OutlinedTextField(
                            value = units.firstOrNull { it.id == relation.unitId }?.let { "واحد " + it.number + " · طبقه " + it.floor + "" } ?: "انتخاب واحد",
                            onValueChange = {}, readOnly = true, label = { Text("واحد") },
                            modifier = Modifier.fillMaxWidth().clickable { unitMenu = true }
                        )
                        DropdownMenu(expanded = unitMenu, onDismissRequest = { unitMenu = false }) {
                            units.forEach { unit -> DropdownMenuItem(text = { Text("واحد " + unit.number + " · طبقه " + unit.floor + "") }, onClick = { relations[index] = relation.copy(unitId = unit.id); unitMenu = false }) }
                        }
                    }
                    Box(Modifier.fillMaxWidth()) {
                        OutlinedTextField(value = if (relation.relationType == "owner") "مالک" else "ساکن", onValueChange = {}, readOnly = true, label = { Text("نوع ارتباط") }, modifier = Modifier.fillMaxWidth().clickable { roleMenu = true })
                        DropdownMenu(expanded = roleMenu, onDismissRequest = { roleMenu = false }) {
                            DropdownMenuItem(text = { Text("مالک") }, onClick = { relations[index] = relation.copy(relationType = "owner"); roleMenu = false })
                            DropdownMenuItem(text = { Text("ساکن") }, onClick = { relations[index] = relation.copy(relationType = "resident"); roleMenu = false })
                        }
                    }
                    JalaliDateField(if (relation.relationType == "owner") "تاریخ شروع مالکیت" else "تاریخ شروع قرارداد سکونت", relation.startDate) { relations[index] = relation.copy(startDate = it) }
                    JalaliDateField(if (relation.relationType == "owner") "تاریخ پایان مالکیت" else "تاریخ پایان قرارداد سکونت", relation.endDate) { relations[index] = relation.copy(endDate = it) }
                    TextButton(onClick = { relations.removeAt(index) }, enabled = !loading) { Text("حذف این ارتباط") }
                }
            }
        }
        Button(onClick = { relations.add(RelationDraft()) }, enabled = !loading && units.isNotEmpty(), modifier = Modifier.fillMaxWidth()) { Text("افزودن ارتباط با واحد") }
        if (units.isEmpty()) Text("هنوز واحدی ثبت نشده است؛ می‌توانید کاربر را بدون ارتباط با واحد ثبت کنید.")
        Button(onClick = {
            val relationJson = JSONArray()
            relations.filter { it.unitId.isNotBlank() }.forEach { relation ->
                relationJson.put(JSONObject().put("unitId", relation.unitId).put("relationType", relation.relationType)
                    .put("startDate", relation.startDate.ifBlank { JSONObject.NULL }).put("endDate", relation.endDate.ifBlank { JSONObject.NULL }))
            }
            onSave(JSONObject().put("gender", gender.ifBlank { JSONObject.NULL }).put("fullName", fullName.ifBlank { JSONObject.NULL })
                .put("birthDate", birthDate.ifBlank { JSONObject.NULL }).put("nationalId", nationalId.ifBlank { JSONObject.NULL })
                .put("phone", phone.ifBlank { JSONObject.NULL }).put("emergencyPhone", emergencyPhone.ifBlank { JSONObject.NULL })
                .put("relations", relationJson))
        }, enabled = !loading, modifier = Modifier.fillMaxWidth()) { Text("ثبت کاربر") }
        TextButton(onClick = onBack, enabled = !loading) { Text("بازگشت به تنظیمات اولیه") }
    }
}
@Composable
private fun BuildingSavedScreen(name: String, units: Int, onLogout: () -> Unit) {
    Column(Modifier.fillMaxSize().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        Text("اطلاعات ساختمان ذخیره شد", style = MaterialTheme.typography.headlineSmall)
        Spacer(Modifier.height(16.dp))
        Text(name, style = MaterialTheme.typography.titleLarge)
        Text("تعداد واحدها: $units")
        Spacer(Modifier.height(24.dp))
        TextButton(onClick = onLogout) { Text("خروج از حساب") }
    }
}

@Composable
private fun FormPage(title: String, loading: Boolean, message: String, content: @Composable () -> Unit) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Spacer(Modifier.height(12.dp))
        Text(title, style = MaterialTheme.typography.headlineMedium)
        if (message.isNotBlank()) Text(message, color = MaterialTheme.colorScheme.error)
        content()
        if (loading) CircularProgressIndicator()
        Spacer(Modifier.height(20.dp))
    }
}
