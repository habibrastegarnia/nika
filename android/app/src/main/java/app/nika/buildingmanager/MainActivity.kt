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
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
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
                        val array = result.data.optJSONArray("units") ?: JSONArray()
                        unitRows = (0 until array.length()).mapNotNull { i ->
                            val u = array.optJSONObject(i) ?: return@mapNotNull null
                            UnitInfo(u.optString("id"), u.optInt("floor_number"), u.optInt("unit_number"), u.optInt("resident_count"), u.optDouble("area_m2"))
                        }
                        screen = "units"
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
            units = unitRows, loading = loading, message = message,
            onChange = { index, residents, area ->
                unitRows = unitRows.toMutableList().also { list ->
                    val old = list[index]
                    list[index] = old.copy(residents = residents.toIntOrNull() ?: -1, area = area.toDoubleOrNull() ?: 0.0)
                }
            },
            onSave = {
                val payload = JSONObject().put("units", JSONArray(unitRows.map { u ->
                    JSONObject().put("id", u.id).put("residentCount", u.residents).put("areaM2", u.area)
                }))
                runRequest("/units", "POST", payload) { result, error ->
                    if (result?.status == 200) {
                        message = "اطلاعات واحدها ذخیره شد."
                        screen = "settings"
                    } else message = error?.localizedMessage ?: apiMessage(result)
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
        "INVALID_UNITS_DATA" -> "اطلاعات واحدها را بررسی کنید."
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
private fun SettingsScreen(onDefineBuilding: () -> Unit, onDefineUnits: () -> Unit, onLogout: () -> Unit) {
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
    units: List<UnitInfo>,
    loading: Boolean,
    message: String,
    onChange: (Int, String, String) -> Unit,
    onSave: () -> Unit,
    onBack: () -> Unit
) {
    FormPage("تعریف واحدها", loading, message) {
        Text("برای هر واحد، تعداد ساکنان و متراژ را وارد کنید.")
        units.forEachIndexed { index, unit ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("واحد " + unit.number + " ـ طبقه " + unit.floor, style = MaterialTheme.typography.titleMedium)
                    OutlinedTextField(
                        value = if (unit.residents < 0) "" else unit.residents.toString(),
                        onValueChange = { value -> onChange(index, value.filter(Char::isDigit), unit.area.toString()) },
                        label = { Text("تعداد افراد ساکن") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = if (unit.area <= 0.0) "" else unit.area.toString(),
                        onValueChange = { value -> onChange(index, if (unit.residents < 0) "" else unit.residents.toString(), value.filter { ch -> ch.isDigit() || ch == '.' }) },
                        label = { Text("متراژ واحد (متر مربع)") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        }
        Button(onClick = onSave, enabled = !loading && units.isNotEmpty() && units.all { it.residents >= 0 && it.area > 0.0 }, modifier = Modifier.fillMaxWidth()) {
            Text("ذخیره اطلاعات واحدها")
        }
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
