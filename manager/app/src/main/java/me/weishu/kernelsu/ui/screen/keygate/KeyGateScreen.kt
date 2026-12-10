package me.weishu.kernelsu.ui.screen.keygate

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.net.toUri
import me.weishu.kernelsu.BuildConfig
import me.weishu.kernelsu.Natives
import me.weishu.kernelsu.R
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class KeyGateResultCode(val code: Int, val message: String) {
    OK(0, "Device verified and unlocked."),
    INVALID_FORMAT(1, "Invalid license key format. Expected KOWSUTY1.<payload>.<signature>."),
    BAD_SIGNATURE(2, "License signature verification failed."),
    HWID_MISMATCH(3, "This license key is bound to a different device Hardware ID."),
    EXPIRED(4, "This license key has expired. Please request a renewal."),
    STORAGE_ERROR(5, "Unable to save license file to app storage."),
    APP_MISMATCH(6, "This key belongs to another manager app and cannot unlock this build.");

    companion object {
        fun fromCode(code: Int): KeyGateResultCode =
            entries.firstOrNull { it.code == code } ?: INVALID_FORMAT
    }
}

object KeyGateHelper {
    @SuppressLint("HardwareIds")
    fun getAndroidId(context: Context): String = runCatching {
        Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID) ?: ""
    }.getOrDefault("")

    fun getHardwareId(context: Context): String =
        Natives.keygateGetHwid(getAndroidId(context))

    fun initAndCheck(context: Context): Boolean {
        val dir = context.filesDir.absolutePath
        val aid = getAndroidId(context)
        val rc = Natives.keygateInit(dir, aid)
        return rc == KeyGateResultCode.OK.code && Natives.keygateIsUnlocked()
    }

    fun unlock(context: Context, key: String): KeyGateResultCode {
        val dir = context.filesDir.absolutePath
        val aid = getAndroidId(context)
        val rc = Natives.keygateUnlock(dir, aid, key.trim())
        return KeyGateResultCode.fromCode(rc)
    }

    fun formatExpiry(expirySec: Long): String {
        if (expirySec <= 0L) return "Lifetime"
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
        return fmt.format(Date(expirySec * 1000L))
    }
}

private val BgTop = Color(0xFF06070B)
private val BgBottom = Color(0xFF0E121B)
private val CardBg = Color(0xFF121622)
private val CardBorder = Color(0xFF252B3D)
private val AccentBlue = Color(0xFF5B8DEF)
private val AccentCyan = Color(0xFF38BDF8)
private val TextPrimary = Color(0xFFF3F6FC)
private val TextMuted = Color(0xFF94A3B8)
private val ErrorBg = Color(0xFF2B1319)
private val ErrorText = Color(0xFFFF8A9B)

@Composable
fun KeyGateScreen(
    onUnlocked: () -> Unit,
) {
    val context = LocalContext.current
    val hardwareId = remember { KeyGateHelper.getHardwareId(context) }
    var keyInput by remember { mutableStateOf("") }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    val copyHwid = {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("KowSu/Ty Hardware ID", hardwareId))
        Toast.makeText(context, "Hardware ID copied", Toast.LENGTH_SHORT).show()
    }

    val pasteKey = {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim()
        if (!clip.isNullOrEmpty()) {
            keyInput = clip
            errorMessage = null
        } else {
            Toast.makeText(context, "Clipboard is empty", Toast.LENGTH_SHORT).show()
        }
    }

    val openTelegram: () -> Unit = {
        copyHwid()
        try {
            val intent = Intent(Intent.ACTION_VIEW, "https://t.me/Night37777".toUri())
            context.startActivity(intent)
        } catch (_: Throwable) {
            Toast.makeText(context, "Contact @Night37777 on Telegram", Toast.LENGTH_LONG).show()
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Brush.verticalGradient(listOf(BgTop, BgBottom)))
            .safeDrawingPadding()
            .imePadding(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            Spacer(modifier = Modifier.height(4.dp))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(152.dp)
                    .clip(RoundedCornerShape(24.dp))
                    .border(1.dp, CardBorder, RoundedCornerShape(24.dp)),
            ) {
                Image(
                    painter = painterResource(R.drawable.home_tycoon_banner),
                    contentDescription = null,
                    contentScale = ContentScale.Crop,
                    modifier = Modifier.fillMaxSize(),
                )
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(
                            Brush.verticalGradient(
                                listOf(
                                    Color.Black.copy(alpha = 0.25f),
                                    Color.Black.copy(alpha = 0.84f),
                                )
                            )
                        )
                )
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(18.dp),
                    verticalArrangement = Arrangement.SpaceBetween,
                ) {
                    Surface(
                        color = Color.Black.copy(alpha = 0.55f),
                        shape = CircleShape,
                        border = BorderStroke(1.dp, AccentCyan.copy(alpha = 0.45f)),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Lock,
                                contentDescription = null,
                                tint = AccentCyan,
                                modifier = Modifier.size(14.dp),
                            )
                            Text(
                                text = "HARDWARE ACTIVATION REQUIRED",
                                color = TextPrimary,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                letterSpacing = 0.8.sp,
                            )
                        }
                    }

                    val currentAppName = stringResource(R.string.app_name)
                    Column {
                        Text(
                            text = "KowSu/Ty KeyGate",
                            color = TextPrimary,
                            fontSize = 24.sp,
                            fontWeight = FontWeight.ExtraBold,
                        )
                        Text(
                            text = "TycoOn SU • Single-Device Root Activation",
                            color = Color.White.copy(alpha = 0.78f),
                            fontSize = 12.sp,
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "App: $currentAppName • ${BuildConfig.APPLICATION_ID}",
                            color = AccentCyan.copy(alpha = 0.92f),
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }

            Surface(
                modifier = Modifier.fillMaxWidth(),
                color = CardBg,
                shape = RoundedCornerShape(22.dp),
                border = BorderStroke(1.dp, CardBorder),
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.VerifiedUser,
                            contentDescription = null,
                            tint = AccentCyan,
                            modifier = Modifier.size(20.dp),
                        )
                        Text(
                            text = "Device Hardware ID",
                            color = TextPrimary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                    Text(
                        text = "Copy your unique Hardware ID and send it to TycoOn Builds to receive a signed license key locked strictly to this app and device.",
                        color = TextMuted,
                        fontSize = 12.sp,
                        lineHeight = 17.sp,
                    )

                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        color = Color(0xFF090C12),
                        shape = RoundedCornerShape(14.dp),
                        border = BorderStroke(1.dp, AccentBlue.copy(alpha = 0.35f)),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = hardwareId,
                                color = AccentCyan,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(
                                onClick = copyHwid,
                                modifier = Modifier.size(36.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = "Copy Hardware ID",
                                    tint = TextPrimary,
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        OutlinedButton(
                            onClick = copyHwid,
                            modifier = Modifier.weight(1f).height(44.dp),
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, CardBorder),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = TextPrimary),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.ContentCopy,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Copy ID", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        }
                        OutlinedButton(
                            onClick = openTelegram,
                            modifier = Modifier.weight(1f).height(44.dp),
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, AccentCyan.copy(alpha = 0.5f)),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AccentCyan),
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.Send,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Request Key", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }

            Surface(
                modifier = Modifier.fillMaxWidth(),
                color = CardBg,
                shape = RoundedCornerShape(22.dp),
                border = BorderStroke(1.dp, CardBorder),
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.VpnKey,
                            contentDescription = null,
                            tint = AccentBlue,
                            modifier = Modifier.size(20.dp),
                        )
                        Text(
                            text = "Enter License Key",
                            color = TextPrimary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }

                    OutlinedTextField(
                        value = keyInput,
                        onValueChange = {
                            keyInput = it
                            errorMessage = null
                        },
                        modifier = Modifier.fillMaxWidth(),
                        placeholder = {
                            Text(
                                "Paste KOWSUTY1.xxxx.yyyy key here",
                                color = TextMuted.copy(alpha = 0.65f),
                                fontSize = 13.sp,
                            )
                        },
                        singleLine = false,
                        maxLines = 4,
                        textStyle = MaterialTheme.typography.bodyMedium.copy(
                            color = TextPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 13.sp,
                        ),
                        trailingIcon = {
                            IconButton(onClick = pasteKey) {
                                Icon(
                                    imageVector = Icons.Rounded.Description,
                                    contentDescription = "Paste Key",
                                    tint = AccentCyan,
                                )
                            }
                        },
                        shape = RoundedCornerShape(14.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = AccentCyan,
                            unfocusedBorderColor = CardBorder,
                            focusedContainerColor = Color(0xFF090C12),
                            unfocusedContainerColor = Color(0xFF090C12),
                            cursorColor = AccentCyan,
                        ),
                    )

                    AnimatedVisibility(
                        visible = errorMessage != null,
                        enter = fadeIn(),
                        exit = fadeOut(),
                    ) {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            color = ErrorBg,
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, ErrorText.copy(alpha = 0.4f)),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ErrorOutline,
                                    contentDescription = null,
                                    tint = ErrorText,
                                    modifier = Modifier.size(18.dp),
                                )
                                Text(
                                    text = errorMessage.orEmpty(),
                                    color = ErrorText,
                                    fontSize = 12.sp,
                                )
                            }
                        }
                    }

                    Button(
                        onClick = {
                            val trimmed = keyInput.trim()
                            if (trimmed.isEmpty()) {
                                errorMessage = "Please paste your signed KowSu/Ty license key first."
                            } else {
                                val res = KeyGateHelper.unlock(context, trimmed)
                                if (res == KeyGateResultCode.OK) {
                                    Toast.makeText(context, "KowSu/Ty Unlocked", Toast.LENGTH_SHORT).show()
                                    onUnlocked()
                                } else {
                                    errorMessage = res.message
                                }
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(50.dp),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = AccentBlue,
                            contentColor = Color.White,
                        ),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "Verify & Unlock Manager",
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "KowSu/Ty • By TycoOn Builds • @Night37777",
                color = TextMuted,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(8.dp))
        }
    }
}
