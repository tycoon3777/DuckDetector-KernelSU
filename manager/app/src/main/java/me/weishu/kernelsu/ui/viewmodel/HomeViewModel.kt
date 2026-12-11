package me.weishu.kernelsu.ui.viewmodel

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.os.SystemClock
import android.system.Os
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import me.weishu.kernelsu.BuildConfig
import me.weishu.kernelsu.Natives
import me.weishu.kernelsu.data.repository.SettingsRepository
import me.weishu.kernelsu.data.repository.SettingsRepositoryImpl
import me.weishu.kernelsu.R
import me.weishu.kernelsu.getKernelVersion
import me.weishu.kernelsu.ksuApp
import me.weishu.kernelsu.ui.screen.home.HomeUiState
import me.weishu.kernelsu.ui.screen.home.SystemInfo
import me.weishu.kernelsu.ui.screen.home.getManagerVersion
import me.weishu.kernelsu.ui.util.checkNewVersion
import me.weishu.kernelsu.ui.util.getSELinuxStatusRaw
import me.weishu.kernelsu.ui.util.module.LatestVersionInfo
import me.weishu.kernelsu.ui.util.resolveDeviceName
import me.weishu.kernelsu.ui.util.rootAvailable

class HomeViewModel(
    private val settingsRepo: SettingsRepository = SettingsRepositoryImpl()
) : ViewModel() {

    private companion object {
        const val UPDATE_CHECK_INTERVAL_MILLIS = 60 * 60 * 1_000L
        const val UPDATE_RETRY_INTERVAL_MILLIS = 5 * 60 * 1_000L
    }

    private val prefs = ksuApp.getSharedPreferences("settings", Context.MODE_PRIVATE)
    private val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
        when (key) {
            "enable_official_launcher" -> _uiState.update { it.copy(appName = buildState().appName) }
            "classic_ui" -> _uiState.update { it.copy(classicUi = buildState().classicUi) }
        }
    }

    private val _uiState = MutableStateFlow(buildState(skipRootProbe = true))
    val uiState: StateFlow<HomeUiState> = _uiState.asStateFlow()

    private var updateCheckInProgress = false
    private var nextUpdateCheckAt = 0L
    private var refreshInProgress = false
    private var refreshPending = false

    init {
        prefs.registerOnSharedPreferenceChangeListener(listener)
        refresh()
    }

    override fun onCleared() {
        prefs.unregisterOnSharedPreferenceChangeListener(listener)
        super.onCleared()
    }

    fun refresh() {
        if (refreshInProgress) {
            refreshPending = true
            return
        }
        refreshInProgress = true
        viewModelScope.launch {
            try {
                do {
                    refreshPending = false
                    val baseState = withContext(Dispatchers.IO) { buildState(skipRootProbe = false) }
                    _uiState.update { baseState.copy(latestVersionInfo = it.latestVersionInfo) }
                    if (baseState.checkUpdateEnabled && !updateCheckInProgress &&
                        SystemClock.elapsedRealtime() >= nextUpdateCheckAt
                    ) {
                        updateCheckInProgress = true
                        try {
                            val latestVersionInfo = checkNewVersion()
                            val interval = if (latestVersionInfo.versionCode > 0) {
                                _uiState.update { it.copy(latestVersionInfo = latestVersionInfo) }
                                UPDATE_CHECK_INTERVAL_MILLIS
                            } else {
                                UPDATE_RETRY_INTERVAL_MILLIS
                            }
                            nextUpdateCheckAt = SystemClock.elapsedRealtime() + interval
                        } finally {
                            updateCheckInProgress = false
                        }
                    }
                } while (refreshPending)
            } finally {
                refreshInProgress = false
            }
        }
    }

    private fun buildState(skipRootProbe: Boolean = false): HomeUiState {
        val prefs = ksuApp.getSharedPreferences("settings", Context.MODE_PRIVATE)
        val isOfficial = prefs.getBoolean("enable_official_launcher", false)
        val classicUi = prefs.getBoolean("classic_ui", false)
        val appName = "TycoOn SU"
        val stealthUnlocked = me.weishu.kernelsu.ui.util.StealthRootGate.isUnlocked
        val kernelVersion = getKernelVersion()
        val isManager = stealthUnlocked && Natives.isManager
        val ksuActiveInKernel = runCatching { Natives.version > 0 }.getOrDefault(false)
        val isRootAvailable = if (skipRootProbe || !stealthUnlocked || (ksuActiveInKernel && !isManager)) false else rootAvailable()
        val managerVersion = getManagerVersion(ksuApp)
        val rootKernelInfo = if (!isManager && isRootAvailable) {
            me.weishu.kernelsu.ui.util.getKernelInfoViaRoot()
        } else {
            null
        }
        val ksuVersion = if (isRootAvailable) {
            if (isManager) Natives.version else rootKernelInfo?.version ?: managerVersion.versionCode.toInt()
        } else {
            null
        }
        val kernelUAPIVersion = if (isRootAvailable) {
            if (isManager) Natives.kernelUAPIVersion else rootKernelInfo?.uapiVersion ?: Natives.managerUAPIVersion
        } else {
            null
        }
        val managerUAPIVersion = Natives.managerUAPIVersion
        val lkmMode = ksuVersion?.let {
            if (isManager && kernelVersion.isGKI()) Natives.isLkmMode else true
        }

        return HomeUiState(
            appName = appName,
            classicUi = classicUi,
            kernelVersion = kernelVersion,
            ksuVersion = ksuVersion,
            lkmMode = lkmMode,
            isLkmBundled = lkmMode == true && Natives.isLkmBundled,
            isManager = isManager,
            isManagerPrBuild = BuildConfig.IS_PR_BUILD,
            isKernelPrBuild = stealthUnlocked && Natives.isPrBuild,
            requiresNewKernel = isManager && Natives.managerUAPIVersion > Natives.kernelUAPIVersion,
            requiresNewManager = isManager && Natives.managerUAPIVersion < Natives.kernelUAPIVersion,
            kernelUAPIVersion = kernelUAPIVersion,
            managerUAPIVersion = managerUAPIVersion,
            isRootAvailable = isRootAvailable,
            isSafeMode = stealthUnlocked && Natives.isSafeMode,
            isLateLoadMode = stealthUnlocked && Natives.isLateLoadMode,
            checkUpdateEnabled = stealthUnlocked && settingsRepo.checkUpdate,
            latestVersionInfo = LatestVersionInfo(),
            currentManagerVersionCode = managerVersion.versionCode,
            systemInfo = SystemInfo(
                kernelVersion = Os.uname().release,
                managerVersion = "${managerVersion.versionName} (${managerVersion.versionCode}-${managerUAPIVersion})",
                deviceModel = resolveDeviceName(),
                fingerprint = Build.FINGERPRINT,
                selinuxStatus = getSELinuxStatusRaw(),
                seccompStatus = runCatching {
                    Os.prctl(21 /* PR_GET_SECCOMP */, 0, 0, 0, 0)
                }.getOrDefault(-1),
            ),
            rootProbeReport = if (stealthUnlocked && !skipRootProbe && !isRootAvailable) {
                me.weishu.kernelsu.ui.util.getRootProbeReport()
            } else {
                ""
            },
            stealthUnlocked = stealthUnlocked,
        )
    }
}
