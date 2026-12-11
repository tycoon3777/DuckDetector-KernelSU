package me.weishu.kernelsu.ui.component

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import me.weishu.kernelsu.Natives
import me.weishu.kernelsu.ui.util.StealthRootGate

@Composable
fun KsuIsValid(
    content: @Composable () -> Unit
) {
    val stealthUnlocked by StealthRootGate.unlocked.collectAsStateWithLifecycle()
    val isManager = Natives.isManager
    val ksuVersion = if (stealthUnlocked && isManager) Natives.version else null

    if (ksuVersion != null) {
        content()
    }
}
