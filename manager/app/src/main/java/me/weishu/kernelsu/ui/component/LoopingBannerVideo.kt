package me.weishu.kernelsu.ui.component

import android.graphics.Matrix
import android.graphics.SurfaceTexture
import android.media.AudioAttributes
import android.media.MediaPlayer
import android.view.Surface
import android.view.TextureView
import androidx.annotation.RawRes
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalInspectionMode
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import me.weishu.kernelsu.R

private fun applyCenterCropMatrix(textureView: TextureView, videoWidth: Int, videoHeight: Int) {
    val viewWidth = textureView.width
    val viewHeight = textureView.height
    if (videoWidth <= 0 || videoHeight <= 0 || viewWidth <= 0 || viewHeight <= 0) return

    val sx = viewWidth.toFloat() / videoWidth.toFloat()
    val sy = viewHeight.toFloat() / videoHeight.toFloat()
    val maxScale = maxOf(sx, sy)
    val scaledW = maxScale / sx
    val scaledH = maxScale / sy

    val matrix = Matrix()
    matrix.setScale(scaledW, scaledH, viewWidth / 2f, viewHeight / 2f)
    textureView.setTransform(matrix)
}

@Composable
fun LoopingBannerVideo(
    modifier: Modifier = Modifier,
    @RawRes videoRes: Int = R.raw.home_bg_video,
    muted: Boolean = true,
) {
    Box(modifier = modifier) {
        Image(
            painter = painterResource(R.drawable.home_tycoon_banner),
            contentDescription = null,
            contentScale = ContentScale.Crop,
            modifier = Modifier.fillMaxSize(),
        )

        if (LocalInspectionMode.current) {
            return@Box
        }

        val lifecycleOwner = LocalLifecycleOwner.current
        val holder = remember {
            object {
                var player: MediaPlayer? = null
                var surface: Surface? = null
                var prepared = false
                var videoW = 0
                var videoH = 0
            }
        }

        DisposableEffect(lifecycleOwner) {
            val observer = LifecycleEventObserver { _, event ->
                when (event) {
                    Lifecycle.Event.ON_RESUME -> {
                        if (holder.prepared) {
                            runCatching { holder.player?.start() }
                        }
                    }
                    Lifecycle.Event.ON_PAUSE -> {
                        runCatching {
                            if (holder.player?.isPlaying == true) {
                                holder.player?.pause()
                            }
                        }
                    }
                    else -> Unit
                }
            }
            lifecycleOwner.lifecycle.addObserver(observer)
            onDispose {
                lifecycleOwner.lifecycle.removeObserver(observer)
                runCatching { holder.player?.release() }
                runCatching { holder.surface?.release() }
                holder.player = null
                holder.surface = null
                holder.prepared = false
            }
        }

        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                TextureView(ctx).apply {
                    isOpaque = false
                    surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                        override fun onSurfaceTextureAvailable(st: SurfaceTexture, width: Int, height: Int) {
                            runCatching {
                                holder.player?.release()
                                holder.surface?.release()
                                holder.prepared = false

                                val surface = Surface(st)
                                val mp = MediaPlayer()
                                holder.surface = surface
                                holder.player = mp

                                val afd = ctx.resources.openRawResourceFd(videoRes)
                                mp.setDataSource(afd.fileDescriptor, afd.startOffset, afd.length)
                                afd.close()
                                mp.setSurface(surface)
                                mp.isLooping = true
                                if (!muted) {
                                    mp.setAudioAttributes(
                                        AudioAttributes.Builder()
                                            .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                                            .setUsage(AudioAttributes.USAGE_MEDIA)
                                            .build()
                                    )
                                    mp.setVolume(1f, 1f)
                                } else {
                                    mp.setVolume(0f, 0f)
                                }
                                mp.setOnVideoSizeChangedListener { _, vw, vh ->
                                    holder.videoW = vw
                                    holder.videoH = vh
                                    applyCenterCropMatrix(this@apply, vw, vh)
                                }
                                mp.setOnPreparedListener { player ->
                                    holder.prepared = true
                                    holder.videoW = player.videoWidth
                                    holder.videoH = player.videoHeight
                                    applyCenterCropMatrix(this@apply, player.videoWidth, player.videoHeight)
                                    player.start()
                                }
                                mp.prepareAsync()
                            }
                        }

                        override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, width: Int, height: Int) {
                            applyCenterCropMatrix(this@apply, holder.videoW, holder.videoH)
                        }

                        override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                            holder.prepared = false
                            runCatching { holder.player?.release() }
                            runCatching { holder.surface?.release() }
                            holder.player = null
                            holder.surface = null
                            return true
                        }

                        override fun onSurfaceTextureUpdated(st: SurfaceTexture) = Unit
                    }
                }
            },
        )
    }
}
