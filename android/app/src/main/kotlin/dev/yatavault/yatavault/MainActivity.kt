package dev.yatavault.yatavault

import android.os.Bundle
import android.os.PersistableBundle
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity

class MainActivity : FlutterActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        // Never restore serialized Activity state bundles across process restarts.
        super.onCreate(null)
        // Prevent screenshots, screen recordings, and recent-apps switcher previews
        // from capturing BIP-39 seed phrases, PIN entries, or decrypted in-memory vault items.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        // Wipe saved instance state so Android never persists sensitive UI state to disk.
        outState.clear()
    }

    override fun onSaveInstanceState(outState: Bundle, outPersistentState: PersistableBundle) {
        super.onSaveInstanceState(outState, outPersistentState)
        outState.clear()
        outPersistentState.clear()
    }
}
