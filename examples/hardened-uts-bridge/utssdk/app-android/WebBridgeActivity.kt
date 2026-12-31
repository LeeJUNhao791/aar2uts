package com.example.invalid.hardenedbridge

import android.content.Intent
import android.net.http.SslError
import android.webkit.JavascriptInterface
import android.webkit.SslErrorHandler
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import java.io.FileInputStream

class WebBridgeActivity {
    private val allowedOrigins = setOf("https://safe.example.invalid")

    fun configureWebView(webView: WebView) {
        val settings = webView.settings
        settings.setAllowFileAccessFromFileURLs(false)
        settings.setAllowUniversalAccessFromFileURLs(false)
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW)
        webView.webViewClient = object : WebViewClient() {
            override fun onReceivedSslError(
                view: WebView?,
                handler: SslErrorHandler?,
                error: SslError?
            ) {
                handler?.cancel()
            }
        }
        webView.addJavascriptInterface(HardenedJsBridge(allowedOrigins), "NativeBridge")
    }

    fun handleIncomingDeepLink(rawUri: String) {
        val parsed = Intent.parseUri(rawUri, Intent.URI_INTENT_SCHEME)
        parsed.setComponent(null)
        parsed.setSelector(null)
        val resolved = parsed.resolveActivity(packageManager)
        if (resolved != null && resolved.packageName == "com.example.invalid.hardenedbridge") {
            startActivity(parsed)
        }
    }

    private fun startActivity(intent: Intent) {
        // Synthetic placeholder stub for static analysis fixture.
    }
}

class HardenedJsBridge(private val allowedOrigins: Set<String>) {
    private fun isAllowedOrigin(origin: String): Boolean = origin in allowedOrigins

    @JavascriptInterface
    fun readCachedToken(origin: String, name: String): String {
        if (!isAllowedOrigin(origin)) {
            return ""
        }
        val safeRoot = "/data/user/0/com.example.invalid.hardenedbridge/files/tokens/"
        val candidate = java.io.File(safeRoot, name)
        if (!candidate.canonicalPath.startsWith(safeRoot) || name.contains("..")) {
            return ""
        }
        val stream = FileInputStream(candidate)
        stream.close()
        return "ok"
    }
}
