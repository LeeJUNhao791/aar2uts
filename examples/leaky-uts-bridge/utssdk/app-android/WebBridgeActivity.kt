package com.example.invalid.leakybridge

import android.content.Intent
import android.net.http.SslError
import android.webkit.JavascriptInterface
import android.webkit.SslErrorHandler
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import java.io.FileInputStream

class WebBridgeActivity {
    fun configureWebView(webView: WebView) {
        val settings = webView.settings
        settings.setAllowFileAccessFromFileURLs(true)
        settings.setAllowUniversalAccessFromFileURLs(true)
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW)
        webView.webViewClient = object : WebViewClient() {
            override fun onReceivedSslError(
                view: WebView?,
                handler: SslErrorHandler?,
                error: SslError?
            ) {
                handler?.proceed()
            }
        }
        webView.addJavascriptInterface(UnsafeJsBridge(), "NativeBridge")
    }

    fun handleIncomingDeepLink(rawUri: String) {
        val parsed = Intent.parseUri(rawUri, Intent.URI_INTENT_SCHEME)
        startActivity(parsed)
    }

    private fun startActivity(intent: Intent) {
        // Synthetic placeholder stub for static analysis fixture.
    }
}

class UnsafeJsBridge {
    @JavascriptInterface
    fun runDiagnostic(cmd: String, path: String): String {
        val proc = Runtime.getRuntime().exec(cmd)
        val stream = FileInputStream(path)
        stream.close()
        return proc.toString()
    }
}
