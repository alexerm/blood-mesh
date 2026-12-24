package eu.bloodmesh;

import android.animation.ValueAnimator;
import android.annotation.SuppressLint;
import android.content.Context;
import android.graphics.Color;
import android.view.MotionEvent;
import android.webkit.*;
import android.widget.FrameLayout;
import java.io.*;
import java.nio.charset.StandardCharsets;

final class LiquidView extends FrameLayout {
    private WebView surface;
    private boolean ready, connected, resumed;

    @SuppressLint("SetJavaScriptEnabled")
    LiquidView(Context context) {
        super(context);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
        if (WebView.getCurrentWebViewPackage() == null) return;
        surface = new WebView(context);
        surface.setBackgroundColor(Color.TRANSPARENT);
        surface.setVerticalScrollBarEnabled(false);
        surface.setHorizontalScrollBarEnabled(false);
        surface.setOverScrollMode(OVER_SCROLL_NEVER);
        WebSettings settings = surface.getSettings();
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setBlockNetworkLoads(true);
        settings.setJavaScriptEnabled(true);
        surface.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest request) {
                return true;
            }
            @Override public void onPageFinished(WebView v, String url) {
                if (surface != v || ready) return;
                ready = true;
                v.evaluateJavascript("window.motion=createLiquid(" + (connected ? 1 : 0) + ")", null);
                refresh();
            }
            @Override public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail detail) {
                dispose();
                return true;
            }
        });
        addView(surface);
        // Only bundled scripts execute. There is no bridge to app or VPN data.
        String page = "<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'>"
                + "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
                + "script-src 'unsafe-inline'; style-src 'unsafe-inline'\">"
                + "<style>body{margin:0;overflow:hidden;background:radial-gradient(ellipse,#49030d,transparent 71%)}"
                + "canvas{display:block;width:100%;touch-action:none}</style>"
                + "<canvas width=480 height=316></canvas><script>"
                + asset("liquid-solver.js") + "\n" + asset("liquid.js") + "</script>";
        surface.loadDataWithBaseURL(null, page, "text/html", "UTF-8", null);
    }

    private String asset(String name) {
        try (InputStream input = getContext().getAssets().open(name);
             ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int count;
            while ((count = input.read(buffer)) != -1) bytes.write(buffer, 0, count);
            return bytes.toString(StandardCharsets.UTF_8.name());
        } catch (IOException e) {
            throw new IllegalStateException(name, e);
        }
    }

    @Override protected void onMeasure(int width, int height) {
        int pixels = MeasureSpec.getSize(width);
        super.onMeasure(width, MeasureSpec.makeMeasureSpec(surface == null ? 0 : pixels*316/480,
                MeasureSpec.EXACTLY));
    }

    @Override public boolean dispatchTouchEvent(MotionEvent event) {
        if (event.getActionMasked() == MotionEvent.ACTION_DOWN)
            getParent().requestDisallowInterceptTouchEvent(true);
        return super.dispatchTouchEvent(event);
    }

    void setConnected(boolean value) {
        if (connected == value) return;
        connected = value;
        refresh();
    }

    private void refresh() {
        if (!ready) return;
        boolean animate = resumed && ValueAnimator.areAnimatorsEnabled();
        surface.evaluateJavascript("motion.update(" + connected + "," + animate + ")", null);
    }

    void resume() {
        resumed = true;
        if (surface != null) surface.onResume();
        refresh();
    }

    void pause() {
        resumed = false;
        refresh();
        if (surface != null) surface.onPause();
    }

    void dispose() {
        if (surface == null) return;
        ready = false;
        removeView(surface);
        surface.destroy();
        surface = null;
    }
}
