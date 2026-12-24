package eu.bloodmesh;

import android.app.Activity;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Rect;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.journeyapps.barcodescanner.BarcodeView;

final class ScannerView extends FrameLayout {
    private static final int PAPER = 0xfffff6f5, ROSE = 0xffff9a9f, INK = 0xff150b0f;
    private static final int FULL = LayoutParams.MATCH_PARENT, WRAP = LayoutParams.WRAP_CONTENT;
    final BarcodeView preview;
    final View guides;
    private final TextView heading;
    private final Button image;
    private final ScrollView notice;

    ScannerView(Activity activity, Runnable pickImage) {
        super(activity);
        setBackground(new GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{0xff32141b, INK, 0xff0e090b}));
        setFitsSystemWindows(true);
        preview = new BarcodeView(activity) {
            @Override protected Rect calculateFramingRect(Rect container, Rect surface) {
                Rect frame = super.calculateFramingRect(container, surface);
                // Keep the decode area clear of the header and image action in landscape.
                int side = Math.min(frame.width(), Math.min(frame.height(),
                        Math.max(container.height() / 3, container.height() - dp(168))));
                frame.inset((frame.width() - side) / 2, (frame.height() - side) / 2);
                return frame;
            }
        };
        preview.setUseTextureView(true);
        preview.setMarginFraction(0.16);
        preview.setKeepScreenOn(true);
        addView(preview, FULL, FULL);
        guides = new Guides();
        addView(guides, FULL, FULL);

        LinearLayout controls = new LinearLayout(activity);
        controls.setOrientation(LinearLayout.VERTICAL);
        controls.setGravity(Gravity.CENTER_HORIZONTAL);
        controls.setPadding(dp(20), dp(12), dp(20), dp(20));
        addView(controls, FULL, FULL);
        FrameLayout top = new FrameLayout(activity);
        controls.addView(top, FULL, WRAP);
        Button close = new Button(activity) {
            private final Paint stroke = new Paint(Paint.ANTI_ALIAS_FLAG);
            @Override protected void onDraw(Canvas c) {
                super.onDraw(c);
                stroke.setColor(PAPER);
                stroke.setStrokeWidth(dp(2));
                stroke.setStrokeCap(Paint.Cap.ROUND);
                float x = getWidth() / 2f, y = getHeight() / 2f, d = dp(7);
                c.drawLine(x-d, y-d, x+d, y+d, stroke);
                c.drawLine(x-d, y+d, x+d, y-d, stroke);
            }
        };
        style(close, 0xcc25191e);
        close.setContentDescription("Close scanner");
        close.setOnClickListener(v -> activity.finish());
        top.addView(close, new LayoutParams(dp(48), dp(48), Gravity.START | Gravity.CENTER_VERTICAL));
        heading = label("Scan QR code", 21, PAPER);
        heading.setPadding(dp(54), 0, dp(54), 0);
        top.addView(heading, new LayoutParams(FULL, WRAP, Gravity.CENTER));

        notice = new ScrollView(activity);
        notice.setFillViewport(true);
        controls.addView(notice, new LinearLayout.LayoutParams(FULL, 0, 1));
        image = action("Choose QR image", 0xf02a2024, PAPER, pickImage);
        controls.addView(image, WRAP, WRAP);
        viewfinder();
    }

    void viewfinder() {
        notice.setVisibility(INVISIBLE);
        preview.setVisibility(VISIBLE);
        heading.setVisibility(VISIBLE);
        image.setVisibility(VISIBLE);
        guides.setVisibility(VISIBLE);
    }

    void message(String title, String detail, String action, Runnable tap) {
        preview.setVisibility(INVISIBLE);
        guides.setVisibility(INVISIBLE);
        heading.setVisibility(INVISIBLE);
        image.setVisibility(tap == null ? GONE : VISIBLE);
        notice.removeAllViews();
        LinearLayout body = new LinearLayout(getContext());
        body.setGravity(Gravity.CENTER);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(12), dp(16), dp(12), dp(24));
        body.addView(label(title, 28, PAPER));
        if (detail != null) {
            TextView subtitle = label(detail, 16, 0xffd5c1c5);
            subtitle.setMaxWidth(dp(330));
            subtitle.setPadding(0, dp(12), 0, dp(26));
            body.addView(subtitle);
        }
        if (tap != null) body.addView(action(action, ROSE, INK, tap));
        notice.addView(body, FULL, WRAP);
        notice.setVisibility(VISIBLE);
        notice.setAccessibilityLiveRegion(ACCESSIBILITY_LIVE_REGION_POLITE);
    }

    private TextView label(String text, int size, int color) {
        TextView view = new TextView(getContext());
        view.setText(text);
        view.setTextColor(color);
        view.setTextSize(size);
        view.setGravity(Gravity.CENTER);
        if (size > 16) {
            view.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            view.setLetterSpacing(-0.025f);
            view.setAccessibilityHeading(true);
        }
        return view;
    }

    private void style(Button button, int color) {
        GradientDrawable fill = new GradientDrawable();
        fill.setCornerRadius(dp(40));
        fill.setColor(color);
        fill.setStroke(dp(1), 0x22ffffff);
        button.setBackground(new RippleDrawable(ColorStateList.valueOf(0x35ffffff), fill, null));
        button.setStateListAnimator(null);
    }

    private Button action(String title, int color, int text, Runnable tap) {
        Button button = new Button(getContext());
        style(button, color);
        button.setAllCaps(false);
        button.setText(title);
        button.setTextSize(16);
        button.setTextColor(text);
        button.setMinHeight(dp(52));
        button.setPadding(dp(24), dp(12), dp(24), dp(12));
        button.setOnClickListener(v -> tap.run());
        return button;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private final class Guides extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path mask = new Path(), corner = new Path();
        private final RectF frame = new RectF();

        Guides() { super(ScannerView.this.getContext()); }

        @Override protected void onDraw(Canvas c) {
            Rect area = preview.getFramingRect();
            if (area == null) return;
            frame.set(area);
            float r = Math.min(dp(24), frame.width() / 6f);
            mask.rewind();
            mask.setFillType(Path.FillType.EVEN_ODD);
            mask.addRect(0, 0, getWidth(), getHeight(), Path.Direction.CW);
            mask.addRoundRect(frame, r, r, Path.Direction.CW);
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(0xa510060b);
            c.drawPath(mask, paint);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(dp(3));
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setColor(ROSE);
            corner.rewind();
            corner.moveTo(0, r * 2);
            corner.lineTo(0, r);
            corner.arcTo(0, 0, 2*r, 2*r, 180, 90, false);
            corner.lineTo(r * 2, 0);
            for (int i = 0; i < 4; i++) {
                c.save();
                c.translate(i % 2 == 0 ? frame.left : frame.right, i < 2 ? frame.top : frame.bottom);
                c.scale(i % 2 == 0 ? 1 : -1, i < 2 ? 1 : -1);
                c.drawPath(corner, paint);
                c.restore();
            }
        }
    }
}