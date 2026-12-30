package eu.bloodmesh;

import android.app.Activity;
import android.Manifest;
import android.content.pm.PackageManager;
import android.provider.Settings;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.Uri;
import android.os.Bundle;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import com.journeyapps.barcodescanner.BarcodeView;
import com.journeyapps.barcodescanner.CameraPreview;
import com.journeyapps.barcodescanner.DefaultDecoderFactory;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

public final class Enrollment {
    /** The size of the file that `mesh ticket` writes. */
    static final int TICKET_BYTES = 144;
    private static final int REQUEST = 0x424d;
    private static final String TEXT = "eu.bloodmesh.enrollment.TEXT";
    public final String server;
    public final byte[] ticket;

    final Policy policy;

    private Enrollment(String server, byte[] ticket, Policy policy) {
        this.server = server;
        this.ticket = ticket;
        this.policy = policy;
    }

    public static void scan(Activity activity) {
        activity.startActivityForResult(new Intent(activity, ScannerActivity.class), REQUEST);
    }

    public static boolean handles(int request) {
        return request == REQUEST;
    }

    public static Enrollment result(int request, int result, Intent data) {
        if (!handles(request)) throw new IllegalArgumentException("Unexpected enrollment request");
        if (result == Activity.RESULT_CANCELED) return null;
        if (result != Activity.RESULT_OK || data == null) {
            throw new IllegalArgumentException("Invalid enrollment result");
        }
        return parse(data.getStringExtra(TEXT));
    }

    /** Reads a whole ticket file and refuses any other size. */
    static byte[] readTicket(InputStream in) throws IOException {
        byte[] bytes = new byte[TICKET_BYTES + 1];
        int n = 0, got;
        while (n < bytes.length && (got = in.read(bytes, n, bytes.length-n)) > 0) n += got;
        if (n != TICKET_BYTES) throw new IOException("Invalid ticket size");
        return Arrays.copyOf(bytes, n);
    }

    static Enrollment parse(String text) {
        if (text == null) throw new IllegalArgumentException("Invalid enrollment QR code");
        if (text.startsWith(Policy.PREFIX)) return new Enrollment(null,null,Policy.parse(text));
        String[] parts = text.split(":", -1);
        if (parts.length != 5 || !parts[0].equals("bloodmesh") || !parts[1].equals("v1")) {
            throw new IllegalArgumentException("Invalid enrollment QR code");
        }
        String[] octets = parts[2].split("\\.", -1);
        if (octets.length != 4) throw new IllegalArgumentException("Invalid IPv4 address");
        for (String octet : octets) {
            if (!decimal(octet, 3) || (octet.length() > 1 && octet.charAt(0) == '0')
                    || Integer.parseInt(octet) > 255) {
                throw new IllegalArgumentException("Invalid IPv4 address");
            }
        }
        if (!decimal(parts[3], 5) || Integer.parseInt(parts[3]) < 1
                || Integer.parseInt(parts[3]) > 65535) {
            throw new IllegalArgumentException("Invalid port");
        }
        if (parts[4].length() != TICKET_BYTES / 3 * 4) throw new IllegalArgumentException("Invalid enrollment ticket");
        byte[] ticket;
        try {
            ticket = Base64.getUrlDecoder().decode(parts[4]);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid enrollment ticket");
        }
        if (ticket.length != TICKET_BYTES || !Base64.getUrlEncoder().withoutPadding()
                .encodeToString(ticket).equals(parts[4])) {
            throw new IllegalArgumentException("Invalid enrollment ticket");
        }
        return new Enrollment(parts[2] + ":" + parts[3], ticket, null);
    }

    private static boolean decimal(String value, int maxLength) {
        if (value.isEmpty() || value.length() > maxLength) return false;
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) < '0' || value.charAt(i) > '9') return false;
        }
        return true;
    }

    public static final class ScannerActivity extends Activity {
        private static final int IMAGE = 1;
        private static final int CAMERA = 2;
        private boolean scanning, waiting, requesting, resumed;
        private Uri imageUri;
        private Sheet chooser;
        private ScannerView screen;
        private BarcodeView preview;

        @Override public void onCreate(Bundle state) {
            super.onCreate(state);
            if (state != null) {
                waiting = state.getBoolean("waiting");
                scanning = state.getBoolean("scanning");
                requesting = state.getBoolean("requesting");
                String uri = state.getString("imageUri");
                if (uri != null) {
                    imageUri = Uri.parse(uri);
                    decodeImage();
                    return;
                }
                if (scanning) showCamera();
                if (scanning || waiting) return;
            }
            chooser = new Sheet(this, "Add network");
            chooser.option("qr", "Scan QR code", "Use the camera", () -> {
                chooser.dismiss();
                showCamera();
                if (granted()) startCamera();
                else requestCamera();
            });
            chooser.option("image", "Choose QR image", "Open a saved invitation", () -> {
                chooser.dismiss();
                pickImage();
            });
            chooser.onCancel(this::finish);
            chooser.show();
        }

        private void showCamera() {
            scanning = true;
            screen = new ScannerView(this, this::pickImage);
            setContentView(screen);
            preview = screen.preview;
            preview.setDecoderFactory(new DefaultDecoderFactory(Collections.singleton(BarcodeFormat.QR_CODE)));
            preview.addStateListener(new CameraPreview.StateListener() {
                public void previewSized() { screen.guides.invalidate(); }
                public void previewStarted() {}
                public void previewStopped() {}
                public void cameraClosed() {}
                public void cameraError(Exception e) {
                    if (resumed && !waiting && imageUri == null && !isFinishing()) {
                        screen.message("Camera unavailable", "Close other camera apps or choose a saved QR image.",
                                "Try again", ScannerActivity.this::startCamera);
                    }
                }
            });
        }

        private boolean granted() {
            return checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED;
        }

        private void requestCamera() {
            requesting = true;
            requestPermissions(new String[]{Manifest.permission.CAMERA}, CAMERA);
        }

        @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
            super.onRequestPermissionsResult(code, permissions, results);
            if (code == CAMERA) {
                requesting = false;
                startCamera();
            }
        }

        private void startCamera() {
            if (!resumed || !scanning || requesting || waiting || imageUri != null || isFinishing()) return;
            if (!granted()) {
                boolean retry = shouldShowRequestPermissionRationale(Manifest.permission.CAMERA);
                screen.message("Camera access", "Allow camera access to scan an invitation, or choose a saved QR image.",
                        retry ? "Allow camera" : "Open settings", retry ? this::requestCamera :
                                () -> startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                        Uri.fromParts("package", getPackageName(), null))));
                return;
            }
            screen.viewfinder();
            preview.resume();
            preview.decodeSingle(result -> {
                if (resumed && !waiting && imageUri == null && !isFinishing()) finishWithText(result.getText());
            });
        }

        @Override protected void onResume() {
            super.onResume();
            resumed = true;
            startCamera();
        }

        @Override protected void onPause() {
            resumed = false;
            if (preview != null) {
                preview.stopDecoding();
                preview.pause();
            }
            super.onPause();
        }

        @Override protected void onDestroy() {
            if (chooser != null) chooser.dismiss();
            super.onDestroy();
        }

        private void pickImage() {
            waiting = true;
            Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("image/*");
            try {
                startActivityForResult(picker, IMAGE);
            } catch (android.content.ActivityNotFoundException e) {
                finishInvalid();
            }
        }

        @Override protected void onSaveInstanceState(Bundle state) {
            super.onSaveInstanceState(state);
            state.putBoolean("waiting", waiting);
            state.putBoolean("scanning", scanning);
            state.putBoolean("requesting", requesting);
            if (imageUri != null) state.putString("imageUri", imageUri.toString());
        }

        @Override protected void onActivityResult(int request, int result, Intent data) {
            super.onActivityResult(request, result, data);
            if (request != IMAGE) return;
            waiting = false;
            if (result == RESULT_CANCELED) {
                if (!scanning) finish();
                return;
            }
            imageUri = data == null ? null : data.getData();
            if (result != RESULT_OK || imageUri == null) finishInvalid();
            else decodeImage();
        }

        private void decodeImage() {
            if (screen == null) {
                screen = new ScannerView(this, this::pickImage);
                setContentView(screen);
            }
            screen.message("Reading QR image", null, null, null);
            Uri uri = imageUri;
            new Thread(() -> {
                String text = readImage(uri);
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) finishWithText(text);
                });
            }, "enrollment-qr").start();
        }

        private String readImage(Uri uri) {
            Bitmap bitmap = null;
            try {
                BitmapFactory.Options options = new BitmapFactory.Options();
                options.inJustDecodeBounds = true;
                try (InputStream input = getContentResolver().openInputStream(uri)) {
                    if (input == null) return null;
                    BitmapFactory.decodeStream(input, null, options);
                }
                if (options.outWidth <= 0 || options.outHeight <= 0) return null;
                options.inSampleSize = 1;
                while (options.outWidth / options.inSampleSize > 4096
                        || options.outHeight / options.inSampleSize > 4096) {
                    options.inSampleSize *= 2;
                }
                options.inJustDecodeBounds = false;
                try (InputStream input = getContentResolver().openInputStream(uri)) {
                    if (input == null) return null;
                    bitmap = BitmapFactory.decodeStream(input, null, options);
                }
                if (bitmap == null) return null;
                int width = bitmap.getWidth(), height = bitmap.getHeight();
                int[] pixels = new int[width * height];
                bitmap.getPixels(pixels, 0, width, 0, 0, width, height);
                BinaryBitmap image = new BinaryBitmap(new HybridBinarizer(
                        new RGBLuminanceSource(width, height, pixels)));
                Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
                hints.put(DecodeHintType.POSSIBLE_FORMATS, Collections.singletonList(BarcodeFormat.QR_CODE));
                hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
                return new MultiFormatReader().decode(image, hints).getText();
            } catch (Exception e) {
                return null;
            } finally {
                if (bitmap != null) bitmap.recycle();
            }
        }

        private void finishInvalid() {
            finishWithText(null);
        }

        private void finishWithText(String text) {
            Intent result = new Intent();
            if (text != null) result.putExtra(TEXT, text);
            setResult(RESULT_OK, result);
            finish();
        }
    }
}