package eu.bloodmesh;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Base64;

import static org.junit.Assert.*;

public final class EnrollmentTest {
    private static byte[] ticket(int size) {
        byte[] b = new byte[size];
        for (int i = 0; i < size; i++) b[i] = (byte) (i * 7);
        return b;
    }

    private static String code(int size) {
        return "bloodmesh:v1:192.0.2.1:51820:" + Base64.getUrlEncoder().withoutPadding().encodeToString(ticket(size));
    }

    @Test public void aQrCodeHoldsA144ByteTicket() {
        Enrollment qr = Enrollment.parse(code(144));
        assertEquals("192.0.2.1:51820", qr.server);
        assertArrayEquals(ticket(144), qr.ticket);
        for (int size : new int[]{0, 143, 145, 148})
            assertThrows("" + size, IllegalArgumentException.class, () -> Enrollment.parse(code(size)));
    }

    @Test public void aTicketFileHolds144Bytes() throws Exception {
        assertArrayEquals(ticket(144), Enrollment.readTicket(new ByteArrayInputStream(ticket(144))));
        for (int size : new int[]{0, 143, 145, 148})
            assertThrows("" + size, IOException.class, () -> Enrollment.readTicket(new ByteArrayInputStream(ticket(size))));
    }
}
