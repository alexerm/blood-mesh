package eu.bloodmesh;

import org.junit.Test;

import java.io.IOException;

import static org.junit.Assert.*;

public final class MeshAddressesTest {
    private static final String STATUS = "{\"network\":\"home\",\"name\":\"phone\",\"address\":\"10.193.4.7\","
            + "\"address6\":\"fd12:3456:789a:1:2:3:4:407\",\"range\":\"10.193.0.0/16\",\"mesh_range\":\"fd12:3456:789a::/48\","
            + "\"version\":7,\"server_connected\":false,\"exit\":null,\"exit_blocked\":false,\"peers\":[{\"name\":\"nas\","
            + "\"address\":\"10.193.0.3\",\"address6\":\"fd12:3456:789a::3\",\"path\":\"relay\",\"segments\":\"main\",\"ports\":\"all\"}],"
            + "\"routes\":[]}";

    @Test public void joinPrintsAnIpv6Address() throws Exception {
        assertEquals("fd12:3456:789a:1:2:3:4:5", MeshAddresses.joined("phone is fd12:3456:789a:1:2:3:4:5"));
        assertEquals("fd12:3456:789a::5", MeshAddresses.joined("is is fd12:3456:789a::5"));
        for (String bad : new String[]{null, "", "phone", "phone is ", "phone is 10.77.0.2", "phone is fd12::1::2",
                "phone is fd12:3456", "phone is fe80::1", "phone is fd12::1%wlan0", "phone is fd12::1, for IPv4 programs 10.1.0.2"})
            assertThrows(String.valueOf(bad), IOException.class, () -> MeshAddresses.joined(bad));
    }

    @Test public void statusGivesTheVpnItsAddressesAndRoutes() throws Exception {
        MeshAddresses own = MeshAddresses.parse(STATUS);
        assertEquals("fd12:3456:789a:1:2:3:4:407", own.mesh);
        assertEquals("fd12:3456:789a::", own.meshNet);
        assertEquals("10.193.4.7", own.standIn);
        assertEquals("10.193.0.0", own.standInNet);
        assertEquals("10.193.255.253", own.resolver());
    }

    @Test public void otherStatusTextIsRefused() {
        for (String bad : new String[]{null, "", "mesh up is not running", "{}",
                STATUS.replace("\"address6\":\"fd12:3456:789a:1:2:3:4:407\",", ""),
                STATUS.replace("fd12:3456:789a:1:2:3:4:407", "10.77.0.2"),
                STATUS.replace("::/48", "::/64"), STATUS.replace("0.0/16", "0.0/24"),
                STATUS.replace("10.193.4.7", "10.194.4.7"), STATUS.replace("10.193.4.7", "10.193.4.700")})
            assertThrows(String.valueOf(bad), IOException.class, () -> MeshAddresses.parse(bad));
    }

    @Test public void onlyAPhoneThatJoinedWithAnIpv4AddressMustEnrollAgain() {
        assertTrue(MeshProfiles.outdated(true, "10.77.0.2"));
        assertTrue(MeshProfiles.outdated(true, ""));
        assertFalse(MeshProfiles.outdated(true, "fd12:3456:789a::5"));
        assertFalse(MeshProfiles.outdated(false, ""));
    }
}
