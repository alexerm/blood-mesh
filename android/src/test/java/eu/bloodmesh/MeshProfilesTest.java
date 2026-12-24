package eu.bloodmesh;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.nio.file.Files;

import static org.junit.Assert.*;

public final class MeshProfilesTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();

    @Test public void addingAndReopeningLeavesLegacyAndOtherKeysAlone() throws Exception {
        File root = temp.newFolder();
        MeshProfiles original = new MeshProfiles(root, "");
        assertEquals(root, original.home);
        assertEquals("mesh", original.preferenceName);
        MeshProfiles second = MeshProfiles.create(root);
        MeshProfiles third = MeshProfiles.create(root);
        assertNotEquals(original.preferenceName, second.preferenceName);
        assertNotEquals(second.preferenceName, third.preferenceName);
        assertNotEquals(second.home, third.home);
        for (String item : new String[]{"invite", "device/device.key", "personal/device.key", "pending/device.key"}) {
            File old = new File(original.home, item);
            File current = new File(second.home, item);
            Files.createDirectories(old.getParentFile().toPath());
            Files.createDirectories(current.getParentFile().toPath());
            Files.write(old.toPath(), new byte[]{1});
            Files.write(current.toPath(), new byte[]{2});
            MeshProfiles reopened = new MeshProfiles(root, second.id);
            assertEquals(second.preferenceName, reopened.preferenceName);
            assertArrayEquals(new byte[]{2}, Files.readAllBytes(new File(reopened.home, item).toPath()));
            Files.delete(current.toPath());
            assertArrayEquals(new byte[]{1}, Files.readAllBytes(old.toPath()));
        }
    }

    @Test public void meshNamesAndPathsAreNeverDirectoryIds() throws Exception {
        File root = temp.newFolder();
        for (String bad : new String[]{"../device", "personal", "home.mesh", "a/b"})
            assertThrows(IllegalArgumentException.class, () -> new MeshProfiles(root, bad));
    }
}