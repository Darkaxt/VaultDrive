package org.cryptomator.cli.fixtures;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.cryptomator.cryptofs.CryptoFileSystemProperties;
import org.cryptomator.cryptofs.CryptoFileSystemProvider;
import org.cryptomator.cryptolib.api.CryptorProvider;
import org.cryptomator.cryptolib.api.Masterkey;
import org.cryptomator.cryptolib.common.MasterkeyFileAccess;
import org.cryptomator.frontend.webdav.WebDavServer;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;

/**
 * Shows a vault as a drive letter through Cryptomator's own WebDAV server and the WebDAV client of
 * Windows, until standard input ends. The vault is created if it does not exist. Cryptomator's mounter
 * is not used because it also changes the user's proxy settings.
 */
final class MountedVault {

    static void run(Path vault, Path drive) throws Exception {
        var random = SecureRandom.getInstanceStrong();
        var access = new MasterkeyFileAccess(new byte[0], new SecureRandom());
        Path keyFile = vault.resolve("masterkey.cryptomator");
        boolean isNew = !Files.exists(keyFile);
        if (isNew) {
            Files.createDirectories(vault);
            try (Masterkey fresh = Masterkey.generate(random)) {
                access.persist(fresh, keyFile, Gen.PASSPHRASE);
            }
        }
        try (Masterkey masterkey = access.load(keyFile, Gen.PASSPHRASE)) {
            CryptoFileSystemProperties props = CryptoFileSystemProperties.cryptoFileSystemProperties()
                    .withKeyLoader(uri -> masterkey.copy())
                    .withCipherCombo(CryptorProvider.Scheme.SIV_GCM)
                    .build();
            if (isNew) {
                CryptoFileSystemProvider.initialize(vault, props, Gen.KEY_ID);
            }
            try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, props)) {
                var server = WebDavServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
                server.start();
                try {
                    var servlet = server.createWebDavServlet(fs.getPath("/"), "/vault");
                    servlet.start();
                    String letter = drive.toString().substring(0, 2);
                    String share = "\\\\localhost@" + servlet.getServletRootUri().getPort() + "\\vault";
                    netUse(letter, share, "/persistent:no");
                    try {
                        System.out.println("MOUNTED");
                        System.out.flush();
                        System.in.readAllBytes();
                    } finally {
                        netUse(letter, "/delete", "/yes");
                        servlet.stop();
                    }
                } finally {
                    server.terminate();
                }
            }
        }
        System.out.println("UNMOUNTED");
    }

    private static void netUse(String... arguments) throws Exception {
        var command = new java.util.ArrayList<>(List.of(System.getenv("SystemRoot") + "\\System32\\net.exe", "use"));
        command.addAll(List.of(arguments));
        var process = new ProcessBuilder(command).redirectErrorStream(true).start();
        process.getOutputStream().close();
        String output = new String(process.getInputStream().readAllBytes());
        if (process.waitFor() != 0) {
            throw new IllegalStateException(String.join(" ", command) + ": " + output.strip());
        }
    }

    private MountedVault() {
    }
}
