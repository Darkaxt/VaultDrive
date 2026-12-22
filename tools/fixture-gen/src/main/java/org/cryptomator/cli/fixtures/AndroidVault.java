package org.cryptomator.cli.fixtures;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.google.common.io.BaseEncoding;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import org.cryptomator.cryptofs.CryptoFileSystem;
import org.cryptomator.cryptofs.CryptoFileSystemProperties;
import org.cryptomator.cryptofs.CryptoFileSystemProvider;
import org.cryptomator.cryptolib.api.Cryptor;
import org.cryptomator.cryptolib.api.CryptorProvider;
import org.cryptomator.cryptolib.api.FileHeader;
import org.cryptomator.cryptolib.api.Masterkey;
import org.cryptomator.cryptolib.common.MasterkeyFileAccess;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.WritableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Writes a vault the way Cryptomator for Android 3.2.0 does.
 * Ported from https://github.com/cryptomator/android at e2c9ee1fec5ddef9a01777998aa9b2d83ef25d51
 * (MasterkeyCryptoCloudProvider, VaultConfig, CryptoImplDecorator, CryptoImplVaultFormat7), with local folders in place
 * of the cloud. The app pins cryptolib 2.2.0, whose EncryptingWritableByteChannel is ported below because later
 * versions end files differently; names, headers and chunks are encrypted alike in 2.2.0 and the version used here.
 * What differs from a vault made by cryptofs: the root's content folder has no dirid.c9r, and every file is written in
 * one go as a stream.
 */
final class AndroidVault {

    static final String NAME = "android_3_2_0";
    private static final int SHORTENING_THRESHOLD = 220;
    private static final BaseEncoding BASE64URL = BaseEncoding.base64Url();

    private final Path vault;
    private final Cryptor cryptor;
    private final List<Map<String, Object>> expected = new ArrayList<>();

    private AndroidVault(Path vault, Cryptor cryptor) {
        this.vault = vault;
        this.cryptor = cryptor;
    }

    /** A folder as the app knows it: its cleartext path and the ID in its dir file. */
    private record Folder(String path, String dirId) {}

    static void generate(Path out) throws Exception {
        Path vault = out.resolve(NAME);
        if (Files.exists(vault)) {
            Gen.deleteRecursively(vault);
        }
        Files.createDirectories(vault);
        byte[] raw = MessageDigest.getInstance("SHA-512").digest(NAME.getBytes(StandardCharsets.UTF_8));
        var gson = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
        try (Masterkey masterkey = new Masterkey(raw)) {
            // MasterkeyCryptoCloudProvider.create: masterkey, vault config, root folder
            var masterkeyFile = new ByteArrayOutputStream();
            new MasterkeyFileAccess(new byte[0], new SecureRandom()).persist(masterkey, masterkeyFile, Gen.PASSPHRASE, 999);
            Files.write(vault.resolve("masterkey.cryptomator"), masterkeyFile.toByteArray());
            String token = JWT.create()
                    .withKeyId(Gen.KEY_ID.toString())
                    .withJWTId(UUID.randomUUID().toString())
                    .withClaim("format", 8)
                    .withClaim("cipherCombo", CryptorProvider.Scheme.SIV_GCM.name())
                    .withClaim("shorteningThreshold", SHORTENING_THRESHOLD)
                    .sign(Algorithm.HMAC256(masterkey.getEncoded()));
            Files.writeString(vault.resolve("vault.cryptomator"), token);
            try (Cryptor cryptor = CryptorProvider.forScheme(CryptorProvider.Scheme.SIV_GCM).provide(masterkey.copy(), new SecureRandom())) {
                var android = new AndroidVault(vault, cryptor);
                Folder root = new Folder("", "");
                Files.createDirectories(android.contentDir(root));
                android.populate(root);

                // the real cryptofs has to read the same tree, or this port is wrong
                List<Map<String, Object>> actual = readWithCryptofs(vault, masterkey);
                var actualByPath = Gen.byPath(gson.toJsonTree(actual).getAsJsonArray());
                JsonArray expected = gson.toJsonTree(android.expected).getAsJsonArray();
                if (!actualByPath.equals(Gen.byPath(expected))) {
                    throw new IllegalStateException("cryptofs reads " + actualByPath + ", expected " + expected);
                }

                Map<String, Object> meta = new LinkedHashMap<>();
                meta.put("name", NAME);
                meta.put("kind", "clean");
                meta.put("cipherCombo", CryptorProvider.Scheme.SIV_GCM.name());
                meta.put("shorteningThreshold", SHORTENING_THRESHOLD);
                meta.put("passphrase", Gen.PASSPHRASE);
                meta.put("masterkeyHex", Gen.HEX.formatHex(raw));
                Files.writeString(vault.resolve("fixture.json"), gson.toJson(meta) + "\n");
                Files.writeString(vault.resolve("expected.json"), gson.toJson(expected) + "\n");
            }
        }
    }

    private void populate(Folder root) throws Exception {
        for (int size : new int[]{0, 1, 32767, 32768, 32769, 65536, 100000}) {
            byte[] data = new byte[size];
            for (int i = 0; i < size; i++) data[i] = (byte) (i * 7);
            write(root, "size-" + size + ".bin", data);
        }
        write(root, "Gr\u00fc\u00dfe \ud83d\ude80.txt", "nfc\n".getBytes(StandardCharsets.UTF_8));
        // No decomposed names: the app encrypts names as they come, and cryptofs, which looks for the NFC name, lists
        // such a file but cannot open it.
        write(root, "a".repeat(200) + ".jpg", "long name\n".getBytes(StandardCharsets.UTF_8));
        Folder camera = create(create(root, "Pictures"), "Camera");
        write(camera, "20261223_101500.jpg", "photo\n".getBytes(StandardCharsets.UTF_8));
        Folder longFolder = create(root, "d".repeat(200));
        write(longFolder, "inner.txt", "inside\n".getBytes(StandardCharsets.UTF_8));
        create(root, "empty folder");
    }

    /** CryptoImplVaultFormat7.create */
    private Folder create(Folder parent, String name) throws Exception {
        Path dirFile = contentDir(parent).resolve(encryptName(parent, name)).resolve("dir.c9r");
        Folder folder = new Folder(parent.path() + "/" + name, UUID.randomUUID().toString());
        byte[] dirId = folder.dirId().getBytes(StandardCharsets.UTF_8);
        Files.createDirectories(contentDir(folder));
        Files.createDirectories(dirFile.getParent());
        Files.write(dirFile, dirId);
        Files.write(contentDir(folder).resolve("dirid.c9r"), encrypt(dirId));
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("path", folder.path());
        entry.put("type", "dir");
        expected.add(entry);
        return folder;
    }

    /** CryptoImplVaultFormat7.write: writeShortNameFile and writeLongFile */
    private void write(Folder parent, String name, byte[] data) throws Exception {
        Path node = contentDir(parent).resolve(encryptName(parent, name));
        Files.write(node.toString().endsWith(".c9s") ? node.resolve("contents.c9r") : node, encrypt(data));
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("path", parent.path() + "/" + name);
        entry.put("type", "file");
        entry.put("size", data.length);
        entry.put("sha256", Gen.sha256(data));
        expected.add(entry);
    }

    /** The read loop of writeShortNameFile and writeLongFile. */
    private byte[] encrypt(byte[] data) throws IOException {
        var out = new ByteArrayOutputStream();
        try (InputStream stream = new ByteArrayInputStream(data);
             var channel = new EncryptingChannel(Channels.newChannel(out), cryptor)) {
            ByteBuffer buff = ByteBuffer.allocate(cryptor.fileContentCryptor().cleartextChunkSize());
            int read;
            while ((read = stream.read(buff.array())) > 0) {
                buff.limit(read);
                channel.write(buff);
                buff.flip();
            }
        }
        return out.toByteArray();
    }

    /** CryptoImplVaultFormat7.encryptName and deflate */
    private String encryptName(Folder parent, String name) throws Exception {
        String ciphertextName = cryptor.fileNameCryptor()
                .encryptFilename(BASE64URL, name, parent.dirId().getBytes(StandardCharsets.UTF_8)) + ".c9r";
        if (ciphertextName.length() <= SHORTENING_THRESHOLD) {
            return ciphertextName;
        }
        String shortName = Gen.deflate(ciphertextName);
        Path dir = Files.createDirectories(contentDir(parent).resolve(shortName));
        Files.writeString(dir.resolve("name.c9s"), ciphertextName);
        return shortName;
    }

    private Path contentDir(Folder folder) {
        return Gen.contentDir(vault, cryptor, folder.dirId());
    }

    /** Opened as a copy, because cryptofs adds backups of the masterkey and the vault config. */
    private static List<Map<String, Object>> readWithCryptofs(Path vault, Masterkey masterkey) throws IOException {
        Path copy = Files.createTempDirectory("android-vault");
        try {
            try (var files = Files.walk(vault)) {
                for (Path file : files.skip(1).toList()) {
                    Files.copy(file, copy.resolve(vault.relativize(file).toString()));
                }
            }
            var props = CryptoFileSystemProperties.cryptoFileSystemProperties().withKeyLoader(uri -> masterkey.copy()).build();
            List<Map<String, Object>> entries = new ArrayList<>();
            try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(copy, props)) {
                Gen.walk(fs.getPath("/"), entries);
            }
            return entries;
        } finally {
            Gen.deleteRecursively(copy);
        }
    }

    /**
     * cryptolib 2.2.0's EncryptingWritableByteChannel (https://github.com/cryptomator/cryptolib). Since 2.2.1 the last
     * chunk is written even if it is empty; here it is left out.
     */
    private static final class EncryptingChannel implements WritableByteChannel {

        private final WritableByteChannel delegate;
        private final Cryptor cryptor;
        private final FileHeader header;
        private final ByteBuffer cleartextBuffer;
        private boolean firstWrite = true;
        private long chunkNumber = 0;

        EncryptingChannel(WritableByteChannel destination, Cryptor cryptor) {
            this.delegate = destination;
            this.cryptor = cryptor;
            this.header = cryptor.fileHeaderCryptor().create();
            this.cleartextBuffer = ByteBuffer.allocate(cryptor.fileContentCryptor().cleartextChunkSize());
        }

        @Override
        public boolean isOpen() {
            return delegate.isOpen();
        }

        @Override
        public void close() throws IOException {
            writeHeaderOnFirstWrite();
            encryptAndFlushBuffer();
            delegate.close();
        }

        @Override
        public int write(ByteBuffer src) throws IOException {
            writeHeaderOnFirstWrite();
            int result = 0;
            while (src.hasRemaining()) {
                int length = Math.min(src.remaining(), cleartextBuffer.remaining());
                cleartextBuffer.put(src.slice().limit(length));
                src.position(src.position() + length);
                result += length;
                if (!cleartextBuffer.hasRemaining()) {
                    encryptAndFlushBuffer();
                }
            }
            return result;
        }

        private void writeHeaderOnFirstWrite() throws IOException {
            if (firstWrite) {
                delegate.write(cryptor.fileHeaderCryptor().encryptHeader(header));
            }
            firstWrite = false;
        }

        private void encryptAndFlushBuffer() throws IOException {
            cleartextBuffer.flip();
            if (cleartextBuffer.hasRemaining()) {
                delegate.write(cryptor.fileContentCryptor().encryptChunk(cleartextBuffer, chunkNumber++, header));
            }
            cleartextBuffer.clear();
        }
    }
}
