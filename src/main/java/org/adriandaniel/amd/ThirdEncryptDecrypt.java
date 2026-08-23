package org.adriandaniel.amd;

import javax.crypto.Cipher;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * This is the third step.
 *
 */
public class ThirdEncryptDecrypt {

    private static final String IMAGE_FILE_PATH = "/AMD image file.JPG";
    private static final Path ENCRYPTED = Path.of("processedFiles/AMD image file.JPG.enc");
    private static final Path DECRYPTED = Path.of("processedFiles/decrypted_AMD image file.JPG");

    private static final String TRANSFORMATION = "RSA/ECB/PKCS1Padding";
    private static final String KEY_ALGORITHM = "RSA";

    private static final String PUBLIC_KEY_FILE_NAME = "keys/public.key";
    private static final String PRIVATE_KEY_FILE_NAME = "keys/private.key";

    // a 2048-bit key works on 256-byte blocks, so we only encrypt 245 bytes at a time
    private static final int PLAIN_BLOCK = 245;
    // decryption reads 256 bytes at a time
    private static final int CIPHER_BLOCK = 256;

    static void main() throws Exception {
        byte[] originalImageFile = readImageFile();

        KeyFactory keyFactory = KeyFactory.getInstance(KEY_ALGORITHM);
        PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(readKey(PUBLIC_KEY_FILE_NAME)));
        PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(readKey(PRIVATE_KEY_FILE_NAME)));

        // encrypt
        byte[] encrypted = processChunks(Cipher.ENCRYPT_MODE, publicKey, originalImageFile, PLAIN_BLOCK);
        Files.write(ENCRYPTED, encrypted);
        System.out.println("Encrypted: " + ENCRYPTED);

        // decrypt
        byte[] decrypted = processChunks(Cipher.DECRYPT_MODE, privateKey, encrypted, CIPHER_BLOCK);
        Files.write(DECRYPTED, decrypted);
        System.out.println("Decrypted: " + DECRYPTED);

        System.out.println("Decrypted file matches original: " + Arrays.equals(originalImageFile, decrypted));
    }

    private static byte[] readImageFile() throws IOException {
        InputStream inputStream = ThirdEncryptDecrypt.class.getResourceAsStream(IMAGE_FILE_PATH);
        if (inputStream == null) {
            System.err.println("File not found: " + IMAGE_FILE_PATH);
            System.exit(1);
        }

        try (inputStream) {
            return inputStream.readAllBytes();
        }
    }

    private static byte[] readKey(String filePath) throws IOException {
        Path imagePath = Path.of(filePath);

        if (!Files.exists(imagePath)) {
            System.err.println(filePath + " not found!");
            System.exit(1);
        }

        return Base64.getDecoder().decode(Files.readString(imagePath).trim());
    }

    // RSA cannot encrypt data bigger that its key size, and the image is around 73kb.
    // so we have to work through it in chunks
    private static byte[] processChunks(int mode, Key key, byte[] data, int chunkSize) throws Exception {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(mode, key);

        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        for (int offset = 0; offset < data.length; offset += chunkSize) {
            outputStream.write(cipher.doFinal(data, offset, Math.min(chunkSize, data.length - offset)));
        }

        return  outputStream.toByteArray();
    }
}
