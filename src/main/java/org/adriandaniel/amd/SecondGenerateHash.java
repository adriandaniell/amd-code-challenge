package org.adriandaniel.amd;

import java.io.InputStream;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

/**
 * This is the second step.
 * This will print the SHA-256 hash of the "AMD image file.JPG" file in HEX encoding.
 */
public class SecondGenerateHash {

    private static final String IMAGE_FILE_PATH = "/AMD image file.JPG";
    private static final String HASH_ALGORITHM = "SHA-256";

    static void main() throws Exception {
        InputStream inputStream = SecondGenerateHash.class.getResourceAsStream(IMAGE_FILE_PATH);
        if (inputStream == null) {
            System.err.println("File not found: " + IMAGE_FILE_PATH);
            System.exit(1);
        }

        try (inputStream) {
            byte[] hashcode = MessageDigest.getInstance(HASH_ALGORITHM).digest(inputStream.readAllBytes());
            System.out.println(HexFormat.of().formatHex(hashcode));
        }
    }
}
