package org.adriandaniel.amd;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/**
 * This is the first step.
 * This class will generate a 2048-bit RSA key pair and saves both keys in the root directory of this project.
 */
public class FirstGenerateKeys {

    private static final String ALGORITHM_INSTANCE = "RSA";
    private static final int KEY_SIZE_BIT = 2048;

    private static final String PUBLIC_KEY_FILE_NAME = "keys/public.key";
    private static final String PRIVATE_KEY_FILE_NAME = "keys/private.key";

    static void main() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(ALGORITHM_INSTANCE);
        keyPairGenerator.initialize(KEY_SIZE_BIT);
        KeyPair keyPair = keyPairGenerator.generateKeyPair();

        Files.write(Path.of(PUBLIC_KEY_FILE_NAME), Base64.getEncoder().encode(keyPair.getPublic().getEncoded()));
        Files.write(Path.of(PRIVATE_KEY_FILE_NAME), Base64.getEncoder().encode(keyPair.getPrivate().getEncoded()));

        System.out.println("Generated 2048-bit key pair!");
        System.out.println("Public Key in " + PUBLIC_KEY_FILE_NAME);
        System.out.println("Private Key in " + PRIVATE_KEY_FILE_NAME);
    }
}
