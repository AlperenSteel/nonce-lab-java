package dev.alperen.noncelab;

import java.io.IOException;
import java.math.BigInteger;
import java.util.List;

import static dev.alperen.noncelab.Secp256k1.GENERATOR;
import static dev.alperen.noncelab.Secp256k1.ORDER;

/**
 * Signs two messages with a hand-written ECDSA implementation that reuses the same nonce.
 */
public class Victim {

    private static final List<String> MESSAGES = List.of(
            "transfer 1 BTC to Alperen",
            "transfer 10 BTC to Bob"
    );

    public static void main(String[] args) throws IOException {
        BigInteger s = Secp256k1.randomScalar();   // private key
        BigInteger publicKeyX = Secp256k1.xCoordinate(GENERATOR.multiply(s));

        // BUG (intentional): k is created once, outside the loop, so every signature uses the same nonce.
        BigInteger k = Secp256k1.randomScalar();
        BigInteger r = Secp256k1.xCoordinate(GENERATOR.multiply(k)).mod(ORDER);
        BigInteger kInverse = k.modInverse(ORDER);

        for (int i = 0; i < MESSAGES.size(); i++) {
            String message = MESSAGES.get(i);
            BigInteger z = Secp256k1.hashToNumber(Hashing.sha256(message));

            // ECDSA signing formula: sig = (z + r * s) / k mod n
            BigInteger sig = z.add(r.multiply(s)).multiply(kInverse).mod(ORDER);

            String fileName = TransactionFiles.fileName(i + 1);
            TransactionFiles.write(fileName, Transaction.fromNumbers(message, publicKeyX, z, k, r, sig, s));
            System.out.println("Wrote " + fileName);
        }
    }
}
