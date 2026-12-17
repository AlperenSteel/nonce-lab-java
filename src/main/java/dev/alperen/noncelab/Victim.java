package dev.alperen.noncelab;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.math.ec.ECPoint;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.List;

public class Victim {

    private static final SecureRandom random = new SecureRandom();

    static BigInteger randomScalar(BigInteger n) {
        BigInteger x;
        do {
            x = new BigInteger(n.bitLength(), random);
        } while (x.signum() == 0 || x.compareTo(n) >= 0);
        return x;
    }

    static BigInteger hash(String msg, BigInteger n) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] digest = sha256.digest(msg.getBytes(StandardCharsets.UTF_8));
        return new BigInteger(1, digest).mod(n);
    }

    static void writeJson(String fileName, Transaction tx) throws Exception {
        Gson gson = new GsonBuilder().setPrettyPrinting().create();
        Files.writeString(Path.of(fileName), gson.toJson(tx) + "\n");
    }

    public static void main(String[] args) throws Exception {
        X9ECParameters curve = CustomNamedCurves.getByName("secp256k1");
        BigInteger n = curve.getN();
        ECPoint G = curve.getG();

        BigInteger s = randomScalar(n);                  // private key
        ECPoint P = G.multiply(s).normalize();           // public key
        String px = P.getAffineXCoord().toBigInteger().toString(16);

        // HATA (kasıtlı): k döngünün DIŞINDA, bütün imzalar aynı nonce'u kullanıyor
        BigInteger k = randomScalar(n);
        ECPoint R = G.multiply(k).normalize();
        BigInteger r = R.getAffineXCoord().toBigInteger().mod(n);
        BigInteger kInv = k.modInverse(n);

        List<String> messages = List.of(
                "transfer 1 BTC to Alperen",
                "transfer 10 BTC to Bob"
        );

        for (int i = 0; i < messages.size(); i++) {
            String message = messages.get(i);
            BigInteger z = hash(message, n);
            BigInteger sig = z.add(r.multiply(s)).multiply(kInv).mod(n);

            String fileName = "transaction" + (i + 1) + ".json";
            writeJson(fileName, new Transaction(message, px,
                    z.toString(16), k.toString(16), r.toString(16), sig.toString(16), s.toString(16)));
            System.out.println(fileName + " yazıldı");
        }
    }
}
