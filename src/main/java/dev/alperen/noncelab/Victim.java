package dev.alperen.noncelab;
import java.security.SecureRandom;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.math.ec.ECPoint;

import java.math.BigInteger;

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

    public static void main(String[] args) throws  Exception {
        X9ECParameters curve = CustomNamedCurves.getByName("secp256k1");
        //o paketten n i çıkarır
        BigInteger n = curve.getN();

        System.out.println("n = " + n.toString(16));
        System.out.println("n bit uzunlugu = " + n.bitLength());

        BigInteger s = randomScalar(n);
        System.out.println("s = " + s.toString(16));

        ECPoint G = curve.getG();
        ECPoint P = G.multiply(s).normalize();

        System.out.println("P.x = " + P.getAffineXCoord().toBigInteger().toString(16));

        BigInteger z1 = hash("transfer 1 BTC to Alperen", n);
        BigInteger z2 = hash("transfer 10 BTC to Bob", n);

        System.out.println("z1 = " + z1.toString(16));

        BigInteger k = randomScalar(n);
        ECPoint R = G.multiply(k).normalize();
        BigInteger r = R.getAffineXCoord().toBigInteger().mod(n);

        System.out.println("r = " + r.toString(16));

        BigInteger kInv = k.modInverse(n);

        BigInteger sig1 = z1.add(r.multiply(s)).multiply(kInv).mod(n);

        System.out.println("\nTransaction 1's signature is: ");
        System.out.println("sig1 = " + sig1.toString(16));

        BigInteger sol1 = sig1.multiply(k).mod(n);
        BigInteger sag1 = z1.add(r.multiply(s)).mod(n);
        System.out.println("imza dogru mu? " + sol1.equals(sag1));

        // HATA (kasıtlı): aynı k ikinci imzada tekrar kullanılıyor
        BigInteger sig2 = z2.add(r.multiply(s)).multiply(kInv).mod(n);

        System.out.println("\nTransaction 2's signature is: ");
        System.out.println("sig2 = " + sig2.toString(16));

        // Doğrulama:

        BigInteger sol2 = sig2.multiply(k).mod(n);
        BigInteger sag2 = z2.add(r.multiply(s)).mod(n);
        System.out.println("imza dogru mu? " + sol2.equals(sag2));


    }
}