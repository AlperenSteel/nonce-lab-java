package dev.alperen.noncelab;

import com.google.gson.Gson;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.math.ec.ECPoint;

public class Attacker {

    static Transaction readJson(String fileName) throws Exception {
        String json = Files.readString(Path.of(fileName));
        return new Gson().fromJson(json, Transaction.class);
    }

    static byte[] hash(String msg) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        return sha256.digest(msg.getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) throws Exception {
        Transaction tx1 = readJson("transaction1.json");
        Transaction tx2 = readJson("transaction2.json");

        BigInteger r1 = new BigInteger(tx1.r(), 16);
        BigInteger r2 = new BigInteger(tx2.r(), 16);

        System.out.println("r1 = " + r1.toString(16));
        System.out.println("r2 = " + r2.toString(16));
        System.out.println("\nNonce tekrar etmiş mi?\n" + r1.equals(r2));

        X9ECParameters curve = CustomNamedCurves.getByName("secp256k1");
        BigInteger n = curve.getN();
        ECPoint g = curve.getG();

        BigInteger z1 = new BigInteger(tx1.z(), 16);
        BigInteger z2 = new BigInteger(tx2.z(), 16);
        BigInteger sig1 = new BigInteger(tx1.sig(), 16);
        BigInteger sig2 = new BigInteger(tx2.sig(), 16);

        // 1. nonce'u bul: k = (z1 - z2) / (sig1 - sig2) mod n
        BigInteger numerator          = z1.subtract(z2);
        BigInteger denominator        = sig1.subtract(sig2);
        BigInteger denominatorInverse = denominator.modInverse(n);   // 1 / denominator

        BigInteger k = numerator.multiply(denominatorInverse).mod(n);
        System.out.println("\nk = " + k.toString(16));

        // doğrulama: (k * G).x, r'ye eşit olmalı
        ECPoint R = g.multiply(k).normalize();
        BigInteger computedR = R.getAffineXCoord().toBigInteger().mod(n);
        System.out.println("k doğru mu?\n" + computedR.equals(r1));
        System.out.println("JSON'daki k ile aynı mı?\n" + k.equals(new BigInteger(tx1.k(), 16)));

        // 2. özel anahtarı bul: s = (sig1 * k - z1) / r mod n
        BigInteger sTemp = k.multiply(sig1).mod(n);
        BigInteger rInv = r1.modInverse(n);
        BigInteger s = sTemp.subtract(z1).multiply(rInv).mod(n);
        System.out.println("\ns = " + s.toString(16));

        // doğrulama: (s * G).x, açık anahtarın x'ine eşit olmalı
        ECPoint publicKey = g.multiply(s).normalize();
        BigInteger publicKeyX = publicKey.getAffineXCoord().toBigInteger();
        System.out.println("Özel anahtar açık anahtarla eşleşiyor mu?\n"
                + publicKeyX.equals(new BigInteger(tx1.publicKeyX(), 16)));
        System.out.println("JSON'daki s ile aynı mı?\n" + s.equals(new BigInteger(tx1.s(), 16)));

        // 3. saldırı: çalınan anahtarla kurbanın hiç imzalamadığı bir mesajı imzala
        ECDomainParameters domain = new ECDomainParameters(curve);
        String forgedMessage = "transfer 100 BTC to Attacker";
        byte[] digest = hash(forgedMessage);

        ECDSASigner signer = new ECDSASigner();
        signer.init(true, new ECPrivateKeyParameters(s, domain));
        BigInteger[] attackSign = signer.generateSignature(digest);

        System.out.println("\nSahte mesaj: " + forgedMessage);
        System.out.println("r = " + attackSign[0].toString(16));
        System.out.println("sig = " + attackSign[1].toString(16));

        // kurbanın açık anahtarıyla doğrula
        ECDSASigner verifier = new ECDSASigner();
        verifier.init(false, new ECPublicKeyParameters(publicKey, domain));
        boolean valid = verifier.verifySignature(digest, attackSign[0], attackSign[1]);
        System.out.println("Sahte imza kurbanın açık anahtarıyla geçerli mi?\n" + valid);
    }
}
