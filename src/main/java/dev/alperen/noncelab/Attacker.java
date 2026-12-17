package dev.alperen.noncelab;

import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.math.ec.ECPoint;

import java.io.IOException;
import java.math.BigInteger;

import static dev.alperen.noncelab.Secp256k1.GENERATOR;
import static dev.alperen.noncelab.Secp256k1.ORDER;

/**
 * Reads two signed transactions. If both signatures were made with the same nonce, it recovers
 * the victim's private key and uses it to sign a message the victim never signed.
 */
public class Attacker {

    private static final String FORGED_MESSAGE = "transfer 100 BTC to Attacker";

    public static void main(String[] args) throws IOException {
        Transaction first = TransactionFiles.read(TransactionFiles.fileName(1));
        Transaction second = TransactionFiles.read(TransactionFiles.fileName(2));

        printStep("Step 1: Check whether the nonce was reused");
        BigInteger r1 = parseHex(first.r());
        BigInteger r2 = parseHex(second.r());
        printValue("r1", r1);
        printValue("r2", r2);
        if (!r1.equals(r2)) {
            System.out.println("  The r values are different, so the nonce was not reused. The attack does not apply.");
            return;
        }
        System.out.println("  Both signatures have the same r, so they were made with the same nonce k.");

        printStep("Step 2: Recover the nonce k");
        BigInteger k = recoverNonce(first, second);
        BigInteger rFromK = Secp256k1.xCoordinate(GENERATOR.multiply(k)).mod(ORDER);
        printValue("k", k);
        printCheck("k * G gives the same r", rFromK.equals(r1));
        printCheck("k matches the value in the JSON file", k.equals(parseHex(first.k())));

        printStep("Step 3: Recover the private key s");
        BigInteger s = recoverPrivateKey(first, k);
        ECPoint publicKey = GENERATOR.multiply(s);
        BigInteger publicKeyX = Secp256k1.xCoordinate(publicKey);
        printValue("s", s);
        printCheck("s * G matches the victim's public key", publicKeyX.equals(parseHex(first.publicKeyX())));
        printCheck("s matches the value in the JSON file", s.equals(parseHex(first.s())));

        printStep("Step 4: Sign a message the victim never signed");
        byte[] hash = Hashing.sha256(FORGED_MESSAGE);
        BigInteger[] forgedSignature = sign(hash, s);
        System.out.println("  message = \"" + FORGED_MESSAGE + "\"");
        printValue("r", forgedSignature[0]);
        printValue("sig", forgedSignature[1]);
        printCheck("The signature is valid for the victim's public key", verify(hash, forgedSignature, publicKey));
    }

    /**
     * Both signatures share k, so subtracting one signing formula from the other gives:
     * k = (z1 - z2) / (sig1 - sig2) mod n
     */
    private static BigInteger recoverNonce(Transaction first, Transaction second) {
        BigInteger hashDifference = parseHex(first.z()).subtract(parseHex(second.z()));
        BigInteger signatureDifference = parseHex(first.sig()).subtract(parseHex(second.sig()));
        return hashDifference.multiply(signatureDifference.modInverse(ORDER)).mod(ORDER);
    }

    /**
     * Once k is known, the signing formula sig = (z + r * s) / k can be solved for the private key:
     * s = (sig * k - z) / r mod n
     */
    private static BigInteger recoverPrivateKey(Transaction transaction, BigInteger k) {
        BigInteger z = parseHex(transaction.z());
        BigInteger r = parseHex(transaction.r());
        BigInteger sig = parseHex(transaction.sig());
        return sig.multiply(k).subtract(z).multiply(r.modInverse(ORDER)).mod(ORDER);
    }

    /**
     * Signs with BouncyCastle's normal ECDSA signer, which picks a fresh random nonce.
     */
    private static BigInteger[] sign(byte[] hash, BigInteger privateKey) {
        ECDSASigner signer = new ECDSASigner();
        signer.init(true, new ECPrivateKeyParameters(privateKey, Secp256k1.DOMAIN));
        return signer.generateSignature(hash);
    }

    private static boolean verify(byte[] hash, BigInteger[] signature, ECPoint publicKey) {
        ECDSASigner verifier = new ECDSASigner();
        verifier.init(false, new ECPublicKeyParameters(publicKey, Secp256k1.DOMAIN));
        return verifier.verifySignature(hash, signature[0], signature[1]);
    }

    private static BigInteger parseHex(String hex) {
        return new BigInteger(hex, 16);
    }

    private static void printStep(String title) {
        System.out.println();
        System.out.println(title);
    }

    private static void printValue(String name, BigInteger value) {
        System.out.println("  " + name + " = " + value.toString(16));
    }

    private static void printCheck(String description, boolean passed) {
        System.out.println("  " + description + ": " + (passed ? "yes" : "NO"));
    }
}
