package dev.alperen.noncelab;

import java.math.BigInteger;

/**
 * One signed transaction, as stored in a transactionN.json file. Every number is a hex string.
 *
 * @param message    the text that was signed
 * @param publicKeyX the x coordinate of the signer's public key
 * @param z          the SHA-256 hash of the message, as a number mod n
 * @param k          the nonce used for this signature, kept so the attack's result can be checked
 * @param r          the first half of the signature
 * @param sig        the second half of the signature
 * @param s          the signer's private key, kept so the attack's result can be checked
 */
public record Transaction(String message, String publicKeyX, String z, String k, String r, String sig, String s) {

    static Transaction fromNumbers(String message, BigInteger publicKeyX, BigInteger z, BigInteger k,
                                   BigInteger r, BigInteger sig, BigInteger s) {
        return new Transaction(message, toHex(publicKeyX), toHex(z), toHex(k), toHex(r), toHex(sig), toHex(s));
    }

    private static String toHex(BigInteger number) {
        return number.toString(16);
    }
}
