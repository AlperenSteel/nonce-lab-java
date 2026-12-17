package dev.alperen.noncelab;

import org.bouncycastle.math.ec.ECPoint;

import java.math.BigInteger;

/**
 * Everything the attacker works out from two transactions, for the presentation page. Every number is a hex string.
 *
 * @param k                the recovered nonce
 * @param s                the recovered private key
 * @param publicKeyMatches whether the recovered key produces the victim's public key
 * @param forgedMessage    the message signed with the recovered key
 * @param forgedHash       the SHA-256 hash of the forged message, as a number mod n
 * @param forgedR          the first half of the forged signature
 * @param forgedSig        the second half of the forged signature
 * @param forgedValid      whether the forged signature passes verification
 */
record AttackResult(String k, String s, boolean publicKeyMatches,
                    String forgedMessage, String forgedHash, String forgedR, String forgedSig, boolean forgedValid) {

    /**
     * Runs the same steps as {@link Attacker#main}, using only the public fields of the transactions.
     */
    static AttackResult from(Transaction first, Transaction second) {
        if (!first.r().equals(second.r())) {
            throw new IllegalArgumentException("The r values are different, so the attack does not apply");
        }
        BigInteger k = Attacker.recoverNonce(first, second);
        BigInteger s = Attacker.recoverPrivateKey(first, k);
        ECPoint publicKey = Secp256k1.GENERATOR.multiply(s);
        boolean publicKeyMatches = Secp256k1.xCoordinate(publicKey).equals(Attacker.parseHex(first.publicKeyX()));

        byte[] hash = Hashing.sha256(Attacker.FORGED_MESSAGE);
        BigInteger[] signature = Attacker.sign(hash, s);
        boolean valid = Attacker.verify(hash, signature, publicKey);

        return new AttackResult(k.toString(16), s.toString(16), publicKeyMatches,
                Attacker.FORGED_MESSAGE, Secp256k1.hashToNumber(hash).toString(16),
                signature[0].toString(16), signature[1].toString(16), valid);
    }
}
