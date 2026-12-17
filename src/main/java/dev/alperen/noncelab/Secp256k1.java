package dev.alperen.noncelab;

import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.math.ec.ECPoint;

import java.math.BigInteger;
import java.security.SecureRandom;

/**
 * The secp256k1 curve (the one Bitcoin uses) and a few helpers for working with it.
 */
final class Secp256k1 {

    static final ECDomainParameters DOMAIN = new ECDomainParameters(CustomNamedCurves.getByName("secp256k1"));

    /** n in the ECDSA formulas. All math on keys, nonces and signatures is done mod n. */
    static final BigInteger ORDER = DOMAIN.getN();

    /** G in the ECDSA formulas. Public keys and r values are made by multiplying G by a number. */
    static final ECPoint GENERATOR = DOMAIN.getG();

    private static final SecureRandom RANDOM = new SecureRandom();

    private Secp256k1() {
    }

    /**
     * Picks a random number between 1 and n - 1, which can be used as a private key or a nonce.
     */
    static BigInteger randomScalar() {
        BigInteger candidate;
        do {
            candidate = new BigInteger(ORDER.bitLength(), RANDOM);
        } while (candidate.signum() == 0 || candidate.compareTo(ORDER) >= 0);
        return candidate;
    }

    static BigInteger xCoordinate(ECPoint point) {
        return point.normalize().getAffineXCoord().toBigInteger();
    }

    /**
     * Turns a message hash into the number z that the ECDSA formulas use.
     */
    static BigInteger hashToNumber(byte[] hash) {
        return new BigInteger(1, hash).mod(ORDER);
    }
}
