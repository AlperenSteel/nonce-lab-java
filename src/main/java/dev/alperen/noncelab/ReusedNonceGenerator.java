package dev.alperen.noncelab;

import org.bouncycastle.crypto.signers.DSAKCalculator;
import org.bouncycastle.crypto.signers.RandomDSAKCalculator;

import java.math.BigInteger;
import java.security.SecureRandom;

/**
 * A deliberately broken nonce source for BouncyCastle's ECDSASigner.
 *
 * <p>ECDSA needs a new random nonce k for every signature. This generator picks a random k the
 * first time it is asked, then hands out that same k for every signature after it. That is the
 * mistake the attacker takes advantage of.
 */
public class ReusedNonceGenerator implements DSAKCalculator {

    private final RandomDSAKCalculator randomGenerator = new RandomDSAKCalculator();
    private BigInteger reusedNonce;

    /**
     * Returning false makes ECDSASigner call {@link #init(BigInteger, SecureRandom)} before each signature.
     */
    @Override
    public boolean isDeterministic() {
        return false;
    }

    @Override
    public void init(BigInteger n, SecureRandom random) {
        // BUG (intentional): a correct generator would pick a new k here every time.
        if (reusedNonce == null) {
            randomGenerator.init(n, random);
            reusedNonce = randomGenerator.nextK();
        }
    }

    @Override
    public void init(BigInteger n, BigInteger d, byte[] message) {
        throw new UnsupportedOperationException("This generator is random, not deterministic");
    }

    @Override
    public BigInteger nextK() {
        return reusedNonce;
    }

    /**
     * The nonce shared by every signature. It stays null until the first signature is made.
     */
    BigInteger reusedNonce() {
        return reusedNonce;
    }
}
