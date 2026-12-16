package dev.alperen.noncelab;

import org.bouncycastle.crypto.signers.DSAKCalculator;
import java.math.BigInteger;
import java.security.SecureRandom;

public class ReusedNonceGenerator implements DSAKCalculator {

    private BigInteger k;

    @Override
    public boolean isDeterministic() {
        return false;
    }

    @Override
    public void init(BigInteger n, SecureRandom random) {
        // Bilerek yaptım, hata.
        if (k == null) {
            k = Victim.randomScalar(n);
        }
    }

    @Override
    public void init(BigInteger n, BigInteger d, byte[] message) {
        throw new IllegalStateException("Not a deterministic generator");
    }

    @Override
    public BigInteger nextK() {
        return k;
    }
}