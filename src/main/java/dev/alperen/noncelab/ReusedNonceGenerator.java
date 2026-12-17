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
        // KASITLI HATA: k yalnızca ilk çağrıda üretiliyor, tüm imzalar aynı nonce'u kullanıyor
        if (k == null) {
            do {
                k = new BigInteger(n.bitLength(), random);
            } while (k.signum() == 0 || k.compareTo(n) >= 0);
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
