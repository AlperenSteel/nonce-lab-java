package dev.alperen.noncelab;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;

import java.io.IOException;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.List;

/**
 * Signs two messages with BouncyCastle's real ECDSA implementation. The only thing wrong is the
 * nonce source plugged into it, which returns the same k every time.
 */
public class LibraryVictim {

    private static final List<String> MESSAGES = List.of(
            "transfer 1 BTC to Alperen",
            "transfer 10 BTC to Bob"
    );

    public static void main(String[] args) throws IOException {
        AsymmetricCipherKeyPair keyPair = generateKeyPair();
        ECPrivateKeyParameters privateKey = (ECPrivateKeyParameters) keyPair.getPrivate();
        ECPublicKeyParameters publicKey = (ECPublicKeyParameters) keyPair.getPublic();

        BigInteger s = privateKey.getD();
        BigInteger publicKeyX = Secp256k1.xCoordinate(publicKey.getQ());

        ReusedNonceGenerator nonceGenerator = new ReusedNonceGenerator();
        ECDSASigner signer = new ECDSASigner(nonceGenerator);
        signer.init(true, privateKey);

        for (int i = 0; i < MESSAGES.size(); i++) {
            String message = MESSAGES.get(i);
            byte[] hash = Hashing.sha256(message);
            BigInteger z = Secp256k1.hashToNumber(hash);

            BigInteger[] signature = signer.generateSignature(hash);
            BigInteger r = signature[0];
            BigInteger sig = signature[1];

            // The generator only creates k during signing, so it has to be read afterwards.
            BigInteger k = nonceGenerator.reusedNonce();

            String fileName = TransactionFiles.fileName(i + 1);
            TransactionFiles.write(fileName, Transaction.fromNumbers(message, publicKeyX, z, k, r, sig, s));
            System.out.println("Wrote " + fileName);
        }
    }

    private static AsymmetricCipherKeyPair generateKeyPair() {
        ECKeyPairGenerator keyPairGenerator = new ECKeyPairGenerator();
        keyPairGenerator.init(new ECKeyGenerationParameters(Secp256k1.DOMAIN, new SecureRandom()));
        return keyPairGenerator.generateKeyPair();
    }
}
