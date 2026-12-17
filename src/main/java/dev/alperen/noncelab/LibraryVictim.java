package dev.alperen.noncelab;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.List;

public class LibraryVictim {

    static byte[] hash(String msg) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        return sha256.digest(msg.getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) throws Exception {
        X9ECParameters curve = CustomNamedCurves.getByName("secp256k1");
        ECDomainParameters domain = new ECDomainParameters(curve);

        // 1. generate the key pair
        ECKeyPairGenerator keyGenerator = new ECKeyPairGenerator();
        keyGenerator.init(new ECKeyGenerationParameters(domain, new SecureRandom()));
        AsymmetricCipherKeyPair keyPair = keyGenerator.generateKeyPair();

        ECPublicKeyParameters publicKey = (ECPublicKeyParameters) keyPair.getPublic();
        String px = publicKey.getQ().normalize().getAffineXCoord().toBigInteger().toString(16);
        BigInteger s = ((ECPrivateKeyParameters) keyPair.getPrivate()).getD();   // private key

        // 2. create the signer with our broken nonce source
        ReusedNonceGenerator reusedNonceGenerator = new ReusedNonceGenerator();
        ECDSASigner signer = new ECDSASigner(reusedNonceGenerator);
        signer.init(true, keyPair.getPrivate());

        List<String> messages = List.of(
                "transfer 1 BTC to Alperen",
                "transfer 10 BTC to Bob"
        );

        // 3. sign every message and write it to a file
        for (int i = 0; i < messages.size(); i++) {
            String message = messages.get(i);

            byte[] digest = hash(message);
            BigInteger z = new BigInteger(1, digest).mod(domain.getN());

            BigInteger[] signature = signer.generateSignature(digest);
            BigInteger r = signature[0];
            BigInteger sig = signature[1];
            // k, generator ancak generateSignature içinde init edildikten sonra dolu olur
            BigInteger k = reusedNonceGenerator.nextK();

            String fileName = "transaction" + (i + 1) + ".json";
            Victim.writeJson(fileName, new Transaction(message, px,
                    z.toString(16), k.toString(16), r.toString(16), sig.toString(16), s.toString(16)));
            System.out.println(fileName + " yazıldı");
        }
    }
}
