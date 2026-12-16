package dev.alperen.noncelab;

import com.google.gson.Gson;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.math.ec.ECPoint;

    public class Attacker {

        static Transaction readJson(String fileName) throws Exception {
            String json = Files.readString(Path.of(fileName));
            return new Gson().fromJson(json, Transaction.class);
        }

        public static void main(String[] args) throws Exception {
            Transaction tx1 = readJson("transaction1.json");
            Transaction tx2 = readJson("transaction2.json");

            BigInteger r1 = new BigInteger(tx1.r(), 16);
            BigInteger r2 = new BigInteger(tx2.r(), 16);

            System.out.println("r1 = " + r1.toString(16));
            System.out.println("r2 = " + r2.toString(16));
            System.out.println("\nnonce tekrar etmis mi?\n " + r1.equals(r2));

            X9ECParameters curve = CustomNamedCurves.getByName("secp256k1");
            BigInteger n = curve.getN();
            ECPoint g = curve.getG();

            BigInteger z1 = new BigInteger(tx1.z(), 16);
            BigInteger z2 = new BigInteger(tx2.z(), 16);
            BigInteger sig1 = new BigInteger(tx1.sig(), 16);
            BigInteger sig2 = new BigInteger(tx2.sig(), 16);


            BigInteger numerator          = z1.subtract(z2);
            BigInteger denominator        = sig1.subtract(sig2);
            BigInteger denominatorInverse = denominator.modInverse(n);   // 1 / denominator

            BigInteger k = numerator.multiply(denominatorInverse).mod(n);
            System.out.println("k = " + k.toString(16));

            // verify: (k * G).x must equal r
            ECPoint R = g.multiply(k).normalize();

            BigInteger computedR = R.getAffineXCoord().toBigInteger().mod(n);
            BigInteger sTemp = k.multiply(sig1).mod(n);
            BigInteger rInv = r1.modInverse(n);
            BigInteger s = sTemp.subtract(z1).multiply(rInv).mod(n);
            System.out.println("\nIs k correct? \n" + computedR.equals(r1));
            System.out.println("s = " + s.toString(16));

            BigInteger kInv = k.modInverse(n);
            BigInteger Attacksign = z1.add(r1.multiply(s)).multiply(kInv).mod(n);

            System.out.println("AttackSign = " + Attacksign.toString(16));
        }
    }
