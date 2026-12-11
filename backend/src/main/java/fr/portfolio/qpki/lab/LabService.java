package fr.portfolio.qpki.lab;

import fr.portfolio.qpki.crypto.KeyAlgorithm;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMExtractSpec;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.util.encoders.Hex;
import org.springframework.stereotype.Service;

/**
 * Laboratoire post-quantique : comparaison chiffrée classique vs PQC,
 * et démonstration d'un échange de clé HYBRIDE X25519 + ML-KEM-768
 * (le même principe que "X25519MLKEM768", déployé dans TLS 1.3 par les navigateurs).
 */
@Service
public class LabService {

    private static final SecureRandom RANDOM = new SecureRandom();

    public record SignatureBench(String algorithm, String family, int publicKeyBytes, int signatureBytes,
                                 double keyGenMs, double signMs, double verifyMs) { }

    public record KemBench(String algorithm, String family, int publicKeyBytes, int ciphertextBytes,
                           int sharedSecretBytes, double encapsMs, double decapsMs) { }

    public record HybridDemo(String plaintext, String recovered, boolean success,
                             int x25519PublicKeyBytes, int mlKemPublicKeyBytes, int mlKemCiphertextBytes,
                             String x25519SharedSecret, String mlKemSharedSecret, String derivedAesKey,
                             String ciphertextBase64, List<String> steps) { }

    public List<SignatureBench> signatureBenchmark(int iterations) {
        byte[] message = new byte[1024];
        RANDOM.nextBytes(message);
        List<SignatureBench> results = new ArrayList<>();
        for (KeyAlgorithm alg : KeyAlgorithm.values()) {
            try {
                long t0 = System.nanoTime();
                KeyPair kp = alg.generateKeyPair();
                double keyGen = ms(System.nanoTime() - t0);

                Signature signer = Signature.getInstance(alg.getSignatureAlgorithm(), "BC");
                signer.initSign(kp.getPrivate()); // échauffement de la JVM (JIT) avant de mesurer
                signer.update(message);
                signer.sign();
                int n = alg == KeyAlgorithm.SLH_DSA_128F ? Math.max(1, iterations / 10) : iterations;
                byte[] sig = null;
                t0 = System.nanoTime();
                for (int i = 0; i < n; i++) {
                    signer.initSign(kp.getPrivate());
                    signer.update(message);
                    sig = signer.sign();
                }
                double sign = ms(System.nanoTime() - t0) / n;

                Signature verifier = Signature.getInstance(alg.getSignatureAlgorithm(), "BC");
                t0 = System.nanoTime();
                for (int i = 0; i < n; i++) {
                    verifier.initVerify(kp.getPublic());
                    verifier.update(message);
                    verifier.verify(sig);
                }
                double verify = ms(System.nanoTime() - t0) / n;
                results.add(new SignatureBench(alg.getLabel(), alg.getFamily().name(),
                        kp.getPublic().getEncoded().length, sig.length, round(keyGen), round(sign), round(verify)));
            } catch (Exception e) {
                throw new IllegalStateException("Benchmark impossible pour " + alg, e);
            }
        }
        return results;
    }

    public List<KemBench> kemBenchmark(int iterations) {
        List<KemBench> results = new ArrayList<>();
        try {
            // Référence classique : échange Diffie-Hellman sur courbe X25519
            KeyPairGenerator xkpg = KeyPairGenerator.getInstance("X25519", "BC");
            KeyPair recipient = xkpg.generateKeyPair();
            byte[] secret = null;
            long t0 = System.nanoTime();
            for (int i = 0; i < iterations; i++) {
                KeyPair eph = xkpg.generateKeyPair();
                secret = x25519(eph.getPrivate(), recipient.getPublic());
            }
            double enc = ms(System.nanoTime() - t0) / iterations;
            KeyPair eph = xkpg.generateKeyPair();
            t0 = System.nanoTime();
            for (int i = 0; i < iterations; i++) {
                x25519(recipient.getPrivate(), eph.getPublic());
            }
            double dec = ms(System.nanoTime() - t0) / iterations;
            results.add(new KemBench("X25519 (ECDH)", "CLASSIC", recipient.getPublic().getEncoded().length,
                    eph.getPublic().getEncoded().length, secret.length, round(enc), round(dec)));

            for (MLKEMParameterSpec spec : List.of(MLKEMParameterSpec.ml_kem_512, MLKEMParameterSpec.ml_kem_768,
                    MLKEMParameterSpec.ml_kem_1024)) {
                KeyPair kp = mlKemKeyPair(spec);
                SecretKeyWithEncapsulation sk = null;
                t0 = System.nanoTime();
                for (int i = 0; i < iterations; i++) {
                    sk = encapsulate(kp.getPublic());
                }
                enc = ms(System.nanoTime() - t0) / iterations;
                t0 = System.nanoTime();
                for (int i = 0; i < iterations; i++) {
                    decapsulate(kp.getPrivate(), sk.getEncapsulation());
                }
                dec = ms(System.nanoTime() - t0) / iterations;
                results.add(new KemBench(spec.getName().toUpperCase() + " (FIPS 203)", "PQC",
                        kp.getPublic().getEncoded().length, sk.getEncapsulation().length, sk.getEncoded().length,
                        round(enc), round(dec)));
            }
        } catch (Exception e) {
            throw new IllegalStateException("Benchmark KEM impossible", e);
        }
        return results;
    }

    /** Chiffrement hybride : la clé AES dépend à la fois de X25519 ET de ML-KEM-768. */
    public HybridDemo hybridEncryption(String plaintext) {
        try {
            List<String> steps = new ArrayList<>();
            // Destinataire : publie une clé X25519 et une clé ML-KEM-768
            KeyPair recX = KeyPairGenerator.getInstance("X25519", "BC").generateKeyPair();
            KeyPair recK = mlKemKeyPair(MLKEMParameterSpec.ml_kem_768);
            steps.add("1. Le destinataire publie une clé X25519 (" + recX.getPublic().getEncoded().length
                    + " o) et une clé ML-KEM-768 (" + recK.getPublic().getEncoded().length + " o)");

            // Expéditeur
            KeyPair ephX = KeyPairGenerator.getInstance("X25519", "BC").generateKeyPair();
            byte[] ssX = x25519(ephX.getPrivate(), recX.getPublic());
            SecretKeyWithEncapsulation encap = encapsulate(recK.getPublic());
            byte[] ssK = encap.getEncoded();
            steps.add("2. L'expéditeur calcule un secret X25519 et encapsule un secret ML-KEM ("
                    + encap.getEncapsulation().length + " o de chiffré)");

            byte[] aesKey = hkdf(concat(ssX, ssK));
            steps.add("3. Clé AES-256 = HKDF-SHA256(secret X25519 ‖ secret ML-KEM) : il faudrait casser LES DEUX");

            byte[] iv = new byte[12];
            RANDOM.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding", "BC");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(128, iv));
            byte[] ct = c.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            steps.add("4. Message chiffré en AES-256-GCM (chiffrement authentifié)");

            // Destinataire : retrouve les deux secrets et déchiffre
            byte[] ssX2 = x25519(recX.getPrivate(), ephX.getPublic());
            byte[] ssK2 = decapsulate(recK.getPrivate(), encap.getEncapsulation());
            Cipher d = Cipher.getInstance("AES/GCM/NoPadding", "BC");
            d.init(Cipher.DECRYPT_MODE, new SecretKeySpec(hkdf(concat(ssX2, ssK2)), "AES"),
                    new GCMParameterSpec(128, iv));
            String recovered = new String(d.doFinal(ct), StandardCharsets.UTF_8);
            steps.add("5. Le destinataire décapsule, dérive la même clé et déchiffre");

            return new HybridDemo(plaintext, recovered, recovered.equals(plaintext),
                    recX.getPublic().getEncoded().length, recK.getPublic().getEncoded().length,
                    encap.getEncapsulation().length, Hex.toHexString(ssX), Hex.toHexString(ssK),
                    Hex.toHexString(aesKey), Base64.getEncoder().encodeToString(concat(iv, ct)), steps);
        } catch (Exception e) {
            throw new IllegalStateException("Démonstration hybride impossible", e);
        }
    }

    // ------------------------------------------------------------------ utilitaires

    private static KeyPair mlKemKeyPair(MLKEMParameterSpec spec) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM", "BC");
        kpg.initialize(spec, RANDOM);
        return kpg.generateKeyPair();
    }

    private static SecretKeyWithEncapsulation encapsulate(PublicKey pub) throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("ML-KEM", "BC");
        kg.init(new KEMGenerateSpec(pub, "AES", 256), RANDOM);
        return (SecretKeyWithEncapsulation) kg.generateKey();
    }

    private static byte[] decapsulate(PrivateKey priv, byte[] encapsulation) throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("ML-KEM", "BC");
        kg.init(new KEMExtractSpec(priv, encapsulation, "AES", 256));
        return kg.generateKey().getEncoded();
    }

    private static byte[] x25519(PrivateKey priv, PublicKey pub) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("X25519", "BC");
        ka.init(priv);
        ka.doPhase(pub, true);
        return ka.generateSecret();
    }

    private static byte[] hkdf(byte[] ikm) {
        HKDFBytesGenerator gen = new HKDFBytesGenerator(new SHA256Digest());
        gen.init(new HKDFParameters(ikm, null, "QuantaPKI hybrid X25519MLKEM768".getBytes(StandardCharsets.UTF_8)));
        byte[] out = new byte[32];
        gen.generateBytes(out, 0, out.length);
        return out;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    private static double ms(long nanos) {
        return nanos / 1_000_000.0;
    }

    private static double round(double v) {
        return Math.round(v * 1000.0) / 1000.0;
    }
}
